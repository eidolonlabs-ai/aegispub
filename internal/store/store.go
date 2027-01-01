package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
	"golang.org/x/net/idna"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

var (
	ErrNotFound = errors.New("record not found")
	ErrConflict = errors.New("record conflict")
)

// Store provides PostgreSQL persistence with Row-Level Security (RLS) multi-sponsor isolation.
type Store struct {
	db *sql.DB
}

// ValidatePostgresDSN verifies that raw is a non-empty PostgreSQL URI ("postgres://",
// "postgresql://") or libpq keyword/value connection string ("host=... dbname=...") accepted by pgx.
func ValidatePostgresDSN(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("PostgreSQL connection string is required")
	}
	low := strings.ToLower(trimmed)
	if strings.HasPrefix(low, "sqlite:") || low == ":memory:" {
		return errors.New("SQLite is not supported; use a PostgreSQL connection string (postgres:// or host=... dbname=...)")
	}
	hasURI := strings.HasPrefix(low, "postgres://") || strings.HasPrefix(low, "postgresql://")
	hasKV := strings.Contains(trimmed, "=")
	if !hasURI && !hasKV {
		return errors.New("must be a PostgreSQL URI (postgres:// or postgresql://) or keyword/value DSN (host=... dbname=...)")
	}
	if _, err := pgx.ParseConfig(trimmed); err != nil {
		return fmt.Errorf("invalid PostgreSQL DSN: %w", err)
	}
	return nil
}

// Open opens a PostgreSQL database (URI or libpq keyword/value DSN) and runs embedded migrations.
func Open(ctx context.Context, databaseURL string) (*Store, error) {
	trimmed := strings.TrimSpace(databaseURL)
	if err := ValidatePostgresDSN(trimmed); err != nil {
		return nil, fmt.Errorf("unsupported database URL: %w", err)
	}
	db, err := sql.Open("pgx", trimmed)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}

	s := &Store{db: db}
	if err := s.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("run migrations: %w", err)
	}
	return s, nil
}

type sqlQuerier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type txCtxKey struct{}

func (s *Store) q(ctx context.Context) sqlQuerier {
	if tx, ok := ctx.Value(txCtxKey{}).(*sql.Tx); ok && tx != nil {
		return tx
	}
	return s.db
}

// WithoutTx returns a context detached from any active Store transaction so
// out-of-band records (such as governance denial audit logs) survive transaction rollbacks.
func (s *Store) WithoutTx(ctx context.Context) context.Context {
	if _, ok := ctx.Value(txCtxKey{}).(*sql.Tx); !ok {
		return ctx
	}
	return context.WithValue(ctx, txCtxKey{}, (*sql.Tx)(nil))
}

// WithTx executes fn inside a database transaction. If ctx already carries an active
// Store transaction, fn runs inside that existing transaction so nested helpers compose cleanly.
func (s *Store) WithTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if tx, ok := ctx.Value(txCtxKey{}).(*sql.Tx); ok && tx != nil {
		return fn(ctx)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
	}()
	txCtx := context.WithValue(ctx, txCtxKey{}, tx)
	if err := fn(txCtx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// WithSponsorScope runs fn inside a transaction with PostgreSQL Row-Level Security (RLS)
// strictly scoped to sponsorID (SET LOCAL app.rls_bypass = 'off', app.sponsor_id = sponsorID).
func (s *Store) WithSponsorScope(ctx context.Context, sponsorID string, fn func(ctx context.Context) error) error {
	if strings.TrimSpace(sponsorID) == "" {
		return errors.New("sponsor_id is required for RLS sponsor scope")
	}
	return s.WithTx(ctx, func(txCtx context.Context) error {
		if _, err := s.q(txCtx).ExecContext(txCtx, `SELECT set_config('app.rls_bypass', 'off', true), set_config('app.sponsor_id', $1, true)`, sponsorID); err != nil {
			return err
		}
		return fn(txCtx)
	})
}

// CheckRLSEnforcement reports whether database-engine Row-Level Security is active and enforced
// for the current PostgreSQL connection role. Roles with SUPERUSER or BYPASSRLS bypass all RLS
// policies (even FORCE ROW LEVEL SECURITY).
func (s *Store) CheckRLSEnforcement(ctx context.Context) (enforced bool, detail string, err error) {
	var role string
	var rolSuper, rolBypass bool
	err = s.db.QueryRowContext(ctx, `SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&role, &rolSuper, &rolBypass)
	if err != nil {
		return false, "", fmt.Errorf("query pg_roles for current_user: %w", err)
	}
	if rolSuper || rolBypass {
		return false, fmt.Sprintf("postgres role %q has superuser=%t bypassrls=%t (RLS policies are bypassed; connect with a NOSUPERUSER NOBYPASSRLS application role in multi-sponsor production)", role, rolSuper, rolBypass), nil
	}
	return true, fmt.Sprintf("enforced for postgres role %q (NOSUPERUSER NOBYPASSRLS)", role), nil
}

// Close closes the underlying database pool.
func (s *Store) Close() error {
	return s.db.Close()
}

// Ping checks database connectivity for /readyz.
func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// rebind rewrites '?' positional placeholders to PostgreSQL '$1, $2, ...' parameters.
func (s *Store) rebind(q string) string {
	var b strings.Builder
	b.Grow(len(q) + 16)
	idx := 1
	inQuote := false
	for i := 0; i < len(q); i++ {
		if q[i] == '\'' {
			inQuote = !inQuote
			b.WriteByte(q[i])
		} else if q[i] == '?' && !inQuote {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(idx))
			idx++
		} else {
			b.WriteByte(q[i])
		}
	}
	return b.String()
}

const migrationAdvisoryLockID int64 = 728194613

func normalizeIssuer(iss string) string {
	return strings.TrimRight(strings.TrimSpace(iss), "/")
}

func (s *Store) migrate(ctx context.Context) error {
	// Pin a single database session so pg_advisory_lock and pg_advisory_unlock execute on the
	// exact same PostgreSQL backend connection, serializing concurrent startups safely.
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, migrationAdvisoryLockID); err != nil {
		return fmt.Errorf("acquire migration advisory lock: %w", err)
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(unlockCtx, `SELECT pg_advisory_unlock($1)`, migrationAdvisoryLockID)
	}()

	if _, err := conn.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMP NOT NULL)`); err != nil {
		return err
	}
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		version := strings.TrimSuffix(name, ".sql")
		var n int
		if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = $1`, version).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			continue
		}
		sqlBytes, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		ddl := string(sqlBytes)
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if strings.TrimSpace(ddl) != "" {
			if _, err := tx.ExecContext(ctx, ddl); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("migration %s failed: %w", version, err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2)`, version, time.Now().UTC()); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// SetMaxConns configures the PostgreSQL connection pool size.
func (s *Store) SetMaxConns(n int) {
	if n <= 0 {
		return
	}
	s.db.SetMaxOpenConns(n)
	s.db.SetMaxIdleConns(n / 2)
	s.db.SetConnMaxLifetime(30 * time.Minute)
}

// --- Instance State (Global Agent Freeze) ---

func (s *Store) SetInstanceState(ctx context.Context, key, value string) error {
	now := time.Now().UTC()
	q := s.rebind(`INSERT INTO instance_state (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`)
	_, err := s.q(ctx).ExecContext(ctx, q, key, value, now)
	return err
}

func (s *Store) GetInstanceState(ctx context.Context, key string) (string, error) {
	var val string
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(`SELECT value FROM instance_state WHERE key = ?`), key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return val, err
}

// --- Sponsors ---

const sponsorSelectCols = `id, oidc_issuer, external_ref, display_name, email, public_actor_id, external_handle, external_actor_uri, status, max_agents, webhook_url, webhook_secret_enc, created_at, updated_at`

func (s *Store) CreateSponsor(ctx context.Context, sp *Sponsor) error {
	now := time.Now().UTC()
	if sp.CreatedAt.IsZero() {
		sp.CreatedAt = now
	}
	sp.UpdatedAt = now
	if sp.Status == "" {
		sp.Status = "active"
	}
	if sp.MaxAgents <= 0 {
		sp.MaxAgents = 5
	}
	sp.OIDCIssuer = normalizeIssuer(sp.OIDCIssuer)
	var extRef any
	if sp.ExternalRef != "" {
		extRef = sp.ExternalRef
	}
	q := s.rebind(`INSERT INTO sponsors (id, oidc_issuer, external_ref, display_name, email, public_actor_id, external_handle, external_actor_uri, status, max_agents, webhook_url, webhook_secret_enc, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err := s.q(ctx).ExecContext(ctx, q,
		sp.ID, sp.OIDCIssuer, extRef, sp.DisplayName, sp.Email, sp.PublicActorID, sp.ExternalHandle, sp.ExternalActorURI,
		sp.Status, sp.MaxAgents, sp.WebhookURL, sp.WebhookSecretEnc, sp.CreatedAt, sp.UpdatedAt,
	)
	return mapDBErr(err)
}

func (s *Store) GetSponsorByID(ctx context.Context, id string) (*Sponsor, error) {
	return s.scanSponsor(s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT `+sponsorSelectCols+` FROM sponsors WHERE id = ?`), id))
}

// LockSponsorForUpdate locks and returns the sponsor row inside an active transaction to serialize agent limit checks.
func (s *Store) LockSponsorForUpdate(ctx context.Context, id string) (*Sponsor, error) {
	return s.scanSponsor(s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT `+sponsorSelectCols+` FROM sponsors WHERE id = ? FOR UPDATE`), id))
}

// GetSponsorByIssuerAndExternalRef looks up a sponsor by (oidc_issuer, external_ref).
// When allowUnscopedFallback is true (single-issuer deployments upgrading from pre-0.2 rows),
// an unscoped legacy row with oidc_issuer = ” also matches.
func (s *Store) GetSponsorByIssuerAndExternalRef(ctx context.Context, issuer, ref string, allowUnscopedFallback bool) (*Sponsor, error) {
	iss := normalizeIssuer(issuer)
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, ErrNotFound
	}
	if iss == "" {
		return s.scanSponsor(s.q(ctx).QueryRowContext(ctx, s.rebind(
			`SELECT `+sponsorSelectCols+` FROM sponsors WHERE external_ref = ? AND oidc_issuer = ''`), ref))
	}
	if allowUnscopedFallback {
		return s.scanSponsor(s.q(ctx).QueryRowContext(ctx, s.rebind(
			`SELECT `+sponsorSelectCols+` FROM sponsors
			 WHERE external_ref = ? AND (oidc_issuer = ? OR oidc_issuer = '')
			 ORDER BY CASE WHEN oidc_issuer = ? THEN 0 ELSE 1 END
			 LIMIT 1`), ref, iss, iss))
	}
	return s.scanSponsor(s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT `+sponsorSelectCols+` FROM sponsors WHERE oidc_issuer = ? AND external_ref = ?`), iss, ref))
}

func (s *Store) GetSponsorByExternalRef(ctx context.Context, ref string) (*Sponsor, error) {
	return s.GetSponsorByIssuerAndExternalRef(ctx, "", ref, false)
}

func (s *Store) UpdateSponsorProfile(ctx context.Context, sp *Sponsor) error {
	sp.UpdatedAt = time.Now().UTC()
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE sponsors SET display_name = ?, email = ?, external_handle = ?, external_actor_uri = ?, webhook_url = ?, updated_at = ? WHERE id = ?`),
		sp.DisplayName, sp.Email, sp.ExternalHandle, sp.ExternalActorURI, sp.WebhookURL, sp.UpdatedAt, sp.ID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateSponsorOIDC(ctx context.Context, sponsorID, oidcIssuer, externalRef string) error {
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE sponsors SET oidc_issuer = ?, external_ref = ?, updated_at = ? WHERE id = ?`),
		normalizeIssuer(oidcIssuer), strings.TrimSpace(externalRef), time.Now().UTC(), sponsorID)
	if err != nil {
		return mapDBErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateSponsorStatus(ctx context.Context, sponsorID, status string) error {
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE sponsors SET status = ?, updated_at = ? WHERE id = ?`),
		status, time.Now().UTC(), sponsorID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) SetSponsorPublicActor(ctx context.Context, sponsorID, actorID string) error {
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE sponsors SET public_actor_id = ?, updated_at = ? WHERE id = ?`),
		actorID, time.Now().UTC(), sponsorID)
	return err
}

func (s *Store) CountAgentsBySponsor(ctx context.Context, sponsorID string) (int, error) {
	var n int
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT COUNT(*) FROM actors WHERE sponsor_id = ? AND kind = 'agent' AND status != 'retired'`),
		sponsorID).Scan(&n)
	return n, err
}

func (s *Store) scanSponsor(row *sql.Row) (*Sponsor, error) {
	var sp Sponsor
	var extRef sql.NullString
	err := row.Scan(
		&sp.ID, &sp.OIDCIssuer, &extRef, &sp.DisplayName, &sp.Email, &sp.PublicActorID, &sp.ExternalHandle, &sp.ExternalActorURI,
		&sp.Status, &sp.MaxAgents, &sp.WebhookURL, &sp.WebhookSecretEnc, &sp.CreatedAt, &sp.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sp.ExternalRef = extRef.String
	return &sp, nil
}

// --- Actors ---

func (s *Store) CreateActor(ctx context.Context, a *Actor) error {
	now := time.Now().UTC()
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now
	}
	a.UpdatedAt = now
	if a.Status == "" {
		a.Status = "active"
	}
	if a.SponsorVisibility == "" {
		a.SponsorVisibility = "private"
	}
	a.OIDCIssuer = normalizeIssuer(a.OIDCIssuer)
	fieldsJSON, _ := json.Marshal(a.Fields)
	akaJSON, _ := json.Marshal(a.AlsoKnownAs)
	pinnedJSON, _ := json.Marshal(a.PinnedNoteIDs)
	if len(a.PinnedNoteIDs) == 0 {
		pinnedJSON = []byte("[]")
	}
	govJSON, _ := json.Marshal(a.Governance)

	var sponsorID any
	if a.SponsorID != "" {
		sponsorID = a.SponsorID
	}
	var oidcClientID any
	if a.OIDCClientID != "" {
		oidcClientID = a.OIDCClientID
	}

	q := s.rebind(`INSERT INTO actors (
		id, handle, kind, sponsor_id, sponsor_visibility, oidc_issuer, oidc_client_id,
		display_name, bio, fields_json, avatar_content_type, avatar_etag,
		rsa_private_key_enc, rsa_public_key_pem, public_key_uri,
		also_known_as_json, pinned_note_ids_json, moved_to_uri, status, manually_approves_followers,
		governance_json, webhook_url, webhook_secret_enc, attestation_expires_at,
		created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err := s.q(ctx).ExecContext(ctx, q,
		a.ID, strings.ToLower(a.Handle), a.Kind, sponsorID, a.SponsorVisibility, a.OIDCIssuer, oidcClientID,
		a.DisplayName, a.Bio, string(fieldsJSON), a.AvatarContentType, a.AvatarETag,
		a.RSAPrivateKeyEnc, a.RSAPublicKeyPEM, a.PublicKeyURI,
		string(akaJSON), string(pinnedJSON), a.MovedToURI, a.Status, boolToInt(a.ManuallyApprovesFollowers),
		string(govJSON), a.WebhookURL, a.WebhookSecretEnc, a.AttestationExpiresAt,
		a.CreatedAt, a.UpdatedAt,
	)
	return mapDBErr(err)
}

const actorSelectCols = `id, handle, kind, sponsor_id, sponsor_visibility, oidc_issuer, oidc_client_id,
	display_name, bio, fields_json, avatar_content_type, avatar_etag,
	rsa_private_key_enc, rsa_public_key_pem, public_key_uri,
	also_known_as_json, pinned_note_ids_json, moved_to_uri, status, manually_approves_followers,
	governance_json, webhook_url, webhook_secret_enc, attestation_expires_at,
	created_at, updated_at`

const actorSelectColsQualified = `a.id, a.handle, a.kind, a.sponsor_id, a.sponsor_visibility, a.oidc_issuer, a.oidc_client_id,
	a.display_name, a.bio, a.fields_json, a.avatar_content_type, a.avatar_etag,
	a.rsa_private_key_enc, a.rsa_public_key_pem, a.public_key_uri,
	a.also_known_as_json, a.pinned_note_ids_json, a.moved_to_uri, a.status, a.manually_approves_followers,
	a.governance_json, a.webhook_url, a.webhook_secret_enc, a.attestation_expires_at,
	a.created_at, a.updated_at`

func (s *Store) GetActorByHandle(ctx context.Context, handle string) (*Actor, error) {
	return s.scanActorRow(s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT `+actorSelectCols+` FROM actors WHERE handle = ?`), strings.ToLower(strings.TrimSpace(handle))))
}

func (s *Store) GetActorByID(ctx context.Context, id string) (*Actor, error) {
	return s.scanActorRow(s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT `+actorSelectCols+` FROM actors WHERE id = ?`), id))
}

// LockActorForUpdate locks and returns the actor row inside an active transaction to serialize status and rate-limit checks.
func (s *Store) LockActorForUpdate(ctx context.Context, id string) (*Actor, error) {
	return s.scanActorRow(s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT `+actorSelectCols+` FROM actors WHERE id = ? FOR UPDATE`), id))
}

// GetActorByIssuerAndClientID looks up an agent actor by (oidc_issuer, oidc_client_id).
// When allowUnscopedFallback is true (single-issuer deployments upgrading from pre-0.2 rows),
// an unscoped legacy row with oidc_issuer = ” also matches.
func (s *Store) GetActorByIssuerAndClientID(ctx context.Context, issuer, clientID string, allowUnscopedFallback bool) (*Actor, error) {
	iss := normalizeIssuer(issuer)
	clientID = strings.TrimSpace(clientID)
	if clientID == "" {
		return nil, ErrNotFound
	}
	if iss == "" {
		return s.scanActorRow(s.q(ctx).QueryRowContext(ctx, s.rebind(
			`SELECT `+actorSelectCols+` FROM actors WHERE oidc_client_id = ? AND oidc_issuer = ''`), clientID))
	}
	if allowUnscopedFallback {
		return s.scanActorRow(s.q(ctx).QueryRowContext(ctx, s.rebind(
			`SELECT `+actorSelectCols+` FROM actors
			 WHERE oidc_client_id = ? AND (oidc_issuer = ? OR oidc_issuer = '')
			 ORDER BY CASE WHEN oidc_issuer = ? THEN 0 ELSE 1 END
			 LIMIT 1`), clientID, iss, iss))
	}
	return s.scanActorRow(s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT `+actorSelectCols+` FROM actors WHERE oidc_issuer = ? AND oidc_client_id = ?`), iss, clientID))
}

func (s *Store) GetActorByOIDCClientID(ctx context.Context, clientID string) (*Actor, error) {
	return s.GetActorByIssuerAndClientID(ctx, "", clientID, false)
}

func (s *Store) ListActors(ctx context.Context, kind string, status string, limit int) ([]*Actor, error) {
	return s.ListActorsPage(ctx, kind, status, limit, 0)
}

func (s *Store) ListActorsPage(ctx context.Context, kind string, status string, limit int, offset int) ([]*Actor, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	var conds []string
	var args []any
	if kind != "" {
		conds = append(conds, "kind = ?")
		args = append(args, kind)
	}
	if status != "" {
		conds = append(conds, "status = ?")
		args = append(args, status)
	}
	q := "SELECT " + actorSelectCols + " FROM actors"
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY created_at DESC, handle ASC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := s.q(ctx).QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*Actor, 0)
	for rows.Next() {
		a, err := scanActorScanner(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) CountActors(ctx context.Context, kind string, status string) (int, error) {
	var conds []string
	var args []any
	if kind != "" {
		conds = append(conds, "kind = ?")
		args = append(args, kind)
	}
	if status != "" {
		conds = append(conds, "status = ?")
		args = append(args, status)
	}
	q := "SELECT COUNT(*) FROM actors"
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	var total int
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(q), args...).Scan(&total)
	return total, err
}

func (s *Store) ListSponsoredAgents(ctx context.Context, sponsorID string, publicOnly bool) ([]*Actor, error) {
	q := "SELECT " + actorSelectCols + " FROM actors WHERE sponsor_id = ? AND kind = 'agent' AND status != 'retired'"
	if publicOnly {
		q += " AND sponsor_visibility = 'public'"
	}
	q += " ORDER BY handle ASC"
	rows, err := s.q(ctx).QueryContext(ctx, s.rebind(q), sponsorID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*Actor, 0)
	for rows.Next() {
		a, err := scanActorScanner(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ErrActorNotActive is returned when a self-service actor mutation fails because the actor is no longer active.
var ErrActorNotActive = errors.New("actor is not active")

// UpdateActorProfile updates ONLY mutable profile fields, leaving status, governance, sponsor, avatar, and pins untouched.
// When requireActive is true (self-service agent edits), the SQL update also enforces status = 'active' atomically.
func (s *Store) UpdateActorProfile(ctx context.Context, a *Actor, requireActive bool) error {
	a.UpdatedAt = time.Now().UTC()
	fieldsJSON, _ := json.Marshal(a.Fields)
	akaJSON, _ := json.Marshal(a.AlsoKnownAs)

	q := `UPDATE actors SET
		sponsor_visibility = ?,
		display_name = ?, bio = ?, fields_json = ?,
		also_known_as_json = ?,
		manually_approves_followers = ?,
		updated_at = ?
		WHERE id = ?`
	if requireActive {
		q += ` AND status = 'active'`
	}
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(q),
		a.SponsorVisibility,
		a.DisplayName, a.Bio, string(fieldsJSON),
		string(akaJSON),
		boolToInt(a.ManuallyApprovesFollowers),
		a.UpdatedAt, a.ID,
	)
	if err != nil {
		return mapDBErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		if requireActive {
			if _, lookupErr := s.GetActorByID(ctx, a.ID); lookupErr == nil {
				return ErrActorNotActive
			}
		}
		return ErrNotFound
	}
	return nil
}

// UpdateActorStatus updates ONLY an actor's lifecycle status.
func (s *Store) UpdateActorStatus(ctx context.Context, actorID, status string) error {
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE actors SET status = ?, updated_at = ? WHERE id = ?`),
		status, time.Now().UTC(), actorID)
	if err != nil {
		return mapDBErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ExpireActorAttestation atomically transitions an active actor to paused if its attestation lease has expired.
func (s *Store) ExpireActorAttestation(ctx context.Context, actorID string, now time.Time) error {
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE actors SET status = 'paused', updated_at = ?
		 WHERE id = ? AND status = 'active' AND attestation_expires_at IS NOT NULL AND attestation_expires_at < ?`),
		now, actorID, now)
	return mapDBErr(err)
}

// UpdateActorGovernance updates ONLY an actor's governance_json column.
func (s *Store) UpdateActorGovernance(ctx context.Context, actorID string, gov GovernancePolicy) error {
	govJSON, _ := json.Marshal(gov)
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE actors SET governance_json = ?, updated_at = ? WHERE id = ?`),
		string(govJSON), time.Now().UTC(), actorID)
	if err != nil {
		return mapDBErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateActorAvatar updates ONLY an actor's avatar metadata columns.
func (s *Store) UpdateActorAvatar(ctx context.Context, actorID, contentType, etag string, requireActive bool) error {
	q := `UPDATE actors SET avatar_content_type = ?, avatar_etag = ?, updated_at = ? WHERE id = ?`
	if requireActive {
		q += ` AND status = 'active'`
	}
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(q), contentType, etag, time.Now().UTC(), actorID)
	if err != nil {
		return mapDBErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		if requireActive {
			if _, lookupErr := s.GetActorByID(ctx, actorID); lookupErr == nil {
				return ErrActorNotActive
			}
		}
		return ErrNotFound
	}
	return nil
}

// UpdateActorPins updates ONLY an actor's pinned_note_ids_json column.
func (s *Store) UpdateActorPins(ctx context.Context, actorID string, pinnedIDs []string, requireActive bool) error {
	pinnedJSON, _ := json.Marshal(pinnedIDs)
	if len(pinnedIDs) == 0 {
		pinnedJSON = []byte("[]")
	}
	q := `UPDATE actors SET pinned_note_ids_json = ?, updated_at = ? WHERE id = ?`
	if requireActive {
		q += ` AND status = 'active'`
	}
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(q), string(pinnedJSON), time.Now().UTC(), actorID)
	if err != nil {
		return mapDBErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		if requireActive {
			if _, lookupErr := s.GetActorByID(ctx, actorID); lookupErr == nil {
				return ErrActorNotActive
			}
		}
		return ErrNotFound
	}
	return nil
}

// UpdateActorSponsor updates ONLY an actor's sponsor_id column.
func (s *Store) UpdateActorSponsor(ctx context.Context, actorID, sponsorID string) error {
	var sid any
	if sponsorID != "" {
		sid = sponsorID
	}
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE actors SET sponsor_id = ?, updated_at = ? WHERE id = ?`),
		sid, time.Now().UTC(), actorID)
	if err != nil {
		return mapDBErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateActorOIDC updates ONLY an actor's oidc_issuer and oidc_client_id columns.
func (s *Store) UpdateActorOIDC(ctx context.Context, actorID, oidcIssuer, oidcClientID string) error {
	var cid any
	if c := strings.TrimSpace(oidcClientID); c != "" {
		cid = c
	}
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE actors SET oidc_issuer = ?, oidc_client_id = ?, updated_at = ? WHERE id = ?`),
		normalizeIssuer(oidcIssuer), cid, time.Now().UTC(), actorID)
	if err != nil {
		return mapDBErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateActorMovedTo updates ONLY an actor's moved_to_uri column.
func (s *Store) UpdateActorMovedTo(ctx context.Context, actorID, movedToURI string) error {
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE actors SET moved_to_uri = ?, updated_at = ? WHERE id = ?`),
		movedToURI, time.Now().UTC(), actorID)
	if err != nil {
		return mapDBErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateActor overwrites an entire actor row; intended ONLY for offline migration importers.
// Live request handlers MUST use narrow UpdateActor* methods so concurrent mutations never clobber status or governance.
func (s *Store) UpdateActor(ctx context.Context, a *Actor) error {
	a.UpdatedAt = time.Now().UTC()
	a.OIDCIssuer = normalizeIssuer(a.OIDCIssuer)
	fieldsJSON, _ := json.Marshal(a.Fields)
	akaJSON, _ := json.Marshal(a.AlsoKnownAs)
	pinnedJSON, _ := json.Marshal(a.PinnedNoteIDs)
	if len(a.PinnedNoteIDs) == 0 {
		pinnedJSON = []byte("[]")
	}
	govJSON, _ := json.Marshal(a.Governance)

	var sponsorID any
	if a.SponsorID != "" {
		sponsorID = a.SponsorID
	}
	var oidcClientID any
	if a.OIDCClientID != "" {
		oidcClientID = a.OIDCClientID
	}

	q := s.rebind(`UPDATE actors SET
		sponsor_id = ?, sponsor_visibility = ?, oidc_issuer = ?, oidc_client_id = ?,
		display_name = ?, bio = ?, fields_json = ?,
		avatar_content_type = ?, avatar_etag = ?,
		also_known_as_json = ?, pinned_note_ids_json = ?, moved_to_uri = ?, status = ?,
		manually_approves_followers = ?, governance_json = ?,
		webhook_url = ?, webhook_secret_enc = ?, attestation_expires_at = ?,
		updated_at = ?
		WHERE id = ?`)
	res, err := s.q(ctx).ExecContext(ctx, q,
		sponsorID, a.SponsorVisibility, a.OIDCIssuer, oidcClientID,
		a.DisplayName, a.Bio, string(fieldsJSON),
		a.AvatarContentType, a.AvatarETag,
		string(akaJSON), string(pinnedJSON), a.MovedToURI, a.Status,
		boolToInt(a.ManuallyApprovesFollowers), string(govJSON),
		a.WebhookURL, a.WebhookSecretEnc, a.AttestationExpiresAt,
		a.UpdatedAt, a.ID,
	)
	if err != nil {
		return mapDBErr(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CascadeSponsorAgentStatus(ctx context.Context, sponsorID, fromStatus, toStatus string) (int64, error) {
	q := s.rebind(`UPDATE actors SET status = ?, updated_at = ? WHERE sponsor_id = ? AND kind = 'agent' AND status = ?`)
	res, err := s.q(ctx).ExecContext(ctx, q, toStatus, time.Now().UTC(), sponsorID, fromStatus)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) CancelPendingDeliveriesForSponsor(ctx context.Context, sponsorID string) error {
	q := s.rebind(`UPDATE delivery_jobs SET status = 'dead_letter', last_error = 'sponsor_suspended', updated_at = ?
		WHERE status = 'pending' AND local_actor_id IN (SELECT id FROM actors WHERE sponsor_id = ?)`)
	_, err := s.q(ctx).ExecContext(ctx, q, time.Now().UTC(), sponsorID)
	return err
}

func (s *Store) RetireHandle(ctx context.Context, rh *RetiredHandle) error {
	if rh.RetiredAt.IsZero() {
		rh.RetiredAt = time.Now().UTC()
	}
	q := s.rebind(`INSERT INTO retired_handles (handle, actor_uri, reason, retired_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(handle) DO NOTHING`)
	_, err := s.q(ctx).ExecContext(ctx, q, strings.ToLower(rh.Handle), rh.ActorURI, rh.Reason, rh.RetiredAt)
	return err
}

func (s *Store) GetRetiredHandle(ctx context.Context, handle string) (*RetiredHandle, error) {
	var rh RetiredHandle
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT handle, actor_uri, reason, retired_at FROM retired_handles WHERE handle = ?`),
		strings.ToLower(strings.TrimSpace(handle))).Scan(&rh.Handle, &rh.ActorURI, &rh.Reason, &rh.RetiredAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &rh, err
}

type rowScanner interface {
	Scan(dest ...any) error
}

func (s *Store) scanActorRow(row *sql.Row) (*Actor, error) {
	a, err := scanActorScanner(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

func scanActorScanner(row rowScanner) (*Actor, error) {
	var a Actor
	var sponsorID, oidcClientID sql.NullString
	var fieldsRaw, akaRaw, pinnedRaw, govRaw string
	var manualInt int
	var attExp sql.NullTime
	err := row.Scan(
		&a.ID, &a.Handle, &a.Kind, &sponsorID, &a.SponsorVisibility, &a.OIDCIssuer, &oidcClientID,
		&a.DisplayName, &a.Bio, &fieldsRaw, &a.AvatarContentType, &a.AvatarETag,
		&a.RSAPrivateKeyEnc, &a.RSAPublicKeyPEM, &a.PublicKeyURI,
		&akaRaw, &pinnedRaw, &a.MovedToURI, &a.Status, &manualInt,
		&govRaw, &a.WebhookURL, &a.WebhookSecretEnc, &attExp,
		&a.CreatedAt, &a.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	a.SponsorID = sponsorID.String
	a.OIDCClientID = oidcClientID.String
	a.ManuallyApprovesFollowers = manualInt != 0
	if attExp.Valid {
		t := attExp.Time
		a.AttestationExpiresAt = &t
	}
	_ = json.Unmarshal([]byte(fieldsRaw), &a.Fields)
	_ = json.Unmarshal([]byte(akaRaw), &a.AlsoKnownAs)
	if pinnedRaw != "" && pinnedRaw != "[]" {
		_ = json.Unmarshal([]byte(pinnedRaw), &a.PinnedNoteIDs)
	}
	a.Governance = DefaultAgentGovernance()
	if govRaw != "" && govRaw != "{}" {
		_ = json.Unmarshal([]byte(govRaw), &a.Governance)
	}
	return &a, nil
}

// --- Actor Tokens ---

func (s *Store) CreateActorToken(ctx context.Context, tok *ActorToken) error {
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now().UTC()
	}
	scopesJSON, _ := json.Marshal(tok.Scopes)
	q := s.rebind(`INSERT INTO actor_tokens (id, actor_id, name, token_hash, scopes_json, expires_at, revoked_at, last_used_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err := s.q(ctx).ExecContext(ctx, q,
		tok.ID, tok.ActorID, tok.Name, tok.TokenHash, string(scopesJSON),
		tok.ExpiresAt, tok.RevokedAt, tok.LastUsedAt, tok.CreatedAt,
	)
	return mapDBErr(err)
}

func (s *Store) GetActorTokenByHash(ctx context.Context, hashHex string) (*ActorToken, error) {
	var tok ActorToken
	var scopesRaw string
	var exp, rev, used sql.NullTime
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT id, actor_id, name, token_hash, scopes_json, expires_at, revoked_at, last_used_at, created_at
		 FROM actor_tokens WHERE token_hash = ?`), hashHex).Scan(
		&tok.ID, &tok.ActorID, &tok.Name, &tok.TokenHash, &scopesRaw,
		&exp, &rev, &used, &tok.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(scopesRaw), &tok.Scopes)
	if exp.Valid {
		t := exp.Time
		tok.ExpiresAt = &t
	}
	if rev.Valid {
		t := rev.Time
		tok.RevokedAt = &t
	}
	if used.Valid {
		t := used.Time
		tok.LastUsedAt = &t
	}
	return &tok, nil
}

func (s *Store) TouchActorTokenLastUsed(ctx context.Context, tokenID string, now time.Time) error {
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE actor_tokens SET last_used_at = ? WHERE id = ?`), now.UTC(), tokenID)
	return err
}

func (s *Store) RevokeActorTokens(ctx context.Context, actorID string) error {
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE actor_tokens SET revoked_at = ? WHERE actor_id = ? AND revoked_at IS NULL`),
		time.Now().UTC(), actorID)
	return err
}

func (s *Store) ListActorTokens(ctx context.Context, actorID string) ([]*ActorToken, error) {
	rows, err := s.q(ctx).QueryContext(ctx, s.rebind(
		`SELECT id, actor_id, name, scopes_json, expires_at, revoked_at, last_used_at, created_at
		 FROM actor_tokens WHERE actor_id = ? ORDER BY created_at DESC`), actorID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ActorToken{}
	for rows.Next() {
		var tok ActorToken
		var scopesRaw string
		var exp, rev, used sql.NullTime
		if err := rows.Scan(&tok.ID, &tok.ActorID, &tok.Name, &scopesRaw, &exp, &rev, &used, &tok.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(scopesRaw), &tok.Scopes)
		if exp.Valid {
			t := exp.Time
			tok.ExpiresAt = &t
		}
		if rev.Valid {
			t := rev.Time
			tok.RevokedAt = &t
		}
		if used.Valid {
			t := used.Time
			tok.LastUsedAt = &t
		}
		out = append(out, &tok)
	}
	return out, rows.Err()
}

func (s *Store) RevokeActorTokenByID(ctx context.Context, actorID, tokenID string) (bool, error) {
	now := time.Now().UTC()
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE actor_tokens SET revoked_at = ? WHERE id = ? AND actor_id = ? AND revoked_at IS NULL`),
		now, tokenID, actorID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// --- Remote Actors ---

func (s *Store) UpsertRemoteActor(ctx context.Context, ra *RemoteActor) error {
	if ra.FetchedAt.IsZero() {
		ra.FetchedAt = time.Now().UTC()
	}
	q := s.rebind(`INSERT INTO remote_actors (uri, profile_url, handle, domain, display_name, inbox_uri, shared_inbox_uri, public_key_id, public_key_pem, is_bot, fetched_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(uri) DO UPDATE SET
			profile_url = CASE WHEN excluded.profile_url != '' THEN excluded.profile_url ELSE remote_actors.profile_url END,
			handle = excluded.handle,
			domain = excluded.domain,
			display_name = excluded.display_name,
			inbox_uri = excluded.inbox_uri,
			shared_inbox_uri = excluded.shared_inbox_uri,
			public_key_id = excluded.public_key_id,
			public_key_pem = excluded.public_key_pem,
			is_bot = excluded.is_bot,
			fetched_at = excluded.fetched_at`)
	_, err := s.q(ctx).ExecContext(ctx, q,
		ra.URI, ra.ProfileURL, ra.Handle, ra.Domain, ra.DisplayName, ra.InboxURI, ra.SharedInboxURI,
		ra.PublicKeyID, ra.PublicKeyPEM, boolToInt(ra.IsBot), ra.FetchedAt,
	)
	return err
}

func (s *Store) GetRemoteActorByURI(ctx context.Context, uri string) (*RemoteActor, error) {
	var ra RemoteActor
	var isBotInt int
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT uri, profile_url, handle, domain, display_name, inbox_uri, shared_inbox_uri, public_key_id, public_key_pem, is_bot, fetched_at
		 FROM remote_actors WHERE uri = ?`), uri).Scan(
		&ra.URI, &ra.ProfileURL, &ra.Handle, &ra.Domain, &ra.DisplayName, &ra.InboxURI, &ra.SharedInboxURI,
		&ra.PublicKeyID, &ra.PublicKeyPEM, &isBotInt, &ra.FetchedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ra.IsBot = isBotInt != 0
	return &ra, nil
}

func (s *Store) GetRemoteActorByHandle(ctx context.Context, handle string) (*RemoteActor, error) {
	var ra RemoteActor
	var isBotInt int
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT uri, profile_url, handle, domain, display_name, inbox_uri, shared_inbox_uri, public_key_id, public_key_pem, is_bot, fetched_at
		 FROM remote_actors WHERE handle = ? ORDER BY fetched_at DESC LIMIT 1`), strings.ToLower(strings.TrimSpace(handle))).Scan(
		&ra.URI, &ra.ProfileURL, &ra.Handle, &ra.Domain, &ra.DisplayName, &ra.InboxURI, &ra.SharedInboxURI,
		&ra.PublicKeyID, &ra.PublicKeyPEM, &isBotInt, &ra.FetchedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ra.IsBot = isBotInt != 0
	return &ra, nil
}

// GetRemoteActorByDomainAndUser looks up a cached remote actor by its ActivityPub URI domain
// and username when its WebFinger handle uses a split account domain (e.g. handle @alice@example.com
// with actor URI https://ap.example.com/users/alice and domain ap.example.com).
func (s *Store) GetRemoteActorByDomainAndUser(ctx context.Context, domain, username string) (*RemoteActor, error) {
	domain = strings.TrimSpace(domain)
	user := strings.TrimPrefix(strings.TrimSpace(username), "@")
	if domain == "" || user == "" {
		return nil, ErrNotFound
	}
	escUser := escapeSQLLike(strings.ToLower(user))
	rows, err := s.q(ctx).QueryContext(ctx,
		`SELECT uri, profile_url, handle, domain, display_name, inbox_uri, shared_inbox_uri, public_key_id, public_key_pem, is_bot, fetched_at
		 FROM remote_actors
		 WHERE LOWER(domain) = LOWER($1)
		   AND (
		     LOWER(LTRIM(BTRIM(handle), '@')) LIKE $2 ESCAPE '\'
		     OR LOWER(RTRIM(SPLIT_PART(SPLIT_PART(uri, '#', 1), '?', 1), '/')) LIKE $3 ESCAPE '\'
		     OR LOWER(RTRIM(SPLIT_PART(SPLIT_PART(uri, '#', 1), '?', 1), '/')) LIKE $4 ESCAPE '\'
		   )
		 ORDER BY fetched_at DESC LIMIT 25`,
		domain, escUser+"@%", "%/"+escUser, "%/@"+escUser)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var handleFallback *RemoteActor
	for rows.Next() {
		var ra RemoteActor
		var isBotInt int
		if err := rows.Scan(
			&ra.URI, &ra.ProfileURL, &ra.Handle, &ra.Domain, &ra.DisplayName, &ra.InboxURI, &ra.SharedInboxURI,
			&ra.PublicKeyID, &ra.PublicKeyPEM, &isBotInt, &ra.FetchedAt,
		); err != nil {
			return nil, err
		}
		ra.IsBot = isBotInt != 0
		if remoteActorURIPathMatchesUser(ra.URI, user) {
			return &ra, nil
		}
		if handleFallback == nil && remoteActorHandleMatchesUser(ra.Handle, user) {
			cp := ra
			handleFallback = &cp
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if handleFallback != nil {
		return handleFallback, nil
	}
	return nil, ErrNotFound
}

func escapeSQLLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func remoteActorHandleMatchesUser(handle, user string) bool {
	if user == "" {
		return false
	}
	if h := strings.TrimPrefix(strings.TrimSpace(handle), "@"); h != "" {
		if hUser, hDomain, ok := strings.Cut(h, "@"); ok && hDomain != "" && strings.EqualFold(hUser, user) {
			return true
		}
	}
	return false
}

func remoteActorURIPathMatchesUser(rawURI, user string) bool {
	if user == "" {
		return false
	}
	if u, err := url.Parse(strings.TrimSpace(rawURI)); err == nil && u.Path != "" {
		seg := strings.Trim(u.Path, "/")
		if idx := strings.LastIndex(seg, "/"); idx >= 0 {
			seg = seg[idx+1:]
		}
		seg = strings.TrimPrefix(seg, "@")
		if seg != "" && strings.EqualFold(seg, user) {
			return true
		}
	}
	return false
}

// AcceptOutboundFollowByActivity marks an outbound follow accepted, matching the original Follow activity URI.
func (s *Store) AcceptOutboundFollowByActivity(ctx context.Context, activityURI, remoteActorURI string) (int64, error) {
	activityURI = strings.TrimSpace(activityURI)
	if activityURI == "" {
		return 0, nil
	}
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE follows SET state = 'accepted', updated_at = ? WHERE activity_uri = ? AND remote_actor_uri = ? AND direction = 'outbound'`),
		time.Now().UTC(), activityURI, remoteActorURI)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteOutboundFollowByActivity removes an outbound follow matching the original Follow activity URI.
func (s *Store) DeleteOutboundFollowByActivity(ctx context.Context, activityURI, remoteActorURI string) (int64, error) {
	activityURI = strings.TrimSpace(activityURI)
	if activityURI == "" {
		return 0, nil
	}
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`DELETE FROM follows WHERE activity_uri = ? AND remote_actor_uri = ? AND direction = 'outbound'`),
		activityURI, remoteActorURI)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteInboundFollowByActivity removes an inbound follow, matching the original Follow activity URI.
func (s *Store) DeleteInboundFollowByActivity(ctx context.Context, activityURI, remoteActorURI string) (int64, error) {
	activityURI = strings.TrimSpace(activityURI)
	if activityURI == "" {
		return 0, nil
	}
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`DELETE FROM follows WHERE activity_uri = ? AND remote_actor_uri = ? AND direction = 'inbound'`),
		activityURI, remoteActorURI)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) GetRemoteActorByKeyID(ctx context.Context, keyID string) (*RemoteActor, error) {
	var ra RemoteActor
	var isBotInt int
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT uri, profile_url, handle, domain, display_name, inbox_uri, shared_inbox_uri, public_key_id, public_key_pem, is_bot, fetched_at
		 FROM remote_actors WHERE public_key_id = ?`), keyID).Scan(
		&ra.URI, &ra.ProfileURL, &ra.Handle, &ra.Domain, &ra.DisplayName, &ra.InboxURI, &ra.SharedInboxURI,
		&ra.PublicKeyID, &ra.PublicKeyPEM, &isBotInt, &ra.FetchedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ra.IsBot = isBotInt != 0
	return &ra, nil
}

// --- Follows ---

func (s *Store) UpsertFollow(ctx context.Context, f *Follow) error {
	now := time.Now().UTC()
	if f.CreatedAt.IsZero() {
		f.CreatedAt = now
	}
	if f.UpdatedAt.IsZero() {
		f.UpdatedAt = f.CreatedAt
	}
	q := s.rebind(`INSERT INTO follows (id, local_actor_id, remote_actor_uri, direction, activity_uri, state, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(local_actor_id, remote_actor_uri, direction) DO UPDATE SET
			activity_uri = excluded.activity_uri,
			state = excluded.state,
			updated_at = ?`)
	_, err := s.q(ctx).ExecContext(ctx, q,
		f.ID, f.LocalActorID, f.RemoteActorURI, f.Direction, f.ActivityURI, f.State, f.CreatedAt, f.UpdatedAt, now,
	)
	return err
}

func (s *Store) DeleteFollow(ctx context.Context, localActorID, remoteActorURI, direction string) error {
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`DELETE FROM follows WHERE local_actor_id = ? AND remote_actor_uri = ? AND direction = ?`),
		localActorID, remoteActorURI, direction)
	return err
}

func (s *Store) ListFollows(ctx context.Context, localActorID, direction, state string) ([]*Follow, error) {
	q := `SELECT id, local_actor_id, remote_actor_uri, direction, activity_uri, state, created_at, updated_at
		  FROM follows WHERE local_actor_id = ? AND direction = ?`
	args := []any{localActorID, direction}
	if state != "" {
		q += " AND state = ?"
		args = append(args, state)
	}
	q += " ORDER BY created_at DESC"
	rows, err := s.q(ctx).QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*Follow, 0)
	for rows.Next() {
		var f Follow
		if err := rows.Scan(&f.ID, &f.LocalActorID, &f.RemoteActorURI, &f.Direction, &f.ActivityURI, &f.State, &f.CreatedAt, &f.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, &f)
	}
	return out, rows.Err()
}

func (s *Store) CountFollows(ctx context.Context, localActorID, direction string) (int, error) {
	var n int
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT COUNT(*) FROM follows WHERE local_actor_id = ? AND direction = ? AND state = 'accepted'`),
		localActorID, direction).Scan(&n)
	return n, err
}

func (s *Store) HasFollow(ctx context.Context, localActorID, remoteActorURI, direction string) (bool, error) {
	var n int
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT COUNT(*) FROM follows WHERE local_actor_id = ? AND remote_actor_uri = ? AND direction = ? AND state = 'accepted'`),
		localActorID, remoteActorURI, direction).Scan(&n)
	return n > 0, err
}

// GetFollow returns a specific follow row for (localActorID, remoteActorURI, direction).
func (s *Store) GetFollow(ctx context.Context, localActorID, remoteActorURI, direction string) (*Follow, error) {
	var f Follow
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT id, local_actor_id, remote_actor_uri, direction, activity_uri, state, created_at, updated_at
		 FROM follows WHERE local_actor_id = ? AND remote_actor_uri = ? AND direction = ?`),
		localActorID, remoteActorURI, direction).Scan(
		&f.ID, &f.LocalActorID, &f.RemoteActorURI, &f.Direction, &f.ActivityURI, &f.State, &f.CreatedAt, &f.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &f, err
}

// MigrateRemoteFollows updates follow rows when a remote actor moves to a new URI (skipping duplicates).
func (s *Store) MigrateRemoteFollows(ctx context.Context, oldRemoteURI, newRemoteURI string) (int64, error) {
	// Delete old rows that would collide with an already-existing follow for newRemoteURI.
	_, _ = s.q(ctx).ExecContext(ctx, s.rebind(
		`DELETE FROM follows WHERE remote_actor_uri = ? AND EXISTS (
			SELECT 1 FROM follows f2 WHERE f2.local_actor_id = follows.local_actor_id
			AND f2.direction = follows.direction AND f2.remote_actor_uri = ?
		)`), oldRemoteURI, newRemoteURI)
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE follows SET remote_actor_uri = ?, updated_at = ? WHERE remote_actor_uri = ?`),
		newRemoteURI, time.Now().UTC(), oldRemoteURI)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// --- Notes ---

func (s *Store) CreateNote(ctx context.Context, n *Note) error {
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now().UTC()
	} else {
		n.CreatedAt = n.CreatedAt.UTC()
	}
	if n.ConversationURI == "" && n.InReplyToURI == "" {
		n.ConversationURI = n.URI
	}
	mentionsJSON, _ := json.Marshal(n.Mentions)
	if len(n.Mentions) == 0 {
		mentionsJSON = []byte("[]")
	}
	attachmentsJSON, _ := json.Marshal(n.Attachments)
	if len(n.Attachments) == 0 {
		attachmentsJSON = []byte("[]")
	}
	var localID, recipID any
	if n.LocalActorID != "" {
		localID = n.LocalActorID
	}
	if n.RecipientActorID != "" {
		recipID = n.RecipientActorID
	}
	q := s.rebind(`INSERT INTO notes (
		id, uri, actor_uri, local_actor_id, recipient_actor_id, direction, visibility,
		in_reply_to_uri, conversation_uri, directly_addressed,
		content_html, content_text, summary_cw, mentions_json, attachments_json,
		bot_hop_count, sender_is_bot, trust_tier, signature_verified, raw_activity_json, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err := s.q(ctx).ExecContext(ctx, q,
		n.ID, n.URI, n.ActorURI, localID, recipID, n.Direction, n.Visibility,
		n.InReplyToURI, n.ConversationURI, n.DirectlyAddressed,
		n.ContentHTML, n.ContentText, n.SummaryCW, string(mentionsJSON), string(attachmentsJSON),
		n.BotHopCount, boolToInt(n.SenderIsBot), n.TrustTier, boolToInt(n.SignatureVerified),
		n.RawActivityJSON, n.CreatedAt,
	)
	return mapDBErr(err)
}

const noteSelectCols = `id, uri, actor_uri, local_actor_id, recipient_actor_id, direction, visibility,
	in_reply_to_uri, conversation_uri, directly_addressed,
	content_html, content_text, summary_cw, mentions_json, attachments_json,
	bot_hop_count, sender_is_bot, trust_tier, signature_verified, raw_activity_json, created_at`

const noteSelectColsQualified = `n.id, n.uri, n.actor_uri, n.local_actor_id, n.recipient_actor_id, n.direction, n.visibility,
	n.in_reply_to_uri, n.conversation_uri, n.directly_addressed,
	n.content_html, n.content_text, n.summary_cw, n.mentions_json, n.attachments_json,
	n.bot_hop_count, n.sender_is_bot, n.trust_tier, n.signature_verified, n.raw_activity_json, n.created_at`

func (s *Store) GetNoteByID(ctx context.Context, id string) (*Note, error) {
	return s.scanNoteRow(s.q(ctx).QueryRowContext(ctx, s.rebind(`SELECT `+noteSelectCols+` FROM notes WHERE id = ?`), id))
}

func (s *Store) GetNoteByURI(ctx context.Context, uri string) (*Note, error) {
	return s.scanNoteRow(s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT `+noteSelectCols+` FROM notes WHERE uri = ?
		 ORDER BY CASE direction WHEN 'outbound' THEN 0 WHEN 'local' THEN 1 ELSE 2 END, created_at ASC LIMIT 1`), uri))
}

// GetNoteByURIForRecipient returns the specific note copy delivered to recipientActorID.
func (s *Store) GetNoteByURIForRecipient(ctx context.Context, uri, recipientActorID string) (*Note, error) {
	return s.scanNoteRow(s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT `+noteSelectCols+` FROM notes WHERE uri = ? AND recipient_actor_id = ? LIMIT 1`),
		uri, recipientActorID))
}

// DeleteRemoteNote deletes inbound copies of a note, only when the requesting remote actor authored it.
func (s *Store) DeleteRemoteNote(ctx context.Context, uri, actorURI string) (int64, error) {
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`DELETE FROM notes WHERE uri = ? AND actor_uri = ? AND direction = 'inbound'`), uri, actorURI)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PurgeRemoteActor removes cached follows, inbound notes, and the remote_actors row when a verified remote actor deletes itself.
func (s *Store) PurgeRemoteActor(ctx context.Context, remoteActorURI string) error {
	if remoteActorURI == "" {
		return nil
	}
	_, _ = s.q(ctx).ExecContext(ctx, s.rebind(`DELETE FROM follows WHERE remote_actor_uri = ?`), remoteActorURI)
	_, _ = s.q(ctx).ExecContext(ctx, s.rebind(`DELETE FROM notes WHERE actor_uri = ? AND direction = 'inbound'`), remoteActorURI)
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(`DELETE FROM remote_actors WHERE uri = ?`), remoteActorURI)
	return err
}

// UpdateRemoteNote updates inbound copies of a note authored by actorURI.
func (s *Store) UpdateRemoteNote(ctx context.Context, uri, actorURI, contentHTML, contentText, summaryCW string, mentions []string) (int64, error) {
	mentionsJSON, _ := json.Marshal(mentions)
	if len(mentions) == 0 {
		mentionsJSON = []byte("[]")
	}
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE notes SET content_html = ?, content_text = ?, summary_cw = ?, mentions_json = ?
		 WHERE uri = ? AND actor_uri = ? AND direction = 'inbound'`),
		contentHTML, contentText, summaryCW, string(mentionsJSON), uri, actorURI)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListInboundNotes returns inbound notes for idempotent plain-text and mention backfill.
func (s *Store) ListInboundNotes(ctx context.Context) ([]*Note, error) {
	q := `SELECT ` + noteSelectCols + ` FROM notes WHERE direction = 'inbound' ORDER BY created_at ASC`
	return s.queryNotes(ctx, q)
}

// UpdateInboundNoteParsed updates re-parsed plain text and canonical mentions on an inbound note row.
func (s *Store) UpdateInboundNoteParsed(ctx context.Context, id, contentText string, mentions []string) error {
	mentionsJSON, _ := json.Marshal(mentions)
	if len(mentions) == 0 {
		mentionsJSON = []byte("[]")
	}
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE notes SET content_text = ?, mentions_json = ? WHERE id = ? AND direction = 'inbound'`),
		contentText, string(mentionsJSON), id)
	return err
}

func (s *Store) DeleteNoteByURI(ctx context.Context, uri string) error {
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(`DELETE FROM notes WHERE uri = ?`), uri)
	return err
}

func (s *Store) ListPublicOutboxNotes(ctx context.Context, localActorID string, limit, offset int) ([]*Note, error) {
	return s.ListPublicOutboxNotesFiltered(ctx, localActorID, "replies", limit, offset)
}

// ListPublicOutboxNotesFiltered lists an actor's public/unlisted outbound notes filtered by profile tab:
//   - "posts":   top-level posts only (in_reply_to_uri = ”)
//   - "media":   posts with at least one attachment
//   - "replies" (or default): all public/unlisted posts and replies
func (s *Store) ListPublicOutboxNotesFiltered(ctx context.Context, localActorID, tab string, limit, offset int) ([]*Note, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	if offset < 0 {
		offset = 0
	}
	extra := ""
	switch strings.ToLower(strings.TrimSpace(tab)) {
	case "posts":
		extra = " AND in_reply_to_uri = ''"
	case "media":
		extra = " AND attachments_json != '' AND attachments_json != '[]'"
	}
	q := s.rebind(`SELECT ` + noteSelectCols + ` FROM notes
		WHERE local_actor_id = ? AND direction IN ('outbound', 'local') AND visibility IN ('public', 'unlisted')` + extra + `
		ORDER BY created_at DESC LIMIT ? OFFSET ?`)
	return s.queryNotes(ctx, q, localActorID, limit, offset)
}

// CountPublicTopLevelNotes counts non-reply public/unlisted outbound notes for an actor.
func (s *Store) CountPublicTopLevelNotes(ctx context.Context, localActorID string) (int, error) {
	var n int
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(`SELECT COUNT(*) FROM notes
		WHERE local_actor_id = ? AND direction IN ('outbound', 'local') AND visibility IN ('public', 'unlisted') AND in_reply_to_uri = ''`),
		localActorID).Scan(&n)
	return n, err
}

// ListPinnedNotes returns an actor's pinned public/unlisted notes preserving the order of noteIDs.
func (s *Store) ListPinnedNotes(ctx context.Context, localActorID string, noteIDs []string) ([]*Note, error) {
	if len(noteIDs) == 0 {
		return nil, nil
	}
	out := make([]*Note, 0, len(noteIDs))
	for _, id := range noteIDs {
		n, err := s.GetNoteByID(ctx, id)
		if err != nil {
			continue
		}
		if n.LocalActorID != localActorID || (n.Visibility != "public" && n.Visibility != "unlisted") {
			continue
		}
		out = append(out, n)
	}
	return out, nil
}

// GetPublicNotesByURIs returns a map of URI -> Note for public/unlisted notes matching uris.
// Strictly excludes followers-only and direct notes so private parents never leak onto HTML profiles.
func (s *Store) GetPublicNotesByURIs(ctx context.Context, uris []string) (map[string]*Note, error) {
	if len(uris) == 0 {
		return map[string]*Note{}, nil
	}
	uniq := make([]string, 0, len(uris))
	seen := make(map[string]bool, len(uris))
	for _, u := range uris {
		u = strings.TrimSpace(u)
		if u != "" && !seen[u] {
			seen[u] = true
			uniq = append(uniq, u)
		}
	}
	if len(uniq) == 0 {
		return map[string]*Note{}, nil
	}
	ph := make([]string, len(uniq))
	args := make([]any, len(uniq))
	for i, u := range uniq {
		ph[i] = "?"
		args[i] = u
	}
	q := s.rebind(`SELECT ` + noteSelectCols + ` FROM notes WHERE uri IN (` + strings.Join(ph, ",") + `) AND visibility IN ('public', 'unlisted')`)
	notes, err := s.queryNotes(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	res := make(map[string]*Note, len(notes))
	for _, n := range notes {
		res[n.URI] = n
	}
	return res, nil
}

// ListPublicThread returns chronological public/unlisted ancestors above focus and direct public/unlisted replies below focus.
func (s *Store) ListPublicThread(ctx context.Context, focus *Note, maxAncestors, maxReplies int) ([]*Note, []*Note, error) {
	if focus == nil {
		return nil, nil, nil
	}
	if maxAncestors <= 0 || maxAncestors > 20 {
		maxAncestors = 10
	}
	if maxReplies <= 0 || maxReplies > 100 {
		maxReplies = 50
	}

	var revAnc []*Note
	visited := map[string]bool{focus.URI: true}
	curURI := focus.InReplyToURI
	for i := 0; i < maxAncestors && curURI != ""; i++ {
		if visited[curURI] {
			break
		}
		visited[curURI] = true
		p, err := s.GetNoteByURI(ctx, curURI)
		if err != nil || (p.Visibility != "public" && p.Visibility != "unlisted") {
			break
		}
		revAnc = append(revAnc, p)
		curURI = p.InReplyToURI
	}
	ancestors := make([]*Note, len(revAnc))
	for i := range revAnc {
		ancestors[i] = revAnc[len(revAnc)-1-i]
	}

	q := `SELECT ` + noteSelectCols + ` FROM (
		SELECT DISTINCT ON (uri) ` + noteSelectCols + `
		FROM notes
		WHERE in_reply_to_uri = $1 AND visibility IN ('public', 'unlisted')
		ORDER BY uri, CASE direction WHEN 'outbound' THEN 0 WHEN 'local' THEN 1 ELSE 2 END, created_at ASC
	) sub
	ORDER BY created_at ASC, id ASC
	LIMIT $2`
	replies, err := s.queryNotes(ctx, q, focus.URI, maxReplies)
	if err != nil {
		return ancestors, nil, err
	}
	return ancestors, replies, nil
}

func (s *Store) ListInboxNotes(ctx context.Context, recipientActorID string, since time.Time, limit int) ([]*Note, error) {
	return s.ListInboxNotesWithOptions(ctx, InboxQuery{
		RecipientActorID: recipientActorID,
		Since:            since,
		Limit:            limit,
	})
}

// ListInboxNotesWithOptions lists inbox notes for a recipient with optional direct-addressing
// filtering and (created_at, id) cursor tie-breaking.
func (s *Store) ListInboxNotesWithOptions(ctx context.Context, opts InboxQuery) ([]*Note, error) {
	if strings.TrimSpace(opts.RecipientActorID) == "" {
		return []*Note{}, nil
	}
	limit := opts.Limit
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	var conds []string
	var args []any
	conds = append(conds, "recipient_actor_id = ?", "direction IN ('inbound', 'local')")
	args = append(args, opts.RecipientActorID)
	if opts.DirectlyAddressedOnly {
		conds = append(conds, "directly_addressed = TRUE")
	}
	var orderBy string
	if opts.Since.IsZero() {
		orderBy = "ORDER BY created_at DESC, id DESC LIMIT ?"
		args = append(args, limit)
	} else {
		since := opts.Since.UTC()
		if opts.SinceID != "" {
			conds = append(conds, "(created_at, id) > (?, ?)")
			args = append(args, since, opts.SinceID)
		} else {
			conds = append(conds, "created_at > ?")
			args = append(args, since)
		}
		orderBy = "ORDER BY created_at ASC, id ASC LIMIT ?"
		args = append(args, limit)
	}
	q := s.rebind(`SELECT ` + noteSelectCols + ` FROM notes WHERE ` + strings.Join(conds, " AND ") + ` ` + orderBy)
	return s.queryNotes(ctx, q, args...)
}

func sqlNoteURINotEqual(alias, excludeExpr string) string {
	if excludeExpr == "" {
		return ""
	}
	return " AND " + alias + ".uri <> " + excludeExpr
}

// privateConvPredicatePublic returns a SQL boolean expression that is true when conversation
// convExpr is privately rooted (so public viewers must not expand or expose it):
//   (a) a non-public note sits at the root of convExpr, OR
//   (b) no stored public/unlisted root exists for convExpr AND a non-public note in convExpr
//       is not part of a side-tree branching off a stored public/unlisted note.
func privateConvPredicatePublic(convExpr string) string {
	return privateConvPredicatePublicExcluding(convExpr, "")
}

func privateConvPredicatePublicExcluding(convExpr, excludeExpr string) string {
	vis := func(alias string) string {
		return alias + `.visibility IN ('public', 'unlisted')`
	}
	return `(
		EXISTS (
			SELECT 1 FROM notes priv
			WHERE priv.uri = ` + convExpr + `
			  AND priv.visibility NOT IN ('public', 'unlisted')` + sqlNoteURINotEqual("priv", excludeExpr) + `
		)
		OR EXISTS (
			SELECT 1 FROM notes priv
			WHERE priv.conversation_uri = ` + convExpr + `
			  AND priv.in_reply_to_uri = ''
			  AND priv.visibility NOT IN ('public', 'unlisted')` + sqlNoteURINotEqual("priv", excludeExpr) + `
		)
		OR (
			NOT EXISTS (
				SELECT 1 FROM notes pub
				WHERE pub.uri = ` + convExpr + `
				  AND ` + vis("pub") + sqlNoteURINotEqual("pub", excludeExpr) + `
			)
			AND NOT EXISTS (
				SELECT 1 FROM notes pub
				WHERE pub.conversation_uri = ` + convExpr + `
				  AND pub.in_reply_to_uri = ''
				  AND ` + vis("pub") + sqlNoteURINotEqual("pub", excludeExpr) + `
			)
			AND EXISTS (
				SELECT 1 FROM notes priv
				WHERE priv.conversation_uri = ` + convExpr + `
				  AND priv.visibility NOT IN ('public', 'unlisted')` + sqlNoteURINotEqual("priv", excludeExpr) + `
				  AND (
					NOT EXISTS (
						SELECT 1 FROM notes v
						WHERE v.conversation_uri = ` + convExpr + `
						  AND ` + vis("v") + sqlNoteURINotEqual("v", excludeExpr) + `
					)
					OR NOT EXISTS (
						SELECT 1 FROM notes p
						WHERE p.uri = priv.in_reply_to_uri
						  AND (` + vis("p") + ` OR p.conversation_uri = ` + convExpr + `)` + sqlNoteURINotEqual("p", excludeExpr) + `
					)
				  )
			)
		)
	)`
}

// privateConvPredicateForActor returns a SQL boolean expression that is true when conversation
// convExpr is privately rooted by a note unauthorized to actorParam.
func privateConvPredicateForActor(convExpr, actorParam string) string {
	return privateConvPredicateForActorExcluding(convExpr, actorParam, "")
}

func privateConvPredicateForActorExcluding(convExpr, actorParam, excludeExpr string) string {
	vis := func(alias string) string {
		return `(` + alias + `.visibility IN ('public', 'unlisted') OR ` + alias + `.local_actor_id = ` + actorParam + ` OR ` + alias + `.recipient_actor_id = ` + actorParam + `)`
	}
	unauth := `
			  AND priv.visibility NOT IN ('public', 'unlisted')
			  AND COALESCE(priv.local_actor_id, '') <> ` + actorParam + `
			  AND COALESCE(priv.recipient_actor_id, '') <> ` + actorParam + sqlNoteURINotEqual("priv", excludeExpr) + `
			  AND NOT EXISTS (
				SELECT 1 FROM notes own
				WHERE own.uri = priv.uri
				  AND ` + vis("own") + sqlNoteURINotEqual("own", excludeExpr) + `
			  )`
	return `(
		EXISTS (
			SELECT 1 FROM notes priv
			WHERE priv.uri = ` + convExpr + unauth + `
		)
		OR EXISTS (
			SELECT 1 FROM notes priv
			WHERE priv.conversation_uri = ` + convExpr + `
			  AND priv.in_reply_to_uri = ''` + unauth + `
		)
		OR (
			NOT EXISTS (
				SELECT 1 FROM notes pub
				WHERE pub.uri = ` + convExpr + `
				  AND ` + vis("pub") + sqlNoteURINotEqual("pub", excludeExpr) + `
			)
			AND NOT EXISTS (
				SELECT 1 FROM notes pub
				WHERE pub.conversation_uri = ` + convExpr + `
				  AND pub.in_reply_to_uri = ''
				  AND ` + vis("pub") + sqlNoteURINotEqual("pub", excludeExpr) + `
			)
			AND EXISTS (
				SELECT 1 FROM notes priv
				WHERE priv.conversation_uri = ` + convExpr + unauth + `
				  AND (
					NOT EXISTS (
						SELECT 1 FROM notes v
						WHERE v.conversation_uri = ` + convExpr + `
						  AND ` + vis("v") + sqlNoteURINotEqual("v", excludeExpr) + `
					)
					OR NOT EXISTS (
						SELECT 1 FROM notes p
						WHERE p.uri = priv.in_reply_to_uri
						  AND (` + vis("p") + ` OR p.conversation_uri = ` + convExpr + `)` + sqlNoteURINotEqual("p", excludeExpr) + `
					)
				  )
			)
		)
	)`
}

// PrivateConversationInspection reports whether convURI is privately rooted among prior stored
// notes (excluding excludeNoteURI), whether it is privately rooted by notes unauthorized to
// actorID, whether it contains any direct note, and up to 50 recent non-public notes visible to actorID.
type PrivateConversationInspection struct {
	IsPrivatelyRooted   bool
	UnauthorizedToActor bool
	HasDirectNote       bool
	ActorPrivateNotes   []*Note
}

// InspectPrivateConversation evaluates private-conversation ownership and participation for convURI,
// optionally scoped to local viewer actorID and excluding excludeNoteURI (e.g. an in-flight multi-recipient delivery).
func (s *Store) InspectPrivateConversation(ctx context.Context, convURI, actorID, excludeNoteURI string) (*PrivateConversationInspection, error) {
	convURI = strings.TrimSpace(convURI)
	if convURI == "" {
		return &PrivateConversationInspection{}, nil
	}
	actorID = strings.TrimSpace(actorID)
	excludeNoteURI = strings.TrimSpace(excludeNoteURI)

	res := &PrivateConversationInspection{}
	if actorID == "" {
		if excludeNoteURI == "" {
			q := `SELECT ` + privateConvPredicatePublicExcluding("$1", "") + `,
				EXISTS (
					SELECT 1 FROM notes d
					WHERE (d.uri = $1 OR d.conversation_uri = $1)
					  AND d.visibility = 'direct'
				)`
			if err := s.q(ctx).QueryRowContext(ctx, q, convURI).Scan(&res.IsPrivatelyRooted, &res.HasDirectNote); err != nil {
				return nil, err
			}
		} else {
			q := `SELECT ` + privateConvPredicatePublicExcluding("$1", "$2") + `,
				EXISTS (
					SELECT 1 FROM notes d
					WHERE (d.uri = $1 OR d.conversation_uri = $1)
					  AND d.uri <> $2
					  AND d.visibility = 'direct'
				)`
			if err := s.q(ctx).QueryRowContext(ctx, q, convURI, excludeNoteURI).Scan(&res.IsPrivatelyRooted, &res.HasDirectNote); err != nil {
				return nil, err
			}
		}
		return res, nil
	}

	if excludeNoteURI == "" {
		q := `SELECT ` + privateConvPredicatePublicExcluding("$1", "") + `,
			` + privateConvPredicateForActorExcluding("$1", "$2", "") + `,
			EXISTS (
				SELECT 1 FROM notes d
				WHERE (d.uri = $1 OR d.conversation_uri = $1)
				  AND d.visibility = 'direct'
			)`
		if err := s.q(ctx).QueryRowContext(ctx, q, convURI, actorID).Scan(
			&res.IsPrivatelyRooted, &res.UnauthorizedToActor, &res.HasDirectNote,
		); err != nil {
			return nil, err
		}
		nq := `SELECT ` + noteSelectColsQualified + `
			FROM notes n
			WHERE (n.uri = $1 OR n.conversation_uri = $1)
			  AND n.visibility NOT IN ('public', 'unlisted')
			  AND (n.local_actor_id = $2 OR n.recipient_actor_id = $2)
			ORDER BY n.created_at DESC, n.id DESC
			LIMIT 50`
		notes, err := s.queryNotes(ctx, nq, convURI, actorID)
		if err != nil {
			return nil, err
		}
		res.ActorPrivateNotes = notes
		return res, nil
	}

	q := `SELECT ` + privateConvPredicatePublicExcluding("$1", "$3") + `,
		` + privateConvPredicateForActorExcluding("$1", "$2", "$3") + `,
		EXISTS (
			SELECT 1 FROM notes d
			WHERE (d.uri = $1 OR d.conversation_uri = $1)
			  AND d.uri <> $3
			  AND d.visibility = 'direct'
		)`
	if err := s.q(ctx).QueryRowContext(ctx, q, convURI, actorID, excludeNoteURI).Scan(
		&res.IsPrivatelyRooted, &res.UnauthorizedToActor, &res.HasDirectNote,
	); err != nil {
		return nil, err
	}
	nq := `SELECT ` + noteSelectColsQualified + `
		FROM notes n
		WHERE (n.uri = $1 OR n.conversation_uri = $1)
		  AND n.uri <> $3
		  AND n.visibility NOT IN ('public', 'unlisted')
		  AND (n.local_actor_id = $2 OR n.recipient_actor_id = $2)
		ORDER BY n.created_at DESC, n.id DESC
		LIMIT 50`
	notes, err := s.queryNotes(ctx, nq, convURI, actorID, excludeNoteURI)
	if err != nil {
		return nil, err
	}
	res.ActorPrivateNotes = notes
	return res, nil
}

// FindPrivateConversationNote returns a stored non-public note that owns/roots convURI using the
// same private-rooted conversation rule as ListThreadNotes. Returns ErrNotFound if convURI has a
// stored public/unlisted root or no matching non-public note exists.
func (s *Store) FindPrivateConversationNote(ctx context.Context, convURI string) (*Note, error) {
	convURI = strings.TrimSpace(convURI)
	if convURI == "" {
		return nil, ErrNotFound
	}
	q := `SELECT ` + noteSelectColsQualified + `
		FROM notes n
		WHERE n.visibility NOT IN ('public', 'unlisted')
		  AND NOT EXISTS (
			SELECT 1 FROM notes pub
			WHERE pub.uri = $1
			  AND pub.visibility IN ('public', 'unlisted')
		  )
		  AND NOT EXISTS (
			SELECT 1 FROM notes pub
			WHERE pub.conversation_uri = $1
			  AND pub.in_reply_to_uri = ''
			  AND pub.visibility IN ('public', 'unlisted')
		  )
		  AND (
			n.uri = $1
			OR (n.conversation_uri = $1 AND n.in_reply_to_uri = '')
			OR (
				n.conversation_uri = $1
				AND (
					NOT EXISTS (
						SELECT 1 FROM notes v
						WHERE v.conversation_uri = $1
						  AND v.visibility IN ('public', 'unlisted')
					)
					OR NOT EXISTS (
						SELECT 1 FROM notes p
						WHERE p.uri = n.in_reply_to_uri
						  AND (p.visibility IN ('public', 'unlisted') OR p.conversation_uri = $1)
					)
				)
			)
		  )
		ORDER BY
			CASE WHEN n.visibility = 'direct' THEN 0 ELSE 1 END,
			CASE WHEN n.in_reply_to_uri = '' THEN 0 ELSE 1 END,
			n.created_at ASC, n.id ASC
		LIMIT 1`
	return s.scanNoteRow(s.q(ctx).QueryRowContext(ctx, q, convURI))
}

// ListThreadNotes walks up known public/unlisted ancestors to the highest stored conversation root
// and recursively collects all known public/unlisted descendants (deduplicated by canonical URI,
// ordered oldest-first, depth-capped, and anchored so rootOrReplyURI is never dropped by limit).
func (s *Store) ListThreadNotes(ctx context.Context, rootOrReplyURI string, limit int) ([]*Note, error) {
	uri := strings.TrimSpace(rootOrReplyURI)
	if uri == "" {
		return []*Note{}, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	q := `WITH RECURSIVE
		ancestors(uri, in_reply_to_uri, conversation_uri, depth, visited) AS (
			SELECT seed.uri, seed.in_reply_to_uri, seed.conversation_uri, 0, ARRAY[seed.uri]
			FROM (
				SELECT uri, in_reply_to_uri, conversation_uri
				FROM notes
				WHERE uri = $1 AND visibility IN ('public', 'unlisted')
				ORDER BY CASE direction WHEN 'outbound' THEN 0 WHEN 'local' THEN 1 ELSE 2 END, created_at ASC
				LIMIT 1
			) seed
			UNION ALL
			SELECT p.uri, p.in_reply_to_uri, p.conversation_uri, a.depth + 1, a.visited || p.uri
			FROM ancestors a
			CROSS JOIN LATERAL (
				SELECT uri, in_reply_to_uri, conversation_uri
				FROM notes
				WHERE uri = a.in_reply_to_uri AND visibility IN ('public', 'unlisted')
				ORDER BY CASE direction WHEN 'outbound' THEN 0 WHEN 'local' THEN 1 ELSE 2 END, created_at ASC
				LIMIT 1
			) p
			WHERE a.in_reply_to_uri <> ''
			  AND a.depth < 50
			  AND NOT (p.uri = ANY(a.visited))
		),
		conv_seeds AS (
			SELECT DISTINCT n.uri
			FROM notes n
			WHERE n.visibility IN ('public', 'unlisted')
			  AND n.conversation_uri <> ''
			  AND n.conversation_uri IN (
				SELECT a.conversation_uri FROM ancestors a
				WHERE a.conversation_uri <> ''
				  AND NOT ` + privateConvPredicatePublic("a.conversation_uri") + `
			  )
			UNION
			SELECT DISTINCT n.uri
			FROM notes n
			WHERE NOT EXISTS (SELECT 1 FROM ancestors)
			  AND NOT ` + privateConvPredicatePublic("$1") + `
			  AND n.conversation_uri = $1
			  AND n.visibility IN ('public', 'unlisted')
		),
		root AS (
			SELECT uri FROM (
				SELECT uri FROM ancestors ORDER BY depth DESC LIMIT 1
			) anc
			UNION
			SELECT uri FROM conv_seeds
			UNION
			SELECT $1 AS uri
			WHERE NOT EXISTS (SELECT 1 FROM ancestors)
			  AND NOT EXISTS (SELECT 1 FROM conv_seeds)
			  AND NOT ` + privateConvPredicatePublic("$1") + `
		),
		thread_uris(uri, depth, visited) AS (
			SELECT r.uri, 0, ARRAY[r.uri] FROM root r
			UNION ALL
			SELECT c.uri, t.depth + 1, t.visited || c.uri
			FROM thread_uris t
			CROSS JOIN LATERAL (
				SELECT DISTINCT n.uri
				FROM notes n
				WHERE n.in_reply_to_uri = t.uri
				  AND n.visibility IN ('public', 'unlisted')
			) c
			WHERE t.depth < 50
			  AND NOT (c.uri = ANY(t.visited))
			  AND NOT EXISTS (SELECT 1 FROM conv_seeds cs WHERE cs.uri = c.uri)
		),
		dedup AS (
			SELECT DISTINCT ON (n.uri)
				n.id, n.uri, n.actor_uri, n.local_actor_id,
				'' AS recipient_actor_id,
				n.direction, n.visibility,
				n.in_reply_to_uri,
				n.conversation_uri,
				FALSE AS directly_addressed,
				n.content_html, n.content_text, n.summary_cw, n.mentions_json, n.attachments_json,
				n.bot_hop_count,
				n.sender_is_bot,
				CASE WHEN n.direction IN ('outbound', 'local') THEN 'local' ELSE 'stranger' END AS trust_tier,
				n.signature_verified, n.raw_activity_json, n.created_at
			FROM (SELECT DISTINCT uri FROM thread_uris) t
			JOIN notes n ON n.uri = t.uri
			WHERE n.visibility IN ('public', 'unlisted')
			ORDER BY n.uri, CASE n.direction WHEN 'outbound' THEN 0 WHEN 'local' THEN 1 ELSE 2 END, n.created_at ASC
		),
		ordered AS (
			SELECT ` + noteSelectCols + `,
				ROW_NUMBER() OVER (ORDER BY created_at ASC, id ASC) AS rn,
				COUNT(*) OVER () AS total_cnt
			FROM dedup
		),
		bounds AS (
			SELECT
				COALESCE((SELECT rn FROM ordered WHERE uri = $1 LIMIT 1), 1) AS target_rn,
				COALESCE((SELECT MAX(total_cnt) FROM ordered), 0) AS total_cnt
		),
		win AS (
			SELECT
				CASE
					WHEN target_rn <= $2 THEN 1
					ELSE GREATEST(1, LEAST(total_cnt, target_rn + ($2 / 4)) - $2 + 1)
				END AS start_rn,
				CASE
					WHEN target_rn <= $2 THEN $2
					ELSE LEAST(total_cnt, target_rn + ($2 / 4))
				END AS end_rn
			FROM bounds
		)
		SELECT
			ordered.id, ordered.uri, ordered.actor_uri, ordered.local_actor_id,
			ordered.recipient_actor_id, ordered.direction, ordered.visibility,
			ordered.in_reply_to_uri,
			CASE
				WHEN ordered.conversation_uri <> '' AND ` + privateConvPredicatePublic("ordered.conversation_uri") + `
				THEN ordered.uri
				ELSE ordered.conversation_uri
			END AS conversation_uri,
			ordered.directly_addressed,
			ordered.content_html, ordered.content_text, ordered.summary_cw, ordered.mentions_json, ordered.attachments_json,
			CASE
				WHEN ordered.in_reply_to_uri <> '' AND EXISTS (
					SELECT 1 FROM notes p
					WHERE p.uri = ordered.in_reply_to_uri
					  AND p.visibility NOT IN ('public', 'unlisted')
				) THEN CASE WHEN ordered.sender_is_bot <> 0 THEN 1 ELSE 0 END
				ELSE ordered.bot_hop_count
			END AS bot_hop_count,
			ordered.sender_is_bot, ordered.trust_tier, ordered.signature_verified, ordered.raw_activity_json, ordered.created_at
		FROM ordered, win
		WHERE ordered.rn BETWEEN win.start_rn AND win.end_rn
		ORDER BY ordered.created_at ASC, ordered.id ASC`
	return s.queryNotes(ctx, q, uri, limit)
}

// ListThreadNotesForActor returns thread notes visible to actorID: all public/unlisted notes
// plus direct/followers notes where local_actor_id = actorID or recipient_actor_id = actorID
// (including the actor's own outbound replies). Depth-capped and anchored around rootOrReplyURI.
func (s *Store) ListThreadNotesForActor(ctx context.Context, actorID, rootOrReplyURI string, limit int) ([]*Note, error) {
	if strings.TrimSpace(actorID) == "" {
		return s.ListThreadNotes(ctx, rootOrReplyURI, limit)
	}
	uri := strings.TrimSpace(rootOrReplyURI)
	if uri == "" {
		return []*Note{}, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	q := `WITH RECURSIVE
		ancestors(uri, in_reply_to_uri, conversation_uri, depth, visited) AS (
			SELECT seed.uri, seed.in_reply_to_uri, seed.conversation_uri, 0, ARRAY[seed.uri]
			FROM (
				SELECT uri, in_reply_to_uri, conversation_uri
				FROM notes
				WHERE uri = $2
				  AND (visibility IN ('public', 'unlisted') OR local_actor_id = $1 OR recipient_actor_id = $1)
				ORDER BY CASE
					WHEN recipient_actor_id = $1 THEN 0
					WHEN local_actor_id = $1 THEN 1
					WHEN direction = 'outbound' THEN 2
					WHEN direction = 'local' THEN 3
					ELSE 4
				END, created_at ASC
				LIMIT 1
			) seed
			UNION ALL
			SELECT p.uri, p.in_reply_to_uri, p.conversation_uri, a.depth + 1, a.visited || p.uri
			FROM ancestors a
			CROSS JOIN LATERAL (
				SELECT uri, in_reply_to_uri, conversation_uri
				FROM notes
				WHERE uri = a.in_reply_to_uri
				  AND (visibility IN ('public', 'unlisted') OR local_actor_id = $1 OR recipient_actor_id = $1)
				ORDER BY CASE
					WHEN recipient_actor_id = $1 THEN 0
					WHEN local_actor_id = $1 THEN 1
					WHEN direction = 'outbound' THEN 2
					WHEN direction = 'local' THEN 3
					ELSE 4
				END, created_at ASC
				LIMIT 1
			) p
			WHERE a.in_reply_to_uri <> ''
			  AND a.depth < 50
			  AND NOT (p.uri = ANY(a.visited))
		),
		conv_seeds AS (
			SELECT DISTINCT n.uri
			FROM notes n
			WHERE (n.visibility IN ('public', 'unlisted') OR n.local_actor_id = $1 OR n.recipient_actor_id = $1)
			  AND n.conversation_uri <> ''
			  AND n.conversation_uri IN (
				SELECT a.conversation_uri FROM ancestors a
				WHERE a.conversation_uri <> ''
				  AND NOT ` + privateConvPredicateForActor("a.conversation_uri", "$1") + `
			  )
			UNION
			SELECT DISTINCT n.uri
			FROM notes n
			WHERE NOT EXISTS (SELECT 1 FROM ancestors)
			  AND NOT ` + privateConvPredicateForActor("$2", "$1") + `
			  AND n.conversation_uri = $2
			  AND (n.visibility IN ('public', 'unlisted') OR n.local_actor_id = $1 OR n.recipient_actor_id = $1)
		),
		root AS (
			SELECT uri FROM (
				SELECT uri FROM ancestors ORDER BY depth DESC LIMIT 1
			) anc
			UNION
			SELECT uri FROM conv_seeds
			UNION
			SELECT $2 AS uri
			WHERE NOT EXISTS (SELECT 1 FROM ancestors)
			  AND NOT EXISTS (SELECT 1 FROM conv_seeds)
			  AND NOT ` + privateConvPredicateForActor("$2", "$1") + `
		),
		thread_uris(uri, depth, visited) AS (
			SELECT r.uri, 0, ARRAY[r.uri] FROM root r
			UNION ALL
			SELECT c.uri, t.depth + 1, t.visited || c.uri
			FROM thread_uris t
			CROSS JOIN LATERAL (
				SELECT DISTINCT n.uri
				FROM notes n
				WHERE n.in_reply_to_uri = t.uri
				  AND (n.visibility IN ('public', 'unlisted') OR n.local_actor_id = $1 OR n.recipient_actor_id = $1)
			) c
			WHERE t.depth < 50
			  AND NOT (c.uri = ANY(t.visited))
			  AND NOT EXISTS (SELECT 1 FROM conv_seeds cs WHERE cs.uri = c.uri)
		),
		dedup AS (
			SELECT DISTINCT ON (n.uri)
				n.id, n.uri, n.actor_uri, n.local_actor_id,
				CASE WHEN COALESCE(n.recipient_actor_id, '') <> $1 AND COALESCE(n.local_actor_id, '') <> $1 THEN '' ELSE n.recipient_actor_id END AS recipient_actor_id,
				n.direction, n.visibility,
				n.in_reply_to_uri,
				n.conversation_uri,
				CASE WHEN COALESCE(n.recipient_actor_id, '') <> $1 AND COALESCE(n.local_actor_id, '') <> $1 THEN FALSE ELSE n.directly_addressed END AS directly_addressed,
				n.content_html, n.content_text, n.summary_cw, n.mentions_json, n.attachments_json,
				n.bot_hop_count,
				n.sender_is_bot,
				CASE WHEN COALESCE(n.recipient_actor_id, '') <> $1 AND COALESCE(n.local_actor_id, '') <> $1
					THEN CASE WHEN n.direction IN ('outbound', 'local') THEN 'local' ELSE 'stranger' END
					ELSE n.trust_tier
				END AS trust_tier,
				n.signature_verified, n.raw_activity_json, n.created_at
			FROM (SELECT DISTINCT uri FROM thread_uris) t
			JOIN notes n ON n.uri = t.uri
			WHERE n.visibility IN ('public', 'unlisted') OR n.local_actor_id = $1 OR n.recipient_actor_id = $1
			ORDER BY n.uri, CASE
				WHEN n.local_actor_id = $1 AND n.direction = 'outbound' THEN 0
				WHEN n.recipient_actor_id = $1 THEN 1
				WHEN n.direction = 'outbound' THEN 2
				WHEN n.direction = 'local' THEN 3
				ELSE 4
			END, n.created_at ASC
		),
		ordered AS (
			SELECT ` + noteSelectCols + `,
				ROW_NUMBER() OVER (ORDER BY created_at ASC, id ASC) AS rn,
				COUNT(*) OVER () AS total_cnt
			FROM dedup
		),
		bounds AS (
			SELECT
				COALESCE((SELECT rn FROM ordered WHERE uri = $2 LIMIT 1), 1) AS target_rn,
				COALESCE((SELECT MAX(total_cnt) FROM ordered), 0) AS total_cnt
		),
		win AS (
			SELECT
				CASE
					WHEN target_rn <= $3 THEN 1
					ELSE GREATEST(1, LEAST(total_cnt, target_rn + ($3 / 4)) - $3 + 1)
				END AS start_rn,
				CASE
					WHEN target_rn <= $3 THEN $3
					ELSE LEAST(total_cnt, target_rn + ($3 / 4))
				END AS end_rn
			FROM bounds
		)
		SELECT
			ordered.id, ordered.uri, ordered.actor_uri, ordered.local_actor_id,
			ordered.recipient_actor_id, ordered.direction, ordered.visibility,
			ordered.in_reply_to_uri,
			CASE
				WHEN COALESCE(ordered.recipient_actor_id, '') <> $1
				  AND COALESCE(ordered.local_actor_id, '') <> $1
				  AND ordered.conversation_uri <> ''
				  AND ` + privateConvPredicateForActor("ordered.conversation_uri", "$1") + `
				THEN ordered.uri
				ELSE ordered.conversation_uri
			END AS conversation_uri,
			ordered.directly_addressed,
			ordered.content_html, ordered.content_text, ordered.summary_cw, ordered.mentions_json, ordered.attachments_json,
			CASE
				WHEN COALESCE(ordered.recipient_actor_id, '') <> $1
				  AND COALESCE(ordered.local_actor_id, '') <> $1
				  AND ordered.in_reply_to_uri <> ''
				  AND EXISTS (
					SELECT 1 FROM notes p
					WHERE p.uri = ordered.in_reply_to_uri
					  AND p.visibility NOT IN ('public', 'unlisted')
					  AND COALESCE(p.local_actor_id, '') <> $1
					  AND COALESCE(p.recipient_actor_id, '') <> $1
					  AND NOT EXISTS (
						SELECT 1 FROM notes own
						WHERE own.uri = p.uri
						  AND (own.visibility IN ('public', 'unlisted') OR own.local_actor_id = $1 OR own.recipient_actor_id = $1)
					  )
				  ) THEN CASE WHEN ordered.sender_is_bot <> 0 THEN 1 ELSE 0 END
				ELSE ordered.bot_hop_count
			END AS bot_hop_count,
			ordered.sender_is_bot, ordered.trust_tier, ordered.signature_verified, ordered.raw_activity_json, ordered.created_at
		FROM ordered, win
		WHERE ordered.rn BETWEEN win.start_rn AND win.end_rn
		ORDER BY ordered.created_at ASC, ordered.id ASC`
	return s.queryNotes(ctx, q, actorID, uri, limit)
}

// ListConversations groups direct messages and addressed threads for actorID by conversation_uri
// (falling back to uri), ordered by most recent activity descending.
func (s *Store) ListConversations(ctx context.Context, actorID string, limit int, before time.Time) ([]*ConversationSummary, error) {
	return s.ListConversationsWithCursor(ctx, actorID, limit, before, "")
}

// ListConversationsWithCursor groups direct messages and addressed threads for actorID by conversation_uri
// (falling back to uri), including actorID's own top-level root notes when others reply to them,
// ordered by most recent activity descending with an optional (before, beforeURI) tie-breaker cursor.
func (s *Store) ListConversationsWithCursor(ctx context.Context, actorID string, limit int, before time.Time, beforeURI string) ([]*ConversationSummary, error) {
	if strings.TrimSpace(actorID) == "" {
		return []*ConversationSummary{}, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	q := `WITH addressed_notes AS (
			SELECT
				COALESCE(NULLIF(conversation_uri, ''), uri) AS conv_uri,
				uri, actor_uri, direction, visibility, content_text, mentions_json, created_at, id
			FROM notes
			WHERE (
				(local_actor_id = ? AND (visibility = 'direct' OR in_reply_to_uri <> '' OR mentions_json <> '[]'))
				OR (recipient_actor_id = ? AND (visibility = 'direct' OR directly_addressed = TRUE))
			)
		),
		combined AS (
			SELECT conv_uri, uri, actor_uri, direction, visibility, content_text, mentions_json, created_at, id
			FROM addressed_notes
			UNION ALL
			SELECT
				COALESCE(NULLIF(conversation_uri, ''), uri) AS conv_uri,
				uri, actor_uri, direction, visibility, content_text, mentions_json, created_at, id
			FROM notes
			WHERE local_actor_id = ?
			  AND uri IN (SELECT DISTINCT conv_uri FROM addressed_notes)
		),
		dedup AS (
			SELECT DISTINCT ON (uri)
				conv_uri, uri, actor_uri, direction, visibility, content_text, mentions_json, created_at, id
			FROM combined
			ORDER BY uri, CASE direction WHEN 'outbound' THEN 0 WHEN 'local' THEN 1 ELSE 2 END, created_at ASC
		),
		agg AS (
			SELECT
				conv_uri,
				COUNT(*) AS msg_count,
				COALESCE(json_agg(DISTINCT actor_uri), '[]'::json)::text AS actor_uris_json,
				COALESCE(json_agg(DISTINCT mentions_json), '[]'::json)::text AS mentions_jsons
			FROM dedup
			GROUP BY conv_uri
		),
		latest AS (
			SELECT DISTINCT ON (conv_uri)
				conv_uri, uri, actor_uri, direction, visibility, content_text, created_at
			FROM dedup
			ORDER BY conv_uri, created_at DESC, id DESC
		)
		SELECT
			a.conv_uri, l.visibility, a.actor_uris_json, a.mentions_jsons,
			a.msg_count, l.uri, l.actor_uri, l.direction, l.content_text, l.created_at
		FROM agg a
		JOIN latest l ON l.conv_uri = a.conv_uri`
	args := []any{actorID, actorID, actorID}
	if !before.IsZero() {
		before = before.UTC()
		beforeURI = strings.TrimSpace(beforeURI)
		if beforeURI != "" {
			q += ` WHERE (l.created_at < ? OR (l.created_at = ? AND a.conv_uri < ?))`
			args = append(args, before, before, beforeURI)
		} else {
			q += ` WHERE l.created_at < ?`
			args = append(args, before)
		}
	}
	q += ` ORDER BY l.created_at DESC, a.conv_uri DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.q(ctx).QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]*ConversationSummary, 0)
	for rows.Next() {
		var cs ConversationSummary
		var actorURIsRaw, mentionsArrayRaw string
		if err := rows.Scan(
			&cs.ConversationURI, &cs.Visibility, &actorURIsRaw, &mentionsArrayRaw,
			&cs.MessageCount, &cs.LastNoteURI, &cs.LastSenderURI, &cs.LastDirection, &cs.LastContentText, &cs.LastCreatedAt,
		); err != nil {
			return nil, err
		}
		seen := make(map[string]bool)
		var actorURIs []string
		if err := json.Unmarshal([]byte(actorURIsRaw), &actorURIs); err == nil {
			for _, u := range actorURIs {
				u = strings.TrimSpace(u)
				if u != "" && !seen[strings.ToLower(u)] {
					seen[strings.ToLower(u)] = true
					cs.Participants = append(cs.Participants, u)
				}
			}
		}
		var mentionBlobs []string
		if err := json.Unmarshal([]byte(mentionsArrayRaw), &mentionBlobs); err == nil {
			for _, blob := range mentionBlobs {
				var mentions []string
				if err := json.Unmarshal([]byte(blob), &mentions); err == nil {
					for _, m := range mentions {
						m = strings.TrimSpace(m)
						if m != "" && !seen[strings.ToLower(m)] {
							seen[strings.ToLower(m)] = true
							cs.Participants = append(cs.Participants, m)
						}
					}
				}
			}
		}
		sort.Strings(cs.Participants)
		if cs.Participants == nil {
			cs.Participants = []string{}
		}
		out = append(out, &cs)
	}
	return out, rows.Err()
}

func (s *Store) CountOutboundNotesSince(ctx context.Context, localActorID string, visibility string, since time.Time) (int, error) {
	q := `SELECT COUNT(*) FROM notes WHERE local_actor_id = ? AND direction IN ('outbound', 'local') AND created_at >= ?`
	args := []any{localActorID, since.UTC()}
	if visibility != "" {
		q += " AND visibility = ?"
		args = append(args, visibility)
	}
	var n int
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(q), args...).Scan(&n)
	return n, err
}

func (s *Store) CountAllLocalNotes(ctx context.Context) (int, error) {
	var n int
	err := s.q(ctx).QueryRowContext(ctx, `SELECT COUNT(*) FROM notes WHERE direction IN ('outbound', 'local') AND visibility IN ('public', 'unlisted')`).Scan(&n)
	return n, err
}

func (s *Store) CountActiveLocalActors(ctx context.Context) (int, error) {
	var n int
	err := s.q(ctx).QueryRowContext(ctx, `SELECT COUNT(*) FROM actors WHERE status = 'active'`).Scan(&n)
	return n, err
}

func (s *Store) queryNotes(ctx context.Context, q string, args ...any) ([]*Note, error) {
	rows, err := s.q(ctx).QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*Note, 0)
	for rows.Next() {
		n, err := scanNoteScanner(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (s *Store) scanNoteRow(row *sql.Row) (*Note, error) {
	n, err := scanNoteScanner(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return n, err
}

func scanNoteScanner(row rowScanner) (*Note, error) {
	var n Note
	var localID, recipID sql.NullString
	var mentionsRaw, attachmentsRaw string
	var isBotInt, sigVerInt int
	err := row.Scan(
		&n.ID, &n.URI, &n.ActorURI, &localID, &recipID, &n.Direction, &n.Visibility,
		&n.InReplyToURI, &n.ConversationURI, &n.DirectlyAddressed,
		&n.ContentHTML, &n.ContentText, &n.SummaryCW, &mentionsRaw, &attachmentsRaw,
		&n.BotHopCount, &isBotInt, &n.TrustTier, &sigVerInt, &n.RawActivityJSON, &n.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	n.LocalActorID = localID.String
	n.RecipientActorID = recipID.String
	n.SenderIsBot = isBotInt != 0
	n.SignatureVerified = sigVerInt != 0
	_ = json.Unmarshal([]byte(mentionsRaw), &n.Mentions)
	if attachmentsRaw != "" && attachmentsRaw != "[]" {
		_ = json.Unmarshal([]byte(attachmentsRaw), &n.Attachments)
	}
	return &n, nil
}

// --- Media Attachments ---

func (s *Store) CreateMediaAttachment(ctx context.Context, m *MediaAttachment) error {
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	}
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`INSERT INTO media_attachments (id, actor_id, note_id, content_type, etag, alt_text, data, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`),
		m.ID, m.ActorID, m.NoteID, m.ContentType, m.ETag, m.AltText, m.Data, m.CreatedAt,
	)
	return mapDBErr(err)
}

func (s *Store) GetMediaAttachmentMeta(ctx context.Context, id string) (*MediaAttachmentMeta, error) {
	var m MediaAttachmentMeta
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT id, actor_id, note_id, content_type, etag, alt_text, created_at
		 FROM media_attachments WHERE id = ?`), id).Scan(
		&m.ID, &m.ActorID, &m.NoteID, &m.ContentType, &m.ETag, &m.AltText, &m.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *Store) GetMediaAttachment(ctx context.Context, id string) (*MediaAttachment, error) {
	var m MediaAttachment
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT id, actor_id, note_id, content_type, etag, alt_text, data, created_at
		 FROM media_attachments WHERE id = ?`), id).Scan(
		&m.ID, &m.ActorID, &m.NoteID, &m.ContentType, &m.ETag, &m.AltText, &m.Data, &m.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

func (s *Store) CountMediaAttachmentsSince(ctx context.Context, actorID string, since time.Time) (int, error) {
	var n int
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT COUNT(*) FROM media_attachments WHERE actor_id = ? AND created_at >= ?`),
		actorID, since.UTC()).Scan(&n)
	return n, err
}

// BindMediaToNote verifies that every mediaID is owned by actorID, binds them to noteID,
// and returns the ordered NoteAttachment metadata slice (preserving caller order).
func (s *Store) BindMediaToNote(ctx context.Context, actorID, noteID, baseURL string, mediaIDs []string) ([]NoteAttachment, error) {
	if len(mediaIDs) == 0 {
		return nil, nil
	}
	if len(mediaIDs) > 4 {
		return nil, fmt.Errorf("at most 4 media attachments allowed per note")
	}
	out := make([]NoteAttachment, 0, len(mediaIDs))
	seen := map[string]bool{}
	for _, mid := range mediaIDs {
		mid = strings.TrimSpace(mid)
		if mid == "" || seen[mid] {
			continue
		}
		seen[mid] = true
		var ownerID, ct, alt string
		err := s.q(ctx).QueryRowContext(ctx, s.rebind(
			`SELECT actor_id, content_type, alt_text FROM media_attachments WHERE id = ?`), mid).Scan(&ownerID, &ct, &alt)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("media %q not found", mid)
		}
		if err != nil {
			return nil, err
		}
		if ownerID != actorID {
			return nil, fmt.Errorf("media %q is not owned by actor", mid)
		}
		if noteID != "" {
			_, _ = s.q(ctx).ExecContext(ctx, s.rebind(`UPDATE media_attachments SET note_id = ? WHERE id = ? AND actor_id = ?`), noteID, mid, actorID)
		}
		out = append(out, NoteAttachment{
			ID:        mid,
			URL:       fmt.Sprintf("%s/media/attachments/%s", strings.TrimRight(baseURL, "/"), mid),
			MediaType: ct,
			AltText:   alt,
		})
	}
	return out, nil
}

func (s *Store) UpdateNoteAttachments(ctx context.Context, noteID string, attachments []NoteAttachment) error {
	b, _ := json.Marshal(attachments)
	if len(attachments) == 0 {
		b = []byte("[]")
	}
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE notes SET attachments_json = ?
		 WHERE id = ?
		    OR (uri = (SELECT uri FROM notes WHERE id = ?) AND direction IN ('outbound', 'local'))`),
		string(b), noteID, noteID)
	return err
}

// --- Draft Notes ---

func (s *Store) CreateDraftNote(ctx context.Context, d *DraftNote) error {
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	if d.Status == "" {
		d.Status = "pending_approval"
	}
	mentionsJSON, _ := json.Marshal(d.Mentions)
	mediaIDsJSON, _ := json.Marshal(d.MediaIDs)
	if len(d.MediaIDs) == 0 {
		mediaIDsJSON = []byte("[]")
	}
	q := s.rebind(`INSERT INTO draft_notes (id, actor_id, sponsor_id, visibility, in_reply_to_uri, mentions_json, media_ids_json, content_text, summary_cw, status, decided_by, decision_note, published_note_id, created_at, decided_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err := s.q(ctx).ExecContext(ctx, q,
		d.ID, d.ActorID, d.SponsorID, d.Visibility, d.InReplyToURI, string(mentionsJSON), string(mediaIDsJSON),
		d.ContentText, d.SummaryCW, d.Status, d.DecidedBy, d.DecisionNote, d.PublishedNoteID,
		d.CreatedAt, d.DecidedAt,
	)
	return err
}

func (s *Store) GetDraftNote(ctx context.Context, id string) (*DraftNote, error) {
	var d DraftNote
	var mentionsRaw, mediaIDsRaw string
	var decidedAt sql.NullTime
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT id, actor_id, sponsor_id, visibility, in_reply_to_uri, mentions_json, media_ids_json, content_text, summary_cw, status, decided_by, decision_note, published_note_id, created_at, decided_at
		 FROM draft_notes WHERE id = ?`), id).Scan(
		&d.ID, &d.ActorID, &d.SponsorID, &d.Visibility, &d.InReplyToURI, &mentionsRaw, &mediaIDsRaw,
		&d.ContentText, &d.SummaryCW, &d.Status, &d.DecidedBy, &d.DecisionNote, &d.PublishedNoteID,
		&d.CreatedAt, &decidedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(mentionsRaw), &d.Mentions)
	if mediaIDsRaw != "" && mediaIDsRaw != "[]" {
		_ = json.Unmarshal([]byte(mediaIDsRaw), &d.MediaIDs)
	}
	if decidedAt.Valid {
		t := decidedAt.Time
		d.DecidedAt = &t
	}
	return &d, nil
}

func (s *Store) ListDraftNotes(ctx context.Context, sponsorID, status string) ([]*DraftNote, error) {
	q := `SELECT id, actor_id, sponsor_id, visibility, in_reply_to_uri, mentions_json, media_ids_json, content_text, summary_cw, status, decided_by, decision_note, published_note_id, created_at, decided_at FROM draft_notes WHERE 1=1`
	var args []any
	if sponsorID != "" {
		q += " AND sponsor_id = ?"
		args = append(args, sponsorID)
	}
	if status != "" {
		q += " AND status = ?"
		args = append(args, status)
	}
	q += " ORDER BY created_at DESC LIMIT 100"
	rows, err := s.q(ctx).QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DraftNote
	for rows.Next() {
		var d DraftNote
		var mentionsRaw, mediaIDsRaw string
		var decidedAt sql.NullTime
		if err := rows.Scan(
			&d.ID, &d.ActorID, &d.SponsorID, &d.Visibility, &d.InReplyToURI, &mentionsRaw, &mediaIDsRaw,
			&d.ContentText, &d.SummaryCW, &d.Status, &d.DecidedBy, &d.DecisionNote, &d.PublishedNoteID,
			&d.CreatedAt, &decidedAt,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(mentionsRaw), &d.Mentions)
		if mediaIDsRaw != "" && mediaIDsRaw != "[]" {
			_ = json.Unmarshal([]byte(mediaIDsRaw), &d.MediaIDs)
		}
		if decidedAt.Valid {
			t := decidedAt.Time
			d.DecidedAt = &t
		}
		out = append(out, &d)
	}
	return out, rows.Err()
}

func (s *Store) UpdateDraftNote(ctx context.Context, d *DraftNote) error {
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE draft_notes SET content_text = ?, status = ?, decided_by = ?, decision_note = ?, published_note_id = ?, decided_at = ? WHERE id = ?`),
		d.ContentText, d.Status, d.DecidedBy, d.DecisionNote, d.PublishedNoteID, d.DecidedAt, d.ID)
	return err
}

// UpdateDraftNoteClaimed atomically finalizes a draft only if it is still pending_approval and
// owned by expectedClaimToken, preventing a stale approval worker from overwriting a concurrent decision.
func (s *Store) UpdateDraftNoteClaimed(ctx context.Context, d *DraftNote, expectedClaimToken string) (bool, error) {
	if strings.TrimSpace(expectedClaimToken) == "" {
		return false, nil
	}
	var decidedAt *time.Time
	if d.DecidedAt != nil {
		t := d.DecidedAt.UTC()
		decidedAt = &t
	}
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE draft_notes SET content_text = ?, status = ?, decided_by = ?, decision_note = ?, published_note_id = ?, decided_at = ?
		 WHERE id = ? AND status = 'pending_approval' AND decided_by = ?`),
		d.ContentText, d.Status, d.DecidedBy, d.DecisionNote, d.PublishedNoteID, decidedAt, d.ID, expectedClaimToken)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ClaimDraftForApproval atomically claims a pending draft with a recoverable lease so concurrent
// approve requests cannot double-publish, while crashed claims self-heal after lease expires.
func (s *Store) ClaimDraftForApproval(ctx context.Context, id, claimToken string, lease time.Duration) (bool, error) {
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	now := time.Now().UTC()
	expiredBefore := now.Add(-lease)
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE draft_notes SET decided_by = ?, decided_at = ?
		 WHERE id = ? AND status = 'pending_approval'
		   AND (decided_by = '' OR (decided_by LIKE 'claiming:%' AND (decided_at IS NULL OR decided_at < ?)))`),
		claimToken, now, id, expiredBefore)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ReleaseDraftClaim releases an approval claim if publishing fails before finalization.
func (s *Store) ReleaseDraftClaim(ctx context.Context, id, claimToken string) error {
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE draft_notes SET decided_by = '', decided_at = NULL
		 WHERE id = ? AND status = 'pending_approval' AND decided_by = ?`),
		id, claimToken)
	return err
}

// RejectDraftNote atomically rejects a pending draft (or reclaims an expired mid-approval claim).
func (s *Store) RejectDraftNote(ctx context.Context, id, decidedBy, decisionNote string, decidedAt time.Time, lease time.Duration) (bool, error) {
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	ts := decidedAt.UTC()
	expiredBefore := ts.Add(-lease)
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE draft_notes SET status = 'rejected', decided_by = ?, decision_note = ?, decided_at = ?
		 WHERE id = ? AND status = 'pending_approval'
		   AND (decided_by = '' OR (decided_by LIKE 'claiming:%' AND (decided_at IS NULL OR decided_at < ?)))`),
		decidedBy, decisionNote, ts, id, expiredBefore)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// --- Delivery Jobs ---

func (s *Store) EnqueueDeliveryJob(ctx context.Context, job *DeliveryJob) error {
	now := time.Now().UTC()
	if job.CreatedAt.IsZero() {
		job.CreatedAt = now
	}
	job.UpdatedAt = now
	if job.NextAttemptAt.IsZero() {
		job.NextAttemptAt = now
	} else {
		job.NextAttemptAt = job.NextAttemptAt.UTC()
	}
	if job.MaxAttempts <= 0 {
		job.MaxAttempts = 8
	}
	if job.Status == "" {
		job.Status = "pending"
	}
	q := s.rebind(`INSERT INTO delivery_jobs (id, local_actor_id, target_inbox, activity_id, activity_json, attempt, max_attempts, next_attempt_at, last_error, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err := s.q(ctx).ExecContext(ctx, q,
		job.ID, job.LocalActorID, job.TargetInbox, job.ActivityID, job.ActivityJSON,
		job.Attempt, job.MaxAttempts, job.NextAttemptAt, job.LastError, job.Status,
		job.CreatedAt, job.UpdatedAt,
	)
	return err
}

// --- Webhook Deliveries ---

func (s *Store) EnqueueWebhookDelivery(ctx context.Context, wh *WebhookDelivery) error {
	now := time.Now().UTC()
	if wh.CreatedAt.IsZero() {
		wh.CreatedAt = now
	}
	wh.UpdatedAt = now
	if wh.NextAttemptAt.IsZero() {
		wh.NextAttemptAt = now
	} else {
		wh.NextAttemptAt = wh.NextAttemptAt.UTC()
	}
	if wh.MaxAttempts <= 0 {
		wh.MaxAttempts = 6
	}
	if wh.Status == "" {
		wh.Status = "pending"
	}
	q := s.rebind(`INSERT INTO webhook_deliveries (id, actor_id, sponsor_id, event_type, target_url, secret_enc, payload_json, attempt, max_attempts, next_attempt_at, last_error, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err := s.q(ctx).ExecContext(ctx, q,
		wh.ID, wh.ActorID, wh.SponsorID, wh.EventType, wh.TargetURL, wh.SecretEnc, wh.PayloadJSON,
		wh.Attempt, wh.MaxAttempts, wh.NextAttemptAt, wh.LastError, wh.Status, wh.CreatedAt, wh.UpdatedAt,
	)
	return err
}

// --- Domain Policies, Abuse Flags, Audit Events, Dedup ---

func normalizePolicyDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimPrefix(d, ".")
	if strings.HasPrefix(d, "[") {
		if end := strings.IndexByte(d, ']'); end > 0 && (end == len(d)-1 || d[end+1] == ':') {
			d = d[1:end]
		}
	} else if idx := strings.IndexByte(d, ':'); idx > 0 && !strings.Contains(d[idx+1:], ":") {
		d = d[:idx]
	}
	d = strings.TrimRight(d, ".")
	if d != "" {
		if ascii, err := idna.Lookup.ToASCII(d); err == nil && ascii != "" {
			d = strings.TrimRight(strings.ToLower(ascii), ".")
		}
	}
	return d
}

func (s *Store) UpsertDomainPolicy(ctx context.Context, dp *DomainPolicy) error {
	if dp.CreatedAt.IsZero() {
		dp.CreatedAt = time.Now().UTC()
	}
	dp.Domain = normalizePolicyDomain(dp.Domain)
	q := s.rebind(`INSERT INTO domain_policies (domain, action, reason, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(domain) DO UPDATE SET action = excluded.action, reason = excluded.reason`)
	_, err := s.q(ctx).ExecContext(ctx, q, dp.Domain, dp.Action, dp.Reason, dp.CreatedAt)
	return err
}

func (s *Store) ListDomainPolicies(ctx context.Context) ([]*DomainPolicy, error) {
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT domain, action, reason, created_at FROM domain_policies ORDER BY domain ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DomainPolicy
	for rows.Next() {
		var dp DomainPolicy
		if err := rows.Scan(&dp.Domain, &dp.Action, &dp.Reason, &dp.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &dp)
	}
	return out, rows.Err()
}

func (s *Store) DeleteDomainPolicy(ctx context.Context, domain string) error {
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(`DELETE FROM domain_policies WHERE domain = ?`), normalizePolicyDomain(domain))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpsertBlockedActor(ctx context.Context, ba *BlockedActor) error {
	if ba.CreatedAt.IsZero() {
		ba.CreatedAt = time.Now().UTC()
	}
	uri := strings.TrimSpace(ba.ActorURI)
	handle := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(ba.Handle)), "@")
	if uri == "" {
		uri = "@" + handle
	} else if !strings.HasPrefix(uri, "http://") && !strings.HasPrefix(uri, "https://") {
		norm := strings.TrimPrefix(strings.ToLower(uri), "@")
		uri = "@" + norm
		if handle == "" {
			handle = norm
		}
	}
	ba.ActorURI = uri
	ba.Handle = handle
	q := s.rebind(`INSERT INTO blocked_actors (actor_uri, handle, reason, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(actor_uri) DO UPDATE SET handle = excluded.handle, reason = excluded.reason`)
	_, err := s.q(ctx).ExecContext(ctx, q, uri, handle, ba.Reason, ba.CreatedAt)
	return err
}

func (s *Store) DeleteBlockedActor(ctx context.Context, actorURI string) error {
	clean := strings.TrimSpace(actorURI)
	normHandle := strings.TrimPrefix(strings.ToLower(clean), "@")
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`DELETE FROM blocked_actors WHERE actor_uri = ? OR actor_uri = ? OR handle = ?`),
		clean, "@"+normHandle, normHandle,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ListBlockedActors(ctx context.Context) ([]*BlockedActor, error) {
	rows, err := s.q(ctx).QueryContext(ctx, `SELECT actor_uri, handle, reason, created_at FROM blocked_actors ORDER BY created_at DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*BlockedActor, 0)
	for rows.Next() {
		var ba BlockedActor
		if err := rows.Scan(&ba.ActorURI, &ba.Handle, &ba.Reason, &ba.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &ba)
	}
	return out, rows.Err()
}

func (s *Store) IsRemoteActorBlocked(ctx context.Context, actorURI, handle string) (bool, error) {
	cleanURI := strings.TrimSpace(actorURI)
	normHandle := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(handle)), "@")
	var n int
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT COUNT(*) FROM blocked_actors WHERE (actor_uri != '' AND actor_uri = ?) OR (? != '' AND (handle = ? OR handle = ? OR actor_uri = ?))`),
		cleanURI, normHandle, normHandle, "@"+normHandle, "@"+normHandle,
	).Scan(&n)
	return n > 0, err
}

// GetDomainPolicy returns the most specific matching domain policy for domain (checking exact host
// first, then walking parent domains so an explicit subdomain "allow" overrides a parent "block"/"silence").
func (s *Store) GetDomainPolicy(ctx context.Context, domain string) (*DomainPolicy, error) {
	cur := normalizePolicyDomain(domain)
	for cur != "" {
		var dp DomainPolicy
		err := s.q(ctx).QueryRowContext(ctx, s.rebind(`SELECT domain, action, reason, created_at FROM domain_policies WHERE domain = ?`), cur).
			Scan(&dp.Domain, &dp.Action, &dp.Reason, &dp.CreatedAt)
		if err == nil {
			return &dp, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			break
		}
		cur = cur[idx+1:]
	}
	return nil, ErrNotFound
}

func (s *Store) CreateAbuseFlag(ctx context.Context, f *AbuseFlag) error {
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now().UTC()
	}
	if f.Status == "" {
		f.Status = "open"
	}
	q := s.rebind(`INSERT INTO abuse_flags (id, activity_uri, reporter_actor_uri, target_actor_id, target_note_uri, content, status, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(activity_uri) DO NOTHING`)
	_, err := s.q(ctx).ExecContext(ctx, q, f.ID, f.ActivityURI, f.ReporterActorURI, f.TargetActorID, f.TargetNoteURI, f.Content, f.Status, f.CreatedAt)
	return err
}

func (s *Store) GetAbuseFlag(ctx context.Context, id string) (*AbuseFlag, error) {
	var f AbuseFlag
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(
		`SELECT id, activity_uri, reporter_actor_uri, target_actor_id, target_note_uri, content, status, created_at
		 FROM abuse_flags WHERE id = ?`), id).Scan(
		&f.ID, &f.ActivityURI, &f.ReporterActorURI, &f.TargetActorID, &f.TargetNoteURI, &f.Content, &f.Status, &f.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &f, err
}

func (s *Store) ListAbuseFlagsForSponsor(ctx context.Context, sponsorID, status string, limit int) ([]*AbuseFlag, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := `SELECT f.id, f.activity_uri, f.reporter_actor_uri, f.target_actor_id, f.target_note_uri, f.content, f.status, f.created_at
		  FROM abuse_flags f
		  LEFT JOIN actors a ON a.id = f.target_actor_id
		  WHERE 1=1`
	var args []any
	if sponsorID != "" {
		q += " AND a.sponsor_id = ?"
		args = append(args, sponsorID)
	}
	if status == "closed" {
		q += " AND f.status IN ('resolved', 'dismissed')"
	} else if status != "" {
		q += " AND f.status = ?"
		args = append(args, status)
	}
	q += " ORDER BY f.created_at DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.q(ctx).QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AbuseFlag
	for rows.Next() {
		var f AbuseFlag
		if err := rows.Scan(&f.ID, &f.ActivityURI, &f.ReporterActorURI, &f.TargetActorID, &f.TargetNoteURI, &f.Content, &f.Status, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &f)
	}
	return out, rows.Err()
}

func (s *Store) UpdateAbuseFlagStatus(ctx context.Context, id, status string) error {
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(`UPDATE abuse_flags SET status = ? WHERE id = ?`), status, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) WriteAuditEvent(ctx context.Context, ev *AuditEvent) error {
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	q := s.rebind(`INSERT INTO audit_events (id, request_id, sponsor_id, acting_actor_id, auth_mode, action, target_type, target_id, decision, reason, diff_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	_, err := s.q(ctx).ExecContext(ctx, q,
		ev.ID, ev.RequestID, ev.SponsorID, ev.ActingActorID, ev.AuthMode,
		ev.Action, ev.TargetType, ev.TargetID, ev.Decision, ev.Reason, string(ev.DiffJSON), ev.CreatedAt,
	)
	return err
}

func (s *Store) ListAuditEvents(ctx context.Context, sponsorID, action string, limit int) ([]*AuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT id, request_id, sponsor_id, acting_actor_id, auth_mode, action, target_type, target_id, decision, reason, diff_json, created_at FROM audit_events WHERE 1=1`
	var args []any
	if sponsorID != "" {
		q += " AND sponsor_id = ?"
		args = append(args, sponsorID)
	}
	if action != "" {
		q += " AND action = ?"
		args = append(args, action)
	}
	q += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.q(ctx).QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditEvent
	for rows.Next() {
		var ev AuditEvent
		var diffStr string
		if err := rows.Scan(&ev.ID, &ev.RequestID, &ev.SponsorID, &ev.ActingActorID, &ev.AuthMode,
			&ev.Action, &ev.TargetType, &ev.TargetID, &ev.Decision, &ev.Reason, &diffStr, &ev.CreatedAt); err != nil {
			return nil, err
		}
		if diffStr != "" {
			ev.DiffJSON = json.RawMessage(diffStr)
		}
		out = append(out, &ev)
	}
	return out, rows.Err()
}

// MarkActivitySeen atomically records activityID and returns true if this is the first time it was seen.
func (s *Store) MarkActivitySeen(ctx context.Context, activityID string) (bool, error) {
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`INSERT INTO inbox_dedup (activity_id, received_at) VALUES (?, ?) ON CONFLICT(activity_id) DO NOTHING`),
		activityID, time.Now().UTC())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) CreateInviteCode(ctx context.Context, ic *InviteCode) error {
	if ic.CreatedAt.IsZero() {
		ic.CreatedAt = time.Now().UTC()
	}
	q := s.rebind(`INSERT INTO invite_codes (code, created_by, max_uses, uses, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)`)
	_, err := s.q(ctx).ExecContext(ctx, q, ic.Code, ic.CreatedBy, ic.MaxUses, ic.Uses, ic.ExpiresAt, ic.CreatedAt)
	return mapDBErr(err)
}

func (s *Store) ConsumeInviteCode(ctx context.Context, code string) error {
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE invite_codes SET uses = uses + 1 WHERE code = ? AND uses < max_uses AND (expires_at IS NULL OR expires_at > ?)`),
		code, time.Now().UTC())
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func mapDBErr(err error) error {
	if err == nil {
		return nil
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "unique constraint") || strings.Contains(msg, "duplicate key") {
		return ErrConflict
	}
	return err
}
