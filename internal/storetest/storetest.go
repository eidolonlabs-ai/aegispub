// Package storetest opens an isolated PostgreSQL database per test using AEGIS_TEST_POSTGRES_URL
// (defaulting to postgres://postgres:aegis@127.0.0.1:55432/postgres?sslmode=disable).
package storetest

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

// DefaultTestPostgresURL is the local test PostgreSQL DSN used when AEGIS_TEST_POSTGRES_URL is unset.
const DefaultTestPostgresURL = "postgres://postgres:aegis@127.0.0.1:55432/postgres?sslmode=disable"

func redactDSN(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" {
		return u.Redacted()
	}
	return "<redacted-dsn>"
}

func createTempDB(ctx context.Context, t testing.TB) (dsn string, dropFn func(), err error) {
	t.Helper()
	admin := strings.TrimSpace(os.Getenv("AEGIS_TEST_POSTGRES_URL"))
	if admin == "" {
		admin = DefaultTestPostgresURL
	}
	u, err := url.Parse(admin)
	if err != nil || u.Scheme == "" {
		return "", nil, fmt.Errorf("AEGIS_TEST_POSTGRES_URL must be a postgres:// URL: %v", err)
	}
	name := "aegis_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	adminDB, err := sql.Open("pgx", admin)
	if err != nil {
		return "", nil, err
	}
	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		_ = adminDB.Close()
		return "", nil, fmt.Errorf("create test postgres database via %s: %w (start a local test container with: docker run -d --name aegispub-test-pg -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=aegis postgres:16-alpine, or set AEGIS_TEST_POSTGRES_URL)", redactDSN(admin), err)
	}
	u.Path = "/" + name
	drop := func() {
		_, _ = adminDB.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		_ = adminDB.Close()
	}
	return u.String(), drop, nil
}

// Open returns a migrated, isolated PostgreSQL store that is dropped when the test ends.
func Open(ctx context.Context, t testing.TB) (*store.Store, error) {
	t.Helper()
	dsn, drop, err := createTempDB(ctx, t)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(ctx, dsn)
	if err != nil {
		drop()
		return nil, err
	}
	t.Cleanup(func() {
		_ = st.Close()
		drop()
	})
	return st, nil
}

// OpenRawDB returns an unmigrated, isolated *sql.DB (used by database importer fixture tests)
// that is dropped when the test ends.
func OpenRawDB(ctx context.Context, t testing.TB) (*sql.DB, error) {
	t.Helper()
	dsn, drop, err := createTempDB(ctx, t)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		drop()
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		drop()
		return nil, err
	}
	t.Cleanup(func() {
		_ = db.Close()
		drop()
	})
	return db, nil
}
