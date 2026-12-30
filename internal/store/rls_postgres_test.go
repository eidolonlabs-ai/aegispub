package store

import (
	"context"
	"os"
	"testing"
	"time"
)

// TestPostgresRLSSponsorIsolation proves that PostgreSQL Row-Level Security (RLS)
// enforces sponsor isolation at the database engine level — even when a query omits
// a WHERE sponsor_id clause — when executing under a NOBYPASSRLS runtime role inside
// Store.WithSponsorScope.
func TestPostgresRLSSponsorIsolation(t *testing.T) {
	dsn := os.Getenv("AEGIS_TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("set AEGIS_TEST_POSTGRES_URL to run PostgreSQL RLS isolation test")
	}

	ctx := context.Background()
	st, err := Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open postgres store: %v", err)
	}
	defer st.Close()

	// Ensure a non-superuser NOBYPASSRLS role exists so RLS is enforced even when the
	// test DSN connects as a database superuser.
	const rlsRole = "aegis_rls_test_runtime"
	_, _ = st.db.ExecContext(ctx, `DO $$ BEGIN
		IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '`+rlsRole+`') THEN
			CREATE ROLE `+rlsRole+` NOLOGIN NOSUPERUSER NOBYPASSRLS;
		END IF;
	END $$;`)
	if _, err := st.db.ExecContext(ctx, `GRANT SELECT, INSERT, UPDATE, DELETE ON sponsors, actors, draft_notes, abuse_flags, audit_events, actor_tokens, media_attachments TO `+rlsRole); err != nil {
		t.Fatalf("grant privileges to rls role: %v", err)
	}

	now := time.Now().UTC()
	spA := "rls-sp-a-" + now.Format("150405.000")
	spB := "rls-sp-b-" + now.Format("150405.000")
	actA := "rls-act-a-" + now.Format("150405.000")
	actB := "rls-act-b-" + now.Format("150405.000")

	for _, sp := range []*Sponsor{
		{ID: spA, ExternalRef: spA, DisplayName: "Sponsor A", Status: "active", MaxAgents: 5, CreatedAt: now, UpdatedAt: now},
		{ID: spB, ExternalRef: spB, DisplayName: "Sponsor B", Status: "active", MaxAgents: 5, CreatedAt: now, UpdatedAt: now},
	} {
		if err := st.CreateSponsor(ctx, sp); err != nil {
			t.Fatalf("create sponsor %s: %v", sp.ID, err)
		}
	}
	defer func() {
		_, _ = st.db.ExecContext(ctx, `DELETE FROM media_attachments WHERE id IN ($1, $2)`, "med-"+spA, "med-"+spB)
		_, _ = st.db.ExecContext(ctx, `DELETE FROM actor_tokens WHERE id IN ($1, $2)`, "tok-"+spA, "tok-"+spB)
		_, _ = st.db.ExecContext(ctx, `DELETE FROM abuse_flags WHERE id IN ($1, $2)`, "flag-"+spA, "flag-"+spB)
		_, _ = st.db.ExecContext(ctx, `DELETE FROM audit_events WHERE id IN ($1, $2)`, "ev-"+spA, "ev-"+spB)
		_, _ = st.db.ExecContext(ctx, `DELETE FROM draft_notes WHERE id IN ($1, $2)`, "dr-"+spA, "dr-"+spB)
		_, _ = st.db.ExecContext(ctx, `DELETE FROM actors WHERE id IN ($1, $2)`, actA, actB)
		_, _ = st.db.ExecContext(ctx, `DELETE FROM sponsors WHERE id IN ($1, $2)`, spA, spB)
	}()

	for _, a := range []*Actor{
		{ID: actA, Handle: "rlsa" + now.Format("150405"), Kind: "agent", SponsorID: spA, SponsorVisibility: "private", DisplayName: "Agent A", RSAPublicKeyPEM: "pk", RSAPrivateKeyEnc: "sk", PublicKeyURI: "https://example.org/users/rlsa#main-key", Status: "active", Governance: GovernancePolicy{AutonomyMode: "bounded_autonomous"}, CreatedAt: now, UpdatedAt: now},
		{ID: actB, Handle: "rlsb" + now.Format("150405"), Kind: "agent", SponsorID: spB, SponsorVisibility: "private", DisplayName: "Agent B", RSAPublicKeyPEM: "pk", RSAPrivateKeyEnc: "sk", PublicKeyURI: "https://example.org/users/rlsb#main-key", Status: "active", Governance: GovernancePolicy{AutonomyMode: "bounded_autonomous"}, CreatedAt: now, UpdatedAt: now},
	} {
		if err := st.CreateActor(ctx, a); err != nil {
			t.Fatalf("create actor %s: %v", a.ID, err)
		}
	}
	if err := st.CreateDraftNote(ctx, &DraftNote{ID: "dr-" + spA, ActorID: actA, SponsorID: spA, Visibility: "public", ContentText: "A draft", Status: "pending_approval", CreatedAt: now}); err != nil {
		t.Fatalf("create draft A: %v", err)
	}
	if err := st.CreateDraftNote(ctx, &DraftNote{ID: "dr-" + spB, ActorID: actB, SponsorID: spB, Visibility: "public", ContentText: "B draft", Status: "pending_approval", CreatedAt: now}); err != nil {
		t.Fatalf("create draft B: %v", err)
	}
	if err := st.CreateAbuseFlag(ctx, &AbuseFlag{ID: "flag-" + spA, ActivityURI: "https://example.org/flag/" + spA, ReporterActorURI: "https://example.org/mod", TargetActorID: actA, Content: "flag A", Status: "open", CreatedAt: now}); err != nil {
		t.Fatalf("create flag A: %v", err)
	}
	if err := st.CreateAbuseFlag(ctx, &AbuseFlag{ID: "flag-" + spB, ActivityURI: "https://example.org/flag/" + spB, ReporterActorURI: "https://example.org/mod", TargetActorID: actB, Content: "flag B", Status: "open", CreatedAt: now}); err != nil {
		t.Fatalf("create flag B: %v", err)
	}
	if err := st.WriteAuditEvent(ctx, &AuditEvent{ID: "ev-" + spA, SponsorID: spA, AuthMode: "oidc_human", Action: "test.a", Decision: "allowed", CreatedAt: now}); err != nil {
		t.Fatalf("write audit A: %v", err)
	}
	if err := st.WriteAuditEvent(ctx, &AuditEvent{ID: "ev-" + spB, SponsorID: spB, AuthMode: "oidc_human", Action: "test.b", Decision: "allowed", CreatedAt: now}); err != nil {
		t.Fatalf("write audit B: %v", err)
	}
	if err := st.CreateActorToken(ctx, &ActorToken{ID: "tok-" + spA, ActorID: actA, Name: "tA", TokenHash: "hash-" + spA, Scopes: []string{"post"}, CreatedAt: now}); err != nil {
		t.Fatalf("create token A: %v", err)
	}
	if err := st.CreateActorToken(ctx, &ActorToken{ID: "tok-" + spB, ActorID: actB, Name: "tB", TokenHash: "hash-" + spB, Scopes: []string{"post"}, CreatedAt: now}); err != nil {
		t.Fatalf("create token B: %v", err)
	}
	if err := st.CreateMediaAttachment(ctx, &MediaAttachment{ID: "med-" + spA, ActorID: actA, ContentType: "image/png", ETag: `"a"`, Data: []byte{1}, CreatedAt: now}); err != nil {
		t.Fatalf("create media A: %v", err)
	}
	if err := st.CreateMediaAttachment(ctx, &MediaAttachment{ID: "med-" + spB, ActorID: actB, ContentType: "image/png", ETag: `"b"`, Data: []byte{2}, CreatedAt: now}); err != nil {
		t.Fatalf("create media B: %v", err)
	}

	// Inside WithSponsorScope(spA) under a NOBYPASSRLS role, even unscoped SELECTs
	// and direct Store lookup methods must return ONLY Sponsor A's rows and ZERO of Sponsor B's.
	err = st.WithSponsorScope(ctx, spA, func(txCtx context.Context) error {
		if _, err := st.q(txCtx).ExecContext(txCtx, `SET LOCAL ROLE `+rlsRole); err != nil {
			return err
		}
		if _, err := st.GetActorByID(txCtx, actB); err == nil {
			t.Fatalf("expected GetActorByID(actB) to be blocked by RLS inside Sponsor A scope")
		}
		if _, err := st.GetDraftNote(txCtx, "dr-"+spB); err == nil {
			t.Fatalf("expected GetDraftNote(dr-spB) to be blocked by RLS inside Sponsor A scope")
		}
		if _, err := st.GetAbuseFlag(txCtx, "flag-"+spB); err == nil {
			t.Fatalf("expected GetAbuseFlag(flag-spB) to be blocked by RLS inside Sponsor A scope")
		}
		checks := []struct {
			table string
			col   string
			want  string
		}{
			{"sponsors", "id", spA},
			{"actors", "id", actA},
			{"draft_notes", "id", "dr-" + spA},
			{"abuse_flags", "id", "flag-" + spA},
			{"audit_events", "id", "ev-" + spA},
			{"actor_tokens", "id", "tok-" + spA},
			{"media_attachments", "id", "med-" + spA},
		}
		for _, tc := range checks {
			rows, err := st.q(txCtx).QueryContext(txCtx, `SELECT `+tc.col+` FROM `+tc.table)
			if err != nil {
				t.Fatalf("unscoped SELECT on %s failed: %v", tc.table, err)
			}
			var got []string
			for rows.Next() {
				var v string
				if err := rows.Scan(&v); err != nil {
					rows.Close()
					t.Fatalf("scan %s: %v", tc.table, err)
				}
				got = append(got, v)
			}
			rows.Close()
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("RLS leak on %s: expected [%s], got %v", tc.table, tc.want, got)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WithSponsorScope failed: %v", err)
	}

	// Regression test for pooled connection reuse under a persistent NOBYPASSRLS session:
	// Pin to 1 connection so post-commit queries reuse the exact connection where set_config(..., true)
	// ran (which resets custom GUCs to '' rather than NULL on transaction commit).
	st.db.SetMaxOpenConns(1)
	if _, err := st.db.ExecContext(ctx, `SET SESSION ROLE `+rlsRole); err != nil {
		t.Fatalf("set session role: %v", err)
	}
	defer func() { _, _ = st.db.ExecContext(ctx, `RESET ROLE`) }()

	if err := st.WithSponsorScope(ctx, spA, func(txCtx context.Context) error {
		if _, err := st.GetActorByID(txCtx, actB); err == nil {
			t.Fatalf("expected actB blocked inside spA scope")
		}
		return nil
	}); err != nil {
		t.Fatalf("scoped tx on pinned NOBYPASSRLS session: %v", err)
	}

	// After WithSponsorScope commits on that same NOBYPASSRLS connection, non-scoped reads
	// (such as native bearer token auth and public actor lookups) must succeed for ALL sponsors.
	if _, err := st.GetActorTokenByHash(ctx, "hash-"+spB); err != nil {
		t.Fatalf("post-commit pooled connection poisoned for actor_tokens lookup: %v", err)
	}
	if _, err := st.GetActorByID(ctx, actB); err != nil {
		t.Fatalf("post-commit pooled connection poisoned for actors lookup: %v", err)
	}
}
