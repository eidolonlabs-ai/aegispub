package gotosocial

import (
	"context"
	"database/sql"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

func TestImportFromGoToSocialFixture(t *testing.T) {
	ctx := context.Background()

	// Build an in-memory GoToSocial schema fixture
	gtsDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer gtsDB.Close()

	_, err = gtsDB.ExecContext(ctx, `
		CREATE TABLE accounts (
			id TEXT PRIMARY KEY,
			username TEXT NOT NULL,
			domain TEXT,
			uri TEXT,
			display_name TEXT,
			note TEXT,
			bot BOOLEAN,
			locked BOOLEAN,
			private_key TEXT,
			public_key TEXT,
			public_key_uri TEXT,
			inbox_uri TEXT,
			shared_inbox_uri TEXT,
			suspended_at TIMESTAMP
		);
		CREATE TABLE follows (
			id TEXT PRIMARY KEY,
			account_id TEXT NOT NULL,
			target_account_id TEXT NOT NULL,
			uri TEXT
		);
	`)
	if err != nil {
		t.Fatal(err)
	}

	privPEM, pubPEM, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, remPubPEM, _ := crypto.GenerateRSAKeypair()

	// Local bot account (Elena), retired/suspended account (oldbot), remote follower (@glassreef@mastodon.social)
	_, err = gtsDB.ExecContext(ctx, `
		INSERT INTO accounts (id, username, domain, uri, display_name, note, bot, locked, private_key, public_key, public_key_uri)
		VALUES ('gts-1', 'elena', '', 'https://social.eidolonlabs.ai/users/elena', 'Elena', 'Companion bio', 1, 0, ?, ?, 'https://social.eidolonlabs.ai/users/elena#main-key')`,
		privPEM, pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	_, err = gtsDB.ExecContext(ctx, `
		INSERT INTO accounts (id, username, domain, uri, display_name, bot, suspended_at)
		VALUES ('gts-2', 'oldbot', '', 'https://social.eidolonlabs.ai/users/oldbot', 'Old Bot', 1, ?)`,
		time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	_, err = gtsDB.ExecContext(ctx, `
		INSERT INTO accounts (id, username, domain, uri, display_name, bot, public_key, public_key_uri, inbox_uri, shared_inbox_uri)
		VALUES ('gts-rem-1', 'glassreef', 'mastodon.social', 'https://mastodon.social/users/glassreef', 'GlassReef', 0, ?, 'https://mastodon.social/users/glassreef#main-key', 'https://mastodon.social/users/glassreef/inbox', 'https://mastodon.social/inbox')`,
		remPubPEM)
	if err != nil {
		t.Fatal(err)
	}
	_, err = gtsDB.ExecContext(ctx, `
		INSERT INTO follows (id, account_id, target_account_id, uri)
		VALUES ('f-1', 'gts-rem-1', 'gts-1', 'https://mastodon.social/follow/1')`)
	if err != nil {
		t.Fatal(err)
	}

	dst, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()

	key := make([]byte, 32)
	sealer, _ := crypto.NewSealer(key)
	cfg := &config.Config{
		Scheme:        "https",
		HostDomain:    "social.eidolonlabs.ai",
		AccountDomain: "social.eidolonlabs.ai",
	}

	rep, err := ImportFromDB(ctx, gtsDB, dst, cfg, sealer, "sponsor-eidolon")
	if err != nil {
		t.Fatalf("ImportFromDB: %v", err)
	}
	if rep.LocalActorsImported != 1 || rep.RetiredImported != 1 || rep.RemoteActorsImported != 1 || rep.FollowsImported != 1 {
		t.Fatalf("unexpected import report: %+v", rep)
	}

	// Verify exact RSA key preservation
	elena, err := dst.GetActorByHandle(ctx, "elena")
	if err != nil {
		t.Fatal(err)
	}
	if elena.Kind != "agent" || elena.RSAPublicKeyPEM != pubPEM {
		t.Fatalf("expected preserved agent public key")
	}
	unsealedPriv, err := sealer.Open(elena.RSAPrivateKeyEnc, elena.ID)
	if err != nil || string(unsealedPriv) != privPEM {
		t.Fatalf("expected exact preserved RSA private key, err=%v", err)
	}

	// Verify retired handle tombstoned
	if _, err := dst.GetRetiredHandle(ctx, "oldbot"); err != nil {
		t.Fatalf("expected oldbot in retired_handles: %v", err)
	}

	// Verify follower preserved
	follows, err := dst.ListFollows(ctx, elena.ID, "inbound", "accepted")
	if err != nil || len(follows) != 1 || follows[0].RemoteActorURI != "https://mastodon.social/users/glassreef" {
		t.Fatalf("expected preserved follower, got %+v err=%v", follows, err)
	}
}
