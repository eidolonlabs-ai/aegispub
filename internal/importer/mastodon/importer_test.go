package mastodon_test

import (
	"context"
	"database/sql"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/importer/mastodon"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
)

const tinyPNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="

func TestMastodonImportPreservesKeysFollowersStatusesAndAvatars(t *testing.T) {
	ctx := context.Background()
	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 21)
	}
	sealer, err := crypto.NewSealer(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Scheme:        "https",
		HostDomain:    "social.example.com",
		AccountDomain: "social.example.com",
	}

	src, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()

	schema := `
	CREATE TABLE accounts (
		id INTEGER PRIMARY KEY,
		username TEXT NOT NULL,
		domain TEXT,
		uri TEXT,
		display_name TEXT,
		note TEXT,
		actor_type TEXT,
		locked BOOLEAN NOT NULL DEFAULT 0,
		private_key TEXT,
		public_key TEXT,
		inbox_url TEXT,
		shared_inbox_url TEXT,
		fields TEXT,
		also_known_as TEXT,
		avatar_file_name TEXT,
		suspended_at TIMESTAMP
	);
	CREATE TABLE follows (
		id INTEGER PRIMARY KEY,
		account_id INTEGER NOT NULL,
		target_account_id INTEGER NOT NULL,
		uri TEXT
	);
	CREATE TABLE statuses (
		id INTEGER PRIMARY KEY,
		account_id INTEGER NOT NULL,
		uri TEXT,
		text TEXT,
		spoiler_text TEXT,
		visibility INTEGER NOT NULL DEFAULT 0,
		reblog_of_id INTEGER,
		deleted_at TIMESTAMP,
		created_at TIMESTAMP NOT NULL
	);`
	if _, err := src.ExecContext(ctx, schema); err != nil {
		t.Fatal(err)
	}

	ariaPriv, ariaPub, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, remotePub, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}

	// Local agent account (id=42), suspended account (id=43), and remote follower (id=100)
	_, err = src.ExecContext(ctx, `
		INSERT INTO accounts (id, username, domain, display_name, note, actor_type, locked, private_key, public_key, fields, also_known_as, avatar_file_name)
		VALUES (42, 'aria', NULL, 'Aria Bot', '<p>Helpful AI agent</p>', 'Service', 0, ?, ?, '[{"name":"Docs","value":"https://example.com"}]', '{https://old.example/users/aria}', 'aria.png')`,
		ariaPriv, ariaPub)
	if err != nil {
		t.Fatal(err)
	}
	_, err = src.ExecContext(ctx, `
		INSERT INTO accounts (id, username, domain, display_name, actor_type, suspended_at)
		VALUES (43, 'banned_bot', NULL, 'Banned', 'Service', ?)`, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	_, err = src.ExecContext(ctx, `
		INSERT INTO accounts (id, username, domain, uri, display_name, inbox_url, shared_inbox_url, public_key, actor_type)
		VALUES (100, 'alice', 'mastodon.social', 'https://mastodon.social/users/alice', 'Alice', 'https://mastodon.social/users/alice/inbox', 'https://mastodon.social/inbox', ?, 'Person')`,
		remotePub)
	if err != nil {
		t.Fatal(err)
	}
	_, err = src.ExecContext(ctx, `INSERT INTO follows (id, account_id, target_account_id, uri) VALUES (1, 100, 42, 'https://mastodon.social/follows/1')`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = src.ExecContext(ctx, `
		INSERT INTO statuses (id, account_id, uri, text, spoiler_text, visibility, created_at)
		VALUES (9001, 42, 'https://social.example.com/users/aria/statuses/9001', 'Hello from Mastodon!', '', 0, ?)`,
		time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}

	// Stage Paperclip-partitioned avatar: accounts/avatars/000/000/042/original/aria.png
	storageDir := t.TempDir()
	avatarPath := filepath.Join(storageDir, "accounts", "avatars", "000", "000", "042", "original", "aria.png")
	if err := os.MkdirAll(filepath.Dir(avatarPath), 0o755); err != nil {
		t.Fatal(err)
	}
	pngBytes, _ := base64.StdEncoding.DecodeString(tinyPNG)
	if err := os.WriteFile(avatarPath, pngBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := mastodon.ImportFromDBWithOptions(ctx, src, dst, cfg, sealer, mastodon.Options{
		DefaultSponsorID: "sponsor-masto",
		StorageDir:       storageDir,
	})
	if err != nil {
		t.Fatalf("mastodon import: %v", err)
	}
	if rep.LocalActorsImported != 1 || rep.AgentsImported != 1 || rep.RetiredImported != 1 || rep.AvatarsImported != 1 || rep.RemoteActorsImported != 1 || rep.FollowsImported != 1 || rep.NotesImported != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}

	actor, err := dst.GetActorByHandle(ctx, "aria")
	if err != nil {
		t.Fatal(err)
	}
	if actor.RSAPublicKeyPEM != ariaPub || actor.PublicKeyURI != "https://social.example.com/users/aria#main-key" {
		t.Fatalf("RSA public key or key URI mismatch: %s", actor.PublicKeyURI)
	}
	unsealed, err := sealer.Open(actor.RSAPrivateKeyEnc, actor.ID)
	if err != nil || string(unsealed) != ariaPriv {
		t.Fatalf("unsealed RSA private key did not match original Mastodon key: err=%v", err)
	}
	if _, err := dst.GetNoteByURI(ctx, "https://social.example.com/users/aria/statuses/9001"); err != nil {
		t.Fatalf("imported Mastodon status permalink missing: %v", err)
	}
	if _, err := dst.GetRetiredHandle(ctx, "banned_bot"); err != nil {
		t.Fatalf("suspended account not imported as RetiredHandle: %v", err)
	}
}
