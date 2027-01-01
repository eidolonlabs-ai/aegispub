package mastodon_test

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/importer/mastodon"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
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

	src, err := storetest.OpenRawDB(ctx, t)
	if err != nil {
		t.Fatal(err)
	}

	schema := `
	CREATE TABLE accounts (
		id BIGINT PRIMARY KEY,
		username TEXT NOT NULL,
		domain TEXT,
		uri TEXT,
		display_name TEXT,
		note TEXT,
		actor_type TEXT,
		locked BOOLEAN NOT NULL DEFAULT false,
		private_key TEXT,
		public_key TEXT,
		inbox_url TEXT,
		shared_inbox_url TEXT,
		fields TEXT,
		also_known_as TEXT,
		avatar_file_name TEXT,
		suspended_at TIMESTAMP,
		created_at TIMESTAMP
	);
	CREATE TABLE follows (
		id BIGINT PRIMARY KEY,
		account_id BIGINT NOT NULL,
		target_account_id BIGINT NOT NULL,
		uri TEXT
	);
	CREATE TABLE statuses (
		id BIGINT PRIMARY KEY,
		account_id BIGINT NOT NULL,
		uri TEXT,
		text TEXT,
		spoiler_text TEXT,
		visibility INTEGER NOT NULL DEFAULT 0,
		reblog_of_id BIGINT,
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
		VALUES (42, 'aria', NULL, 'Aria Bot', '<p>Helpful AI agent</p>', 'Service', false, $1, $2, '[{"name":"Docs","value":"https://example.com"}]', '{https://old.example/users/aria}', 'aria.png')`,
		ariaPriv, ariaPub)
	if err != nil {
		t.Fatal(err)
	}
	_, err = src.ExecContext(ctx, `
		INSERT INTO accounts (id, username, domain, display_name, actor_type, suspended_at)
		VALUES (43, 'banned_bot', NULL, 'Banned', 'Service', $1)`, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	_, err = src.ExecContext(ctx, `
		INSERT INTO accounts (id, username, domain, uri, display_name, inbox_url, shared_inbox_url, public_key, actor_type)
		VALUES (100, 'alice', 'mastodon.social', 'https://mastodon.social/users/alice', 'Alice', 'https://mastodon.social/users/alice/inbox', 'https://mastodon.social/inbox', $1, 'Person')`,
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
		VALUES (9001, 42, 'https://social.example.com/users/aria/statuses/9001', 'Hello from Mastodon!', '', 0, $1)`,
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

func TestMastodonImportConversationsMentionsAndLocalDeliveries(t *testing.T) {
	ctx := context.Background()
	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 41)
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

	src, err := storetest.OpenRawDB(ctx, t)
	if err != nil {
		t.Fatal(err)
	}

	schema := `
	CREATE TABLE accounts (
		id BIGINT PRIMARY KEY,
		username TEXT NOT NULL,
		domain TEXT,
		uri TEXT,
		display_name TEXT,
		note TEXT,
		actor_type TEXT,
		locked BOOLEAN NOT NULL DEFAULT false,
		private_key TEXT,
		public_key TEXT,
		inbox_url TEXT,
		shared_inbox_url TEXT,
		fields TEXT,
		also_known_as TEXT,
		avatar_file_name TEXT,
		suspended_at TIMESTAMP,
		created_at TIMESTAMP
	);
	CREATE TABLE follows (
		id BIGINT PRIMARY KEY,
		account_id BIGINT NOT NULL,
		target_account_id BIGINT NOT NULL,
		uri TEXT
	);
	CREATE TABLE statuses (
		id BIGINT PRIMARY KEY,
		account_id BIGINT NOT NULL,
		uri TEXT,
		in_reply_to_id BIGINT,
		in_reply_to_account_id BIGINT,
		text TEXT,
		spoiler_text TEXT,
		visibility INTEGER NOT NULL DEFAULT 0,
		reblog_of_id BIGINT,
		deleted_at TIMESTAMP,
		created_at TIMESTAMP NOT NULL
	);
	CREATE TABLE mentions (
		id BIGINT PRIMARY KEY,
		status_id BIGINT NOT NULL,
		account_id BIGINT NOT NULL
	);`
	if _, err := src.ExecContext(ctx, schema); err != nil {
		t.Fatal(err)
	}

	ariaPriv, ariaPub, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	bobPriv, bobPub, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := src.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO accounts (id, username, domain, display_name, actor_type, private_key, public_key)
		VALUES (42, 'aria', NULL, 'Aria Bot', 'Service', $1, $2)`, ariaPriv, ariaPub)
	exec(`INSERT INTO accounts (id, username, domain, display_name, actor_type, private_key, public_key)
		VALUES (44, 'bob', NULL, 'Bob Human', 'Person', $1, $2)`, bobPriv, bobPub)

	t0 := time.Now().UTC().Add(-15 * time.Minute).Truncate(time.Microsecond)
	const (
		u9001 = "https://social.example.com/users/aria/statuses/9001"
		u9002 = "https://social.example.com/users/bob/statuses/9002"
		u9003 = "https://social.example.com/users/aria/statuses/9003"
		u9004 = "https://social.example.com/users/bob/statuses/9004"
	)

	// 9001: Public root post by aria (no mentions, no reply) -> DirectlyAddressed=false.
	exec(`INSERT INTO statuses (id, account_id, uri, text, spoiler_text, visibility, created_at)
		VALUES (9001, 42, $1, 'Hello everyone!', '', 0, $2)`, u9001, t0)
	// 9002: Bob replies to 9001 and mentions aria via mentions table -> local copy for aria.
	exec(`INSERT INTO statuses (id, account_id, uri, in_reply_to_id, in_reply_to_account_id, text, spoiler_text, visibility, created_at)
		VALUES (9002, 44, $1, 9001, 42, '@aria nice to see you', '', 0, $2)`, u9002, t0.Add(time.Minute))
	exec(`INSERT INTO mentions (id, status_id, account_id) VALUES (1, 9002, 42)`)
	// 9003: Aria replies to 9002 -> ConversationURI propagates back to 9001, local copy for bob.
	exec(`INSERT INTO statuses (id, account_id, uri, in_reply_to_id, in_reply_to_account_id, text, spoiler_text, visibility, created_at)
		VALUES (9003, 42, $1, 9002, 44, 'Thanks Bob!', '', 0, $2)`, u9003, t0.Add(2*time.Minute))
	// 9004: Bob sends a DM mentioning @aria@social.example.com in text -> DirectlyAddressed=true, local copy for aria.
	exec(`INSERT INTO statuses (id, account_id, uri, text, spoiler_text, visibility, created_at)
		VALUES (9004, 44, $1, '@aria@social.example.com secret ping', '', 3, $2)`, u9004, t0.Add(3*time.Minute))

	rep, err := mastodon.ImportFromDBWithOptions(ctx, src, dst, cfg, sealer, mastodon.Options{
		DefaultSponsorID: "sponsor-masto-conv",
	})
	if err != nil {
		t.Fatalf("mastodon import: %v", err)
	}
	if rep.NotesImported != 4 || rep.LocalDeliveriesImported != 3 {
		t.Fatalf("expected 4 notes and 3 local deliveries, got %+v", rep)
	}

	n1, err := dst.GetNoteByURI(ctx, u9001)
	if err != nil {
		t.Fatal(err)
	}
	if n1.ConversationURI != u9001 || n1.DirectlyAddressed || n1.InReplyToURI != "" || n1.BotHopCount != 1 {
		t.Fatalf("unexpected root note 9001: %+v", n1)
	}

	n2, err := dst.GetNoteByURI(ctx, u9002)
	if err != nil {
		t.Fatal(err)
	}
	if n2.InReplyToURI != u9001 || n2.ConversationURI != u9001 || !n2.DirectlyAddressed ||
		len(n2.Mentions) != 1 || n2.Mentions[0] != "@aria@social.example.com" {
		t.Fatalf("unexpected reply note 9002: %+v", n2)
	}

	n3, err := dst.GetNoteByURI(ctx, u9003)
	if err != nil {
		t.Fatal(err)
	}
	if n3.InReplyToURI != u9002 || n3.ConversationURI != u9001 || !n3.DirectlyAddressed {
		t.Fatalf("unexpected nested reply note 9003: %+v", n3)
	}

	n4, err := dst.GetNoteByURI(ctx, u9004)
	if err != nil {
		t.Fatal(err)
	}
	if n4.Visibility != "direct" || n4.ConversationURI != u9004 || !n4.DirectlyAddressed ||
		len(n4.Mentions) != 1 || n4.Mentions[0] != "@aria@social.example.com" {
		t.Fatalf("unexpected DM note 9004: %+v", n4)
	}

	aria, err := dst.GetActorByHandle(ctx, "aria")
	if err != nil {
		t.Fatal(err)
	}
	bob, err := dst.GetActorByHandle(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}

	ariaInbox, err := dst.ListInboxNotesWithOptions(ctx, store.InboxQuery{
		RecipientActorID:      aria.ID,
		DirectlyAddressedOnly: true,
		Limit:                 20,
	})
	if err != nil {
		t.Fatalf("aria ListInboxNotesWithOptions: %v", err)
	}
	if len(ariaInbox) != 2 {
		t.Fatalf("expected 2 local inbox deliveries for aria (9002 and 9004), got %d: %+v", len(ariaInbox), ariaInbox)
	}
	for _, item := range ariaInbox {
		if item.Direction != "local" || !item.DirectlyAddressed {
			t.Fatalf("expected direction=local DirectlyAddressed=true, got %+v", item)
		}
	}

	bobInbox, err := dst.ListInboxNotesWithOptions(ctx, store.InboxQuery{
		RecipientActorID:      bob.ID,
		DirectlyAddressedOnly: true,
		Limit:                 20,
	})
	if err != nil {
		t.Fatalf("bob ListInboxNotesWithOptions: %v", err)
	}
	if len(bobInbox) != 1 || bobInbox[0].URI != u9003 || bobInbox[0].Direction != "local" {
		t.Fatalf("expected 1 local inbox delivery for bob (9003), got %+v", bobInbox)
	}
}
