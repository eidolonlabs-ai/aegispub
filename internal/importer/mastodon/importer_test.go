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

func TestMastodonImportNumericStatusOrderAndIdempotentReimport(t *testing.T) {
	ctx := context.Background()
	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 51)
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
	_, remotePub, err := crypto.GenerateRSAKeypair()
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

	t0 := time.Now().UTC().Add(-20 * time.Minute).Truncate(time.Microsecond)
	const (
		u999  = "https://social.example.com/users/aria/statuses/999"
		u1000 = "https://social.example.com/users/aria/statuses/1000"
		u1001 = "https://social.example.com/users/bob/statuses/1001"
	)

	// Insert 1000 and 1001 BEFORE 999 in physical table heap order as well, and cross the 999 -> 1000 digit boundary.
	// Lexicographically '1000' < '1001' < '999', so numeric BIGINT ORDER BY s.id ASC is required for 999 to be processed first.
	exec(`INSERT INTO statuses (id, account_id, uri, in_reply_to_id, in_reply_to_account_id, text, spoiler_text, visibility, created_at)
		VALUES (1000, 42, $1, 999, 42, 'Aria self-reply crossing 999->1000', '', 0, $2)`, u1000, t0.Add(time.Minute))
	exec(`INSERT INTO statuses (id, account_id, uri, in_reply_to_id, in_reply_to_account_id, text, spoiler_text, visibility, created_at)
		VALUES (1001, 44, $1, 1000, 42, '@aria reply at 1001', '', 0, $2)`, u1001, t0.Add(2*time.Minute))
	exec(`INSERT INTO mentions (id, status_id, account_id) VALUES (1, 1001, 42)`)
	exec(`INSERT INTO statuses (id, account_id, uri, text, spoiler_text, visibility, created_at)
		VALUES (999, 42, $1, 'Root post at 999', '', 0, $2)`, u999, t0)

	rep1, err := mastodon.ImportFromDBWithOptions(ctx, src, dst, cfg, sealer, mastodon.Options{
		DefaultSponsorID: "sponsor-masto-order",
	})
	if err != nil {
		t.Fatalf("first mastodon import: %v", err)
	}
	if rep1.LocalActorsImported != 2 || rep1.NotesImported != 3 || rep1.LocalDeliveriesImported != 1 {
		t.Fatalf("unexpected first import report: %+v", rep1)
	}

	n1000, err := dst.GetNoteByURI(ctx, u1000)
	if err != nil {
		t.Fatal(err)
	}
	if n1000.InReplyToURI != u999 || n1000.ConversationURI != u999 || n1000.BotHopCount != 2 {
		t.Fatalf("expected status 1000 to resolve parent 999 via numeric s.id sort, got inReplyTo=%q conv=%q hops=%d",
			n1000.InReplyToURI, n1000.ConversationURI, n1000.BotHopCount)
	}
	n1001, err := dst.GetNoteByURI(ctx, u1001)
	if err != nil {
		t.Fatal(err)
	}
	if n1001.InReplyToURI != u1000 || n1001.ConversationURI != u999 {
		t.Fatalf("expected status 1001 conversation to propagate to 999, got inReplyTo=%q conv=%q",
			n1001.InReplyToURI, n1001.ConversationURI)
	}

	// Re-import with unchanged DB: actors hit ErrConflict, no duplicate notes or deliveries created.
	rep2, err := mastodon.ImportFromDBWithOptions(ctx, src, dst, cfg, sealer, mastodon.Options{
		DefaultSponsorID: "sponsor-masto-order",
	})
	if err != nil {
		t.Fatalf("unchanged re-import: %v", err)
	}
	if rep2.LocalActorsImported != 0 || rep2.NotesImported != 0 || rep2.LocalDeliveriesImported != 0 {
		t.Fatalf("expected zero new actors/notes/deliveries on unchanged re-import, got %+v", rep2)
	}

	// Add a new remote follower, follow relationship, and status 1002 in Mastodon DB, then re-import to verify backfill (L4).
	const u1002 = "https://social.example.com/users/bob/statuses/1002"
	exec(`INSERT INTO accounts (id, username, domain, uri, display_name, inbox_url, shared_inbox_url, public_key, actor_type)
		VALUES (200, 'charlie', 'remote.example', 'https://remote.example/users/charlie', 'Charlie', 'https://remote.example/users/charlie/inbox', 'https://remote.example/inbox', $1, 'Person')`,
		remotePub)
	exec(`INSERT INTO follows (id, account_id, target_account_id, uri)
		VALUES (10, 200, 42, 'https://remote.example/follows/10')`)
	exec(`INSERT INTO statuses (id, account_id, uri, in_reply_to_id, in_reply_to_account_id, text, spoiler_text, visibility, created_at)
		VALUES (1002, 44, $1, 1000, 42, '@aria@social.example.com backfilled reply on re-import', '', 0, $2)`,
		u1002, t0.Add(3*time.Minute))

	rep3, err := mastodon.ImportFromDBWithOptions(ctx, src, dst, cfg, sealer, mastodon.Options{
		DefaultSponsorID: "sponsor-masto-order",
	})
	if err != nil {
		t.Fatalf("backfill re-import: %v", err)
	}
	if rep3.LocalActorsImported != 0 || rep3.RemoteActorsImported != 1 || rep3.FollowsImported != 1 || rep3.NotesImported != 1 || rep3.LocalDeliveriesImported != 1 {
		t.Fatalf("expected re-import to backfill 1 remote actor, 1 follow, 1 note, and 1 local delivery, got %+v", rep3)
	}

	n1002, err := dst.GetNoteByURI(ctx, u1002)
	if err != nil {
		t.Fatalf("backfilled status 1002 missing: %v", err)
	}
	if n1002.InReplyToURI != u1000 || n1002.ConversationURI != u999 {
		t.Fatalf("expected backfilled status 1002 to thread onto 1000/999, got inReplyTo=%q conv=%q",
			n1002.InReplyToURI, n1002.ConversationURI)
	}

	aria, err := dst.GetActorByHandle(ctx, "aria")
	if err != nil {
		t.Fatal(err)
	}
	followers, err := dst.ListFollows(ctx, aria.ID, "inbound", "accepted")
	if err != nil {
		t.Fatalf("ListFollows: %v", err)
	}
	if len(followers) != 1 || followers[0].RemoteActorURI != "https://remote.example/users/charlie" {
		t.Fatalf("expected backfilled follower charlie for existing actor aria, got %+v", followers)
	}
	ariaInbox, err := dst.ListInboxNotesWithOptions(ctx, store.InboxQuery{
		RecipientActorID:      aria.ID,
		DirectlyAddressedOnly: true,
		Limit:                 20,
	})
	if err != nil {
		t.Fatalf("aria ListInboxNotesWithOptions after re-import: %v", err)
	}
	if len(ariaInbox) != 2 {
		t.Fatalf("expected 2 local inbox deliveries for aria (1001 and backfilled 1002), got %d: %+v", len(ariaInbox), ariaInbox)
	}
}

func TestMastodonImportPreservesMediaAttachmentOrder(t *testing.T) {
	ctx := context.Background()
	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 51)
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
	);
	CREATE TABLE media_attachments (
		id BIGINT PRIMARY KEY,
		status_id BIGINT,
		file_file_name TEXT,
		description TEXT
	);`
	if _, err := src.ExecContext(ctx, schema); err != nil {
		t.Fatal(err)
	}

	ariaPriv, ariaPub, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.ExecContext(ctx, `
		INSERT INTO accounts (id, username, domain, display_name, actor_type, private_key, public_key)
		VALUES (42, 'aria', NULL, 'Aria Bot', 'Service', $1, $2)`, ariaPriv, ariaPub); err != nil {
		t.Fatal(err)
	}
	const statusURI = "https://social.example.com/users/aria/statuses/9001"
	if _, err := src.ExecContext(ctx, `
		INSERT INTO statuses (id, account_id, uri, text, spoiler_text, visibility, created_at)
		VALUES (9001, 42, $1, 'Gallery post', '', 0, $2)`, statusURI, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	// Insert media attachments out of ID order across digit-length boundaries (9, 10, 999, 1000)
	// so numeric BIGINT ORDER BY ma.id ASC ([9, 10, 999, 1000]) is distinguishable from both
	// physical heap order ([999, 10, 1000, 9]) and lexicographic TEXT order (["10", "1000", "9", "999"]).
	if _, err := src.ExecContext(ctx, `
		INSERT INTO media_attachments (id, status_id, file_file_name, description) VALUES
		(999, 9001, 'img3.png', 'third'),
		(10, 9001, 'img2.png', 'second'),
		(1000, 9001, 'img4.png', 'fourth'),
		(9, 9001, 'img1.png', 'first')`); err != nil {
		t.Fatal(err)
	}

	storageDir := t.TempDir()
	pngBytes, _ := base64.StdEncoding.DecodeString(tinyPNG)
	for _, m := range []struct {
		dir, file string
	}{
		{"000/000/009", "img1.png"},
		{"000/000/010", "img2.png"},
		{"000/000/999", "img3.png"},
		{"000/001/000", "img4.png"},
	} {
		p := filepath.Join(storageDir, "media_attachments", "files", m.dir, "original", m.file)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, pngBytes, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := mastodon.ImportFromDBWithOptions(ctx, src, dst, cfg, sealer, mastodon.Options{
		DefaultSponsorID: "sponsor-masto-media",
		StorageDir:       storageDir,
	})
	if err != nil {
		t.Fatalf("mastodon import: %v", err)
	}
	if rep.AttachmentsImported != 4 {
		t.Fatalf("expected 4 attachments imported, got %+v", rep)
	}
	note, err := dst.GetNoteByURI(ctx, statusURI)
	if err != nil {
		t.Fatal(err)
	}
	if len(note.Attachments) != 4 {
		t.Fatalf("expected 4 attachments on note, got %d", len(note.Attachments))
	}
	wantAlt := []string{"first", "second", "third", "fourth"}
	for i, want := range wantAlt {
		if note.Attachments[i].AltText != want {
			t.Fatalf("attachment[%d].AltText = %q, want %q (all=%+v)", i, note.Attachments[i].AltText, want, note.Attachments)
		}
	}
}

func TestMastodonImportHandleCollisionKeyVerification(t *testing.T) {
	ctx := context.Background()
	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 61)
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

	if err := dst.CreateSponsor(ctx, &store.Sponsor{
		ID:          "sponsor-masto-col",
		ExternalRef: "masto-col",
		DisplayName: "Masto Collision Sponsor",
		Status:      "active",
		MaxAgents:   100,
	}); err != nil {
		t.Fatal(err)
	}

	existingAriaPriv, existingAriaPub, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	collidingAriaPriv, collidingAriaPub, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	sameBobPriv, sameBobPub, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, remotePub, err := crypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}

	ariaSealed, err := sealer.Seal([]byte(existingAriaPriv), "existing-aria-id")
	if err != nil {
		t.Fatal(err)
	}
	if err := dst.CreateActor(ctx, &store.Actor{
		ID:                "existing-aria-id",
		Handle:            "aria",
		Kind:              "agent",
		SponsorID:         "sponsor-masto-col",
		SponsorVisibility: "private",
		DisplayName:       "Existing Aria",
		RSAPrivateKeyEnc:  ariaSealed,
		RSAPublicKeyPEM:   existingAriaPub,
		PublicKeyURI:      cfg.PublicKeyURI("aria"),
		Status:            "active",
		Governance:        store.DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
	}

	bobSealed, err := sealer.Seal([]byte(sameBobPriv), "existing-bob-id")
	if err != nil {
		t.Fatal(err)
	}
	if err := dst.CreateActor(ctx, &store.Actor{
		ID:                "existing-bob-id",
		Handle:            "bob",
		Kind:              "human",
		SponsorVisibility: "private",
		DisplayName:       "Existing Bob",
		RSAPrivateKeyEnc:  bobSealed,
		RSAPublicKeyPEM:   sameBobPub,
		PublicKeyURI:      cfg.PublicKeyURI("bob"),
		Status:            "active",
		Governance:        store.DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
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

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := src.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	// aria collides with a DIFFERENT RSA key; bob matches the SAME RSA key.
	exec(`INSERT INTO accounts (id, username, domain, display_name, actor_type, private_key, public_key)
		VALUES (42, 'aria', NULL, 'Imposter Aria', 'Service', $1, $2)`, collidingAriaPriv, collidingAriaPub)
	exec(`INSERT INTO accounts (id, username, domain, display_name, actor_type, private_key, public_key)
		VALUES (44, 'bob', NULL, 'Existing Bob', 'Person', $1, $2)`, sameBobPriv, sameBobPub)
	exec(`INSERT INTO accounts (id, username, domain, uri, display_name, inbox_url, shared_inbox_url, public_key, actor_type)
		VALUES (100, 'alice', 'mastodon.social', 'https://mastodon.social/users/alice', 'Alice', 'https://mastodon.social/users/alice/inbox', 'https://mastodon.social/inbox', $1, 'Person')`,
		remotePub)

	t0 := time.Now().UTC().Add(-5 * time.Minute).Truncate(time.Microsecond)
	exec(`INSERT INTO follows (id, account_id, target_account_id, uri) VALUES (1, 100, 42, 'https://mastodon.social/follows/col-aria')`)
	exec(`INSERT INTO follows (id, account_id, target_account_id, uri) VALUES (2, 100, 44, 'https://mastodon.social/follows/ok-bob')`)
	exec(`INSERT INTO statuses (id, account_id, uri, text, spoiler_text, visibility, created_at)
		VALUES (9101, 42, 'https://social.example.com/users/aria/statuses/9101', 'Imposter aria post', '', 0, $1)`, t0)
	exec(`INSERT INTO statuses (id, account_id, uri, text, spoiler_text, visibility, created_at)
		VALUES (9102, 44, 'https://social.example.com/users/bob/statuses/9102', 'Legit bob post on re-import', '', 0, $1)`, t0.Add(time.Minute))

	rep, err := mastodon.ImportFromDBWithOptions(ctx, src, dst, cfg, sealer, mastodon.Options{
		DefaultSponsorID: "sponsor-masto-col",
	})
	if err != nil {
		t.Fatalf("mastodon import: %v", err)
	}

	foundCollision := false
	for _, s := range rep.Skipped {
		if s == "aria (handle collision: existing actor has different key)" {
			foundCollision = true
		}
	}
	if !foundCollision {
		t.Fatalf("expected handle collision skip entry for aria, got Skipped=%v", rep.Skipped)
	}
	if rep.LocalActorsImported != 0 || rep.FollowsImported != 1 || rep.NotesImported != 1 {
		t.Fatalf("expected only same-key bob's follow and status to import, got %+v", rep)
	}

	if _, err := dst.GetNoteByURI(ctx, "https://social.example.com/users/aria/statuses/9101"); err == nil {
		t.Fatal("colliding aria status 9101 must not be imported")
	}
	ariaFollows, err := dst.ListFollows(ctx, "existing-aria-id", "inbound", "accepted")
	if err != nil || len(ariaFollows) != 0 {
		t.Fatalf("colliding aria follow must not attach to existing aria, got %+v err=%v", ariaFollows, err)
	}

	if _, err := dst.GetNoteByURI(ctx, "https://social.example.com/users/bob/statuses/9102"); err != nil {
		t.Fatalf("same-key bob status 9102 should be imported: %v", err)
	}
	bobFollows, err := dst.ListFollows(ctx, "existing-bob-id", "inbound", "accepted")
	if err != nil || len(bobFollows) != 1 || bobFollows[0].RemoteActorURI != "https://mastodon.social/users/alice" {
		t.Fatalf("expected same-key bob follow from alice to be imported, got %+v err=%v", bobFollows, err)
	}
}
