package gotosocial

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
)

// fixtureSchema mirrors the columns the importer reads from the production GoToSocial schema
// (`\d accounts` / `\d follows`, 2026-12-28). jsonb and varchar[] become TEXT in SQLite.
const fixtureSchema = `
CREATE TABLE accounts (
	id TEXT PRIMARY KEY, username TEXT NOT NULL, domain TEXT, uri TEXT NOT NULL,
	display_name TEXT, note TEXT, note_raw TEXT, actor_type INTEGER NOT NULL,
	locked BOOLEAN NOT NULL DEFAULT 1, private_key TEXT, public_key TEXT NOT NULL,
	public_key_uri TEXT NOT NULL, inbox_uri TEXT, shared_inbox_uri TEXT,
	also_known_as_uris TEXT, moved_to_uri TEXT, suspended_at TIMESTAMP
);
CREATE TABLE follows (
	id TEXT PRIMARY KEY, uri TEXT NOT NULL, account_id TEXT NOT NULL, target_account_id TEXT NOT NULL
);
CREATE TABLE statuses (
	id TEXT PRIMARY KEY, account_id TEXT NOT NULL, uri TEXT NOT NULL, account_uri TEXT,
	in_reply_to_uri TEXT, boost_of_id TEXT, content TEXT, text TEXT, content_warning TEXT,
	visibility INTEGER NOT NULL DEFAULT 1, created_at TIMESTAMP NOT NULL
);`

func gtsKeyJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v) // exactly how bun stores *rsa.PrivateKey / *rsa.PublicKey in jsonb
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestImportFromGoToSocialFixture(t *testing.T) {
	ctx := context.Background()
	gtsDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer gtsDB.Close()
	if _, err := gtsDB.ExecContext(ctx, fixtureSchema); err != nil {
		t.Fatal(err)
	}

	elenaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	adminKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	instKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	remoteKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := gtsDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const ins = `INSERT INTO accounts (id, username, domain, uri, display_name, note, note_raw, actor_type, locked,
		private_key, public_key, public_key_uri, inbox_uri, shared_inbox_uri, also_known_as_uris, suspended_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	// Service (bot) companion, Person admin, Application instance actor, suspended bot, remote follower.
	exec(ins, "G1", "elena", nil, "https://social.eidolonlabs.ai/users/elena", "Elena", "<p>Companion &amp; friend</p>", "Companion & friend",
		5, false, gtsKeyJSON(t, elenaKey), gtsKeyJSON(t, &elenaKey.PublicKey), "https://social.eidolonlabs.ai/users/elena/main-key",
		nil, nil, "{https://old.example/users/elena}", nil)
	exec(ins, "G2", "admin", nil, "https://social.eidolonlabs.ai/users/admin", "", "", "", 4, true,
		gtsKeyJSON(t, adminKey), gtsKeyJSON(t, &adminKey.PublicKey), "https://social.eidolonlabs.ai/users/admin/main-key", nil, nil, nil, nil)
	exec(ins, "G3", "social.eidolonlabs.ai", nil, "https://social.eidolonlabs.ai/users/social.eidolonlabs.ai", "", "", "", 1, false,
		gtsKeyJSON(t, instKey), gtsKeyJSON(t, &instKey.PublicKey), "https://social.eidolonlabs.ai/users/social.eidolonlabs.ai/main-key", nil, nil, nil, nil)
	exec(ins, "G4", "oldbot", nil, "https://social.eidolonlabs.ai/users/oldbot", "", "", "", 5, false,
		gtsKeyJSON(t, elenaKey), gtsKeyJSON(t, &elenaKey.PublicKey), "https://social.eidolonlabs.ai/users/oldbot/main-key", nil, nil, nil, time.Now().UTC())
	exec(ins, "R1", "GlassReef", "mastodon.social", "https://mastodon.social/users/GlassReef", "GlassReef", "", "", 4, false,
		nil, gtsKeyJSON(t, &remoteKey.PublicKey), "https://mastodon.social/users/GlassReef#main-key",
		"https://mastodon.social/users/GlassReef/inbox", "https://mastodon.social/inbox", nil, nil)
	exec(`INSERT INTO follows (id, uri, account_id, target_account_id) VALUES ('F1', 'https://mastodon.social/follows/1', 'R1', 'G1')`)
	// Local-to-local follow (admin follows elena) must be preserved on both ends (inbound + outbound).
	exec(`INSERT INTO follows (id, uri, account_id, target_account_id) VALUES ('F2', 'https://social.eidolonlabs.ai/follows/2', 'G2', 'G1')`)
	// Local status without a `local` column (GoToSocial 0.22.6 schema) + a remote status that must be ignored.
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('S1', 'G1', 'https://social.eidolonlabs.ai/users/elena/statuses/S1', 'https://social.eidolonlabs.ai/users/elena', '', '', '<p>Hello world</p>', 'Hello world', '', 1, ?)`, time.Now().UTC())
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('S2', 'R1', 'https://mastodon.social/users/GlassReef/statuses/S2', 'https://mastodon.social/users/GlassReef', '', '', '<p>Remote</p>', 'Remote', '', 1, ?)`, time.Now().UTC())

	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "https", HostDomain: "social.eidolonlabs.ai", AccountDomain: "social.eidolonlabs.ai"}

	rep, err := ImportFromDB(ctx, gtsDB, dst, cfg, sealer, "sponsor-eidolon")
	if err != nil {
		t.Fatalf("ImportFromDB: %v", err)
	}
	if rep.LocalActorsImported != 2 || rep.AgentsImported != 1 || rep.HumansImported != 1 ||
		rep.RetiredImported != 1 || rep.RemoteActorsImported != 1 || rep.FollowsImported != 3 ||
		rep.NotesImported != 1 || len(rep.Skipped) != 1 {
		t.Fatalf("unexpected import report: %+v", rep)
	}

	elena, err := dst.GetActorByHandle(ctx, "elena")
	if err != nil {
		t.Fatal(err)
	}
	if elena.Kind != "agent" || elena.SponsorID != "sponsor-eidolon" || elena.Bio != "Companion & friend" {
		t.Fatalf("unexpected elena: kind=%s sponsor=%s bio=%q", elena.Kind, elena.SponsorID, elena.Bio)
	}
	if elena.PublicKeyURI != "https://social.eidolonlabs.ai/users/elena/main-key" {
		t.Fatalf("public key URI must be preserved for federation continuity, got %s", elena.PublicKeyURI)
	}
	if len(elena.AlsoKnownAs) != 1 || elena.AlsoKnownAs[0] != "https://old.example/users/elena" {
		t.Fatalf("alsoKnownAs not imported: %v", elena.AlsoKnownAs)
	}

	// The imported private key must be the exact same key GoToSocial signed with.
	privPEM, err := sealer.Open(elena.RSAPrivateKeyEnc, elena.ID)
	if err != nil {
		t.Fatal(err)
	}
	got, err := crypto.ParseRSAPrivateKey(string(privPEM))
	if err != nil {
		t.Fatal(err)
	}
	if got.N.Cmp(elenaKey.N) != 0 || got.D.Cmp(elenaKey.D) != 0 {
		t.Fatal("imported private key differs from the GoToSocial key")
	}
	block, _ := pem.Decode([]byte(elena.RSAPublicKeyPEM))
	pub, _ := x509.ParsePKIXPublicKey(block.Bytes)
	if pub.(*rsa.PublicKey).N.Cmp(elenaKey.N) != 0 {
		t.Fatal("imported public key differs from the GoToSocial key")
	}

	if admin, err := dst.GetActorByHandle(ctx, "admin"); err != nil || admin.Kind != "human" || !admin.ManuallyApprovesFollowers {
		t.Fatalf("admin import wrong: %+v err=%v", admin, err)
	}
	if _, err := dst.GetActorByHandle(ctx, "social.eidolonlabs.ai"); err == nil {
		t.Fatal("instance actor must not be imported")
	}
	if _, err := dst.GetRetiredHandle(ctx, "oldbot"); err != nil {
		t.Fatalf("expected oldbot retired: %v", err)
	}
	ra, err := dst.GetRemoteActorByURI(ctx, "https://mastodon.social/users/GlassReef")
	if err != nil || ra.Handle != "@glassreef@mastodon.social" {
		t.Fatalf("remote actor import wrong: %+v err=%v", ra, err)
	}
	follows, err := dst.ListFollows(ctx, elena.ID, "inbound", "accepted")
	if err != nil || len(follows) != 2 {
		t.Fatalf("expected 2 preserved followers (remote + local), got %+v err=%v", follows, err)
	}
	admin, err := dst.GetActorByHandle(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	adminFollowing, err := dst.ListFollows(ctx, admin.ID, "outbound", "accepted")
	if err != nil || len(adminFollowing) != 1 || adminFollowing[0].RemoteActorURI != "https://social.eidolonlabs.ai/users/elena" {
		t.Fatalf("expected local-to-local outbound follow preserved, got %+v err=%v", adminFollowing, err)
	}
	note, err := dst.GetNoteByURI(ctx, "https://social.eidolonlabs.ai/users/elena/statuses/S1")
	if err != nil || note.ContentText != "Hello world" || note.LocalActorID != elena.ID {
		t.Fatalf("expected local status S1 imported, got %+v err=%v", note, err)
	}
	if _, err := dst.GetNoteByURI(ctx, "https://mastodon.social/users/GlassReef/statuses/S2"); err == nil {
		t.Fatal("remote status S2 must not be imported as local")
	}
}
