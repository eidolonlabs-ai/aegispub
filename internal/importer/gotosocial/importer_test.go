package gotosocial

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
)

// fixtureSchema mirrors the columns the importer reads from the production GoToSocial PostgreSQL schema
// (`\d accounts` / `\d follows`, 2026-12-28).
const fixtureSchema = `
CREATE TABLE accounts (
	id TEXT PRIMARY KEY, username TEXT NOT NULL, domain TEXT, uri TEXT NOT NULL,
	display_name TEXT, note TEXT, note_raw TEXT, actor_type INTEGER NOT NULL,
	locked BOOLEAN NOT NULL DEFAULT true, private_key TEXT, public_key TEXT NOT NULL,
	public_key_uri TEXT NOT NULL, inbox_uri TEXT, shared_inbox_uri TEXT,
	also_known_as_uris TEXT, moved_to_uri TEXT, suspended_at TIMESTAMP, created_at TIMESTAMP
);
CREATE TABLE follows (
	id TEXT PRIMARY KEY, uri TEXT NOT NULL, account_id TEXT NOT NULL, target_account_id TEXT NOT NULL,
	created_at TIMESTAMP, updated_at TIMESTAMP
);
CREATE TABLE statuses (
	id TEXT PRIMARY KEY, account_id TEXT NOT NULL, uri TEXT NOT NULL, account_uri TEXT,
	in_reply_to_uri TEXT, in_reply_to_account_id TEXT, boost_of_id TEXT, content TEXT, text TEXT, content_warning TEXT,
	visibility INTEGER NOT NULL DEFAULT 1, created_at TIMESTAMP NOT NULL
);
CREATE TABLE mentions (
	id TEXT PRIMARY KEY, created_at TIMESTAMP, status_id TEXT NOT NULL,
	origin_account_id TEXT NOT NULL, target_account_id TEXT NOT NULL
);
CREATE TABLE follow_requests (
	id TEXT PRIMARY KEY, uri TEXT NOT NULL, account_id TEXT NOT NULL, target_account_id TEXT NOT NULL,
	created_at TIMESTAMP, updated_at TIMESTAMP
);
CREATE TABLE domain_blocks (
	id TEXT PRIMARY KEY, domain TEXT NOT NULL, created_by_account_id TEXT NOT NULL,
	private_comment TEXT, public_comment TEXT, created_at TIMESTAMP
);
CREATE TABLE blocks (
	id TEXT PRIMARY KEY, uri TEXT NOT NULL, account_id TEXT NOT NULL, target_account_id TEXT NOT NULL,
	created_at TIMESTAMP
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
	gtsDB, err := storetest.OpenRawDB(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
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
	elenaCreated := time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC)
	const ins = `INSERT INTO accounts (id, username, domain, uri, display_name, note, note_raw, actor_type, locked,
		private_key, public_key, public_key_uri, inbox_uri, shared_inbox_uri, also_known_as_uris, suspended_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`
	// Service (bot) companion, Person admin, Application instance actor, suspended bot, remote follower.
	exec(ins, "G1", "elena", nil, "https://agents.example.com/users/elena", "Elena", "<p>Companion &amp; friend</p>", "Companion & friend",
		5, false, gtsKeyJSON(t, elenaKey), gtsKeyJSON(t, &elenaKey.PublicKey), "https://agents.example.com/users/elena/main-key",
		nil, nil, "{https://old.example/users/elena}", nil, elenaCreated)
	exec(ins, "G2", "admin", nil, "https://agents.example.com/users/admin", "", "", "", 4, true,
		gtsKeyJSON(t, adminKey), gtsKeyJSON(t, &adminKey.PublicKey), "https://agents.example.com/users/admin/main-key", nil, nil, nil, nil, nil)
	exec(ins, "G3", "agents.example.com", nil, "https://agents.example.com/users/agents.example.com", "", "", "", 1, false,
		gtsKeyJSON(t, instKey), gtsKeyJSON(t, &instKey.PublicKey), "https://agents.example.com/users/agents.example.com/main-key", nil, nil, nil, nil, nil)
	exec(ins, "G4", "oldbot", nil, "https://agents.example.com/users/oldbot", "", "", "", 5, false,
		gtsKeyJSON(t, elenaKey), gtsKeyJSON(t, &elenaKey.PublicKey), "https://agents.example.com/users/oldbot/main-key", nil, nil, nil, time.Now().UTC(), nil)
	exec(ins, "R1", "Alex", "remote.example", "https://remote.example/users/Alex", "Alex", "", "", 4, false,
		nil, gtsKeyJSON(t, &remoteKey.PublicKey), "https://remote.example/users/Alex#main-key",
		"https://remote.example/users/Alex/inbox", "https://remote.example/inbox", nil, nil, nil)
	exec(ins, "R2", "HelperBot", "remote.example", "https://remote.example/users/HelperBot", "Helper Bot", "", "", 5, false,
		nil, gtsKeyJSON(t, &remoteKey.PublicKey), "https://remote.example/users/HelperBot#main-key",
		"https://remote.example/users/HelperBot/inbox", "https://remote.example/inbox", nil, nil, nil)
	followCreated := time.Date(2026, 12, 5, 14, 15, 0, 0, time.UTC)
	exec(`INSERT INTO follows (id, uri, account_id, target_account_id, created_at, updated_at) VALUES ('F1', 'https://remote.example/follows/1', 'R1', 'G1', $1, $1)`, followCreated)
	// Local-to-local follow (admin follows elena) must be preserved on both ends (inbound + outbound).
	exec(`INSERT INTO follows (id, uri, account_id, target_account_id, created_at, updated_at) VALUES ('F2', 'https://agents.example.com/follows/2', 'G2', 'G1', $1, $1)`, followCreated)
	// Pending follow request to locked admin account, domain block, and remote account block.
	exec(`INSERT INTO follow_requests (id, uri, account_id, target_account_id, created_at, updated_at) VALUES ('FR1', 'https://remote.example/follow_requests/1', 'R1', 'G2', $1, $1)`, followCreated)
	exec(`INSERT INTO domain_blocks (id, domain, created_by_account_id, private_comment, public_comment, created_at) VALUES ('DB1', 'Spam.Example', 'G2', 'priv spam', 'Known spam domain', $1)`, followCreated)
	exec(`INSERT INTO blocks (id, uri, account_id, target_account_id, created_at) VALUES ('B1', 'https://agents.example.com/blocks/1', 'G1', 'R2', $1), ('B2', 'https://agents.example.com/blocks/2', 'G2', 'R2', $1)`, followCreated)
	// Local statuses, an unaddressed remote status (S2, must be ignored), and a 4-turn federated thread:
	//   S3 (remote human Alex -> @elena, hop=0) -> S4 (local bot elena -> @alex, hop=1) ->
	//   S5 (remote bot HelperBot -> @elena, hop=2) -> S6 (local bot elena -> @helperbot, hop=3).
	t0 := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Microsecond)
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('S1', 'G1', 'https://agents.example.com/users/elena/statuses/S1', 'https://agents.example.com/users/elena', '', '', '<p>Hello world</p>', 'Hello world', '', 2, $1)`, t0)
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('S1B', 'G1', 'https://agents.example.com/users/elena/statuses/S1B', 'https://agents.example.com/users/elena', 'https://agents.example.com/users/elena/statuses/S1', '', '<p>Follow up</p>', 'Follow up', '', 2, $1)`, t0.Add(time.Minute))
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('S2', 'R1', 'https://remote.example/users/Alex/statuses/S2', 'https://remote.example/users/Alex', '', '', '<p>Unaddressed remote pinned post</p>', '', '', 2, $1)`, t0)
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('S3', 'R1', 'https://remote.example/users/Alex/statuses/S3', 'https://remote.example/users/Alex', '', '', '<p><a href="https://agents.example.com/@elena">@elena</a> hi from Mastodon!</p>', '', '', 2, $1)`, t0.Add(2*time.Minute))
	exec(`INSERT INTO mentions (id, created_at, status_id, origin_account_id, target_account_id) VALUES ('M3', $1, 'S3', 'R1', 'G1')`, t0.Add(2*time.Minute))
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, in_reply_to_account_id, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('S4', 'G1', 'https://agents.example.com/users/elena/statuses/S4', 'https://agents.example.com/users/elena', 'https://remote.example/users/Alex/statuses/S3', 'R1', '', '<p>@alex hi back!</p>', '@alex@remote.example hi back!', '', 2, $1)`, t0.Add(3*time.Minute))
	exec(`INSERT INTO mentions (id, created_at, status_id, origin_account_id, target_account_id) VALUES ('M4', $1, 'S4', 'G1', 'R1')`, t0.Add(3*time.Minute))
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, in_reply_to_account_id, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('S5', 'R2', 'https://remote.example/users/HelperBot/statuses/S5', 'https://remote.example/users/HelperBot', 'https://agents.example.com/users/elena/statuses/S4', 'G1', '', '<p>@elena bot chime-in</p>', '', '', 3, $1)`, t0.Add(4*time.Minute))
	exec(`INSERT INTO mentions (id, created_at, status_id, origin_account_id, target_account_id) VALUES ('M5A', $1, 'S5', 'R2', 'G1'), ('M5B', $1, 'S5', 'R2', 'G1')`, t0.Add(4*time.Minute))
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, in_reply_to_account_id, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('S6', 'G1', 'https://agents.example.com/users/elena/statuses/S6', 'https://agents.example.com/users/elena', 'https://remote.example/users/HelperBot/statuses/S5', 'R2', '', '<p>@helperbot nice to meet you</p>', '@helperbot@remote.example nice to meet you', '', 3, $1)`, t0.Add(5*time.Minute))
	exec(`INSERT INTO mentions (id, created_at, status_id, origin_account_id, target_account_id) VALUES ('M6', $1, 'S6', 'G1', 'R2')`, t0.Add(5*time.Minute))
	// Local-to-local DM (admin -> @elena) must create both the outbound row and a direction='local' recipient copy.
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('S7', 'G2', 'https://agents.example.com/users/admin/statuses/S7', 'https://agents.example.com/users/admin', '', '', '<p>@elena local hello</p>', '@elena@agents.example.com local hello', '', 5, $1)`, t0.Add(6*time.Minute))
	exec(`INSERT INTO mentions (id, created_at, status_id, origin_account_id, target_account_id) VALUES ('M7', $1, 'S7', 'G2', 'G1')`, t0.Add(6*time.Minute))

	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "https", HostDomain: "agents.example.com", AccountDomain: "agents.example.com"}

	rep, err := ImportFromDB(ctx, gtsDB, dst, cfg, sealer, "sponsor-import")
	if err != nil {
		t.Fatalf("ImportFromDB: %v", err)
	}
	if rep.LocalActorsImported != 2 || rep.AgentsImported != 1 || rep.HumansImported != 1 ||
		rep.RetiredImported != 1 || rep.RemoteActorsImported != 2 || rep.FollowsImported != 3 ||
		rep.FollowRequestsImported != 1 || rep.DomainBlocksImported != 1 || rep.AccountBlocksImported != 2 ||
		rep.DomainBlocksFailed != 0 || rep.AccountBlocksFailed != 0 || len(rep.BlockImportErrors) != 0 ||
		rep.NotesImported != 5 || rep.LocalDeliveriesImported != 1 || rep.InboundNotesImported != 2 || len(rep.Skipped) != 1 {
		t.Fatalf("unexpected import report: %+v", rep)
	}

	elena, err := dst.GetActorByHandle(ctx, "elena")
	if err != nil {
		t.Fatal(err)
	}
	if !elena.CreatedAt.UTC().Equal(elenaCreated) {
		t.Fatalf("expected elena CreatedAt %v preserved from GoToSocial, got %v", elenaCreated, elena.CreatedAt)
	}
	if elena.Kind != "agent" || elena.SponsorID != "sponsor-import" || elena.Bio != "Companion & friend" {
		t.Fatalf("unexpected elena: kind=%s sponsor=%s bio=%q", elena.Kind, elena.SponsorID, elena.Bio)
	}
	if elena.PublicKeyURI != "https://agents.example.com/users/elena/main-key" {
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
	if _, err := dst.GetActorByHandle(ctx, "agents.example.com"); err == nil {
		t.Fatal("instance actor must not be imported")
	}
	if _, err := dst.GetRetiredHandle(ctx, "oldbot"); err != nil {
		t.Fatalf("expected oldbot retired: %v", err)
	}
	ra, err := dst.GetRemoteActorByURI(ctx, "https://remote.example/users/Alex")
	if err != nil || ra.Handle != "@alex@remote.example" {
		t.Fatalf("remote actor import wrong: %+v err=%v", ra, err)
	}
	follows, err := dst.ListFollows(ctx, elena.ID, "inbound", "accepted")
	if err != nil || len(follows) != 2 {
		t.Fatalf("expected 2 preserved followers (remote + local), got %+v err=%v", follows, err)
	}
	for _, f := range follows {
		if !f.CreatedAt.UTC().Equal(followCreated) {
			t.Fatalf("expected follow CreatedAt %v preserved from GoToSocial, got %v", followCreated, f.CreatedAt)
		}
	}
	admin, err := dst.GetActorByHandle(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	adminFollowing, err := dst.ListFollows(ctx, admin.ID, "outbound", "accepted")
	if err != nil || len(adminFollowing) != 1 || adminFollowing[0].RemoteActorURI != "https://agents.example.com/users/elena" {
		t.Fatalf("expected local-to-local outbound follow preserved, got %+v err=%v", adminFollowing, err)
	}
	note, err := dst.GetNoteByURI(ctx, "https://agents.example.com/users/elena/statuses/S1")
	if err != nil || note.ContentText != "Hello world" || note.LocalActorID != elena.ID || note.BotHopCount != 1 {
		t.Fatalf("expected local status S1 imported with BotHopCount=1, got %+v err=%v", note, err)
	}
	note2, err := dst.GetNoteByURI(ctx, "https://agents.example.com/users/elena/statuses/S1B")
	if err != nil || note2.BotHopCount != 2 {
		t.Fatalf("expected bot reply status S1B imported with BotHopCount=2, got %+v err=%v", note2, err)
	}
	if _, err := dst.GetNoteByURI(ctx, "https://remote.example/users/Alex/statuses/S2"); err == nil {
		t.Fatal("unaddressed remote status S2 must not be imported")
	}

	s3, err := dst.GetNoteByURI(ctx, "https://remote.example/users/Alex/statuses/S3")
	if err != nil || s3.Direction != "inbound" || s3.RecipientActorID != elena.ID || s3.LocalActorID != "" ||
		s3.SenderIsBot || s3.BotHopCount != 0 || s3.TrustTier != "follower" ||
		len(s3.Mentions) != 1 || s3.Mentions[0] != "@elena@agents.example.com" {
		t.Fatalf("unexpected inbound human status S3: %+v err=%v", s3, err)
	}
	s4, err := dst.GetNoteByURI(ctx, "https://agents.example.com/users/elena/statuses/S4")
	if err != nil || s4.Direction != "outbound" || s4.BotHopCount != 1 ||
		len(s4.Mentions) != 1 || s4.Mentions[0] != "@alex@remote.example" {
		t.Fatalf("unexpected reply S4 to remote human: %+v err=%v", s4, err)
	}
	s5, err := dst.GetNoteByURI(ctx, "https://remote.example/users/HelperBot/statuses/S5")
	if err != nil || s5.Direction != "inbound" || s5.RecipientActorID != elena.ID ||
		!s5.SenderIsBot || s5.BotHopCount != 2 || s5.TrustTier != "stranger" ||
		len(s5.Mentions) != 1 || s5.Mentions[0] != "@elena@agents.example.com" {
		t.Fatalf("unexpected inbound bot reply S5: %+v err=%v", s5, err)
	}
	s6, err := dst.GetNoteByURI(ctx, "https://agents.example.com/users/elena/statuses/S6")
	if err != nil || s6.Direction != "outbound" || s6.BotHopCount != 3 ||
		len(s6.Mentions) != 1 || s6.Mentions[0] != "@helperbot@remote.example" {
		t.Fatalf("unexpected bot reply S6 across remote bot parent: %+v err=%v", s6, err)
	}
	thread, err := dst.ListThreadNotes(ctx, s6.URI, 20)
	if err != nil || len(thread) != 4 ||
		thread[0].URI != s3.URI || thread[1].URI != s4.URI || thread[2].URI != s5.URI || thread[3].URI != s6.URI {
		t.Fatalf("expected complete 4-turn federated thread [S3..S6], got %+v err=%v", thread, err)
	}
	// Verify local-to-local DM (S7) created a direction='local' recipient copy so anti-pester sees admin's message.
	lastInbound, err := dst.LastInboundFrom(ctx, elena.ID, "https://agents.example.com/users/admin")
	if err != nil || !lastInbound.UTC().Equal(t0.Add(6*time.Minute)) {
		t.Fatalf("expected LastInboundFrom(elena, admin) == %v, got %v err=%v", t0.Add(6*time.Minute), lastInbound, err)
	}
	inbox, err := dst.ListInboxNotes(ctx, elena.ID, time.Time{}, 20)
	if err != nil {
		t.Fatalf("ListInboxNotes: %v", err)
	}
	foundLocalS7 := false
	for _, n := range inbox {
		if n.URI == "https://agents.example.com/users/admin/statuses/S7" && n.Direction == "local" && n.RecipientActorID == elena.ID {
			foundLocalS7 = true
		}
	}
	if !foundLocalS7 {
		t.Fatalf("expected local delivery copy of S7 in elena's inbox, got %+v", inbox)
	}
	// Verify domain_blocks, per-account blocks, and pending follow_requests were imported.
	dp, err := dst.GetDomainPolicy(ctx, "spam.example")
	if err != nil || dp == nil || dp.Action != "block" || dp.Reason != "Known spam domain" {
		t.Fatalf("expected domain block on spam.example, got %+v err=%v", dp, err)
	}
	blocked, err := dst.IsRemoteActorBlocked(ctx, "https://remote.example/users/HelperBot", "helperbot@remote.example")
	if err != nil || blocked {
		t.Fatalf("per-account GoToSocial blocks must NOT land in global blocked_actors, got blocked=%v err=%v", blocked, err)
	}
	elenaReloaded, err := dst.GetActorByHandle(ctx, "elena")
	if err != nil {
		t.Fatalf("GetActorByHandle(elena): %v", err)
	}
	if len(elenaReloaded.Governance.BlockedHandles) != 1 || elenaReloaded.Governance.BlockedHandles[0] != "@helperbot@remote.example" {
		t.Fatalf("expected elena BlockedHandles=[@helperbot@remote.example], got %v", elenaReloaded.Governance.BlockedHandles)
	}
	adminActor, err := dst.GetActorByHandle(ctx, "admin")
	if err != nil {
		t.Fatalf("GetActorByHandle(admin): %v", err)
	}
	if len(adminActor.Governance.BlockedHandles) != 1 || adminActor.Governance.BlockedHandles[0] != "@helperbot@remote.example" {
		t.Fatalf("expected admin BlockedHandles=[@helperbot@remote.example], got %v", adminActor.Governance.BlockedHandles)
	}
	adminFollows, err := dst.ListFollows(ctx, adminActor.ID, "inbound", "pending")
	if err != nil || len(adminFollows) != 1 || adminFollows[0].RemoteActorURI != "https://remote.example/users/Alex" {
		t.Fatalf("expected 1 pending follow request on admin from Alex, got %+v err=%v", adminFollows, err)
	}
}

func TestImportLocalSanitizationReimportAndNonMentionReply(t *testing.T) {
	ctx := context.Background()
	gtsDB, err := storetest.OpenRawDB(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gtsDB.ExecContext(ctx, fixtureSchema); err != nil {
		t.Fatal(err)
	}

	elenaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	adminKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := gtsDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const ins = `INSERT INTO accounts (id, username, domain, uri, display_name, note, note_raw, actor_type, locked,
		private_key, public_key, public_key_uri, inbox_uri, shared_inbox_uri, also_known_as_uris, suspended_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`
	exec(ins, "G1", "elena", nil, "https://agents.example.com/users/elena", "Elena", "", "",
		5, false, gtsKeyJSON(t, elenaKey), gtsKeyJSON(t, &elenaKey.PublicKey), "https://agents.example.com/users/elena/main-key",
		nil, nil, nil, nil, nil)
	exec(ins, "G2", "admin", nil, "https://agents.example.com/users/admin", "Admin", "", "",
		4, false, gtsKeyJSON(t, adminKey), gtsKeyJSON(t, &adminKey.PublicKey), "https://agents.example.com/users/admin/main-key",
		nil, nil, nil, nil, nil)

	t0 := time.Now().UTC().Add(-5 * time.Minute).Truncate(time.Microsecond)
	// Local status with unsafe HTML tags that must be sanitized.
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, in_reply_to_account_id, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('SX1', 'G1', 'https://agents.example.com/users/elena/statuses/SX1', 'https://agents.example.com/users/elena', '', '', '', '<p>Hello</p><script>alert(1)</script><img src=x onerror=alert(1)>', '', '', 2, $1)`, t0)
	// Local non-mention reply: admin replies to elena's SX1 via in_reply_to_account_id='G1' WITHOUT a mentions row.
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, in_reply_to_account_id, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('SX2', 'G2', 'https://agents.example.com/users/admin/statuses/SX2', 'https://agents.example.com/users/admin', 'https://agents.example.com/users/elena/statuses/SX1', 'G1', '', '<p>No-mention reply</p>', 'No-mention reply', '', 2, $1)`, t0.Add(time.Minute))

	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "https", HostDomain: "agents.example.com", AccountDomain: "agents.example.com"}

	// First import: verifies local HTML sanitization + non-mention local reply delivery.
	rep1, err := ImportFromDB(ctx, gtsDB, dst, cfg, sealer, "sponsor-import")
	if err != nil {
		t.Fatalf("first ImportFromDB: %v", err)
	}
	if rep1.NotesImported != 2 || rep1.LocalDeliveriesImported != 1 {
		t.Fatalf("unexpected first import report: %+v", rep1)
	}

	sx1, err := dst.GetNoteByURI(ctx, "https://agents.example.com/users/elena/statuses/SX1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sx1.ContentHTML, "<script") || strings.Contains(sx1.ContentHTML, "onerror") {
		t.Fatalf("local status ContentHTML was not sanitized: %q", sx1.ContentHTML)
	}

	elena, err := dst.GetActorByHandle(ctx, "elena")
	if err != nil {
		t.Fatal(err)
	}
	inbox, err := dst.ListInboxNotes(ctx, elena.ID, time.Time{}, 20)
	if err != nil {
		t.Fatal(err)
	}
	foundSX2 := false
	for _, n := range inbox {
		if n.URI == "https://agents.example.com/users/admin/statuses/SX2" && n.Direction == "local" && n.RecipientActorID == elena.ID {
			foundSX2 = true
		}
	}
	if !foundSX2 {
		t.Fatalf("expected non-mention local reply SX2 in elena's inbox, got %+v", inbox)
	}

	// Re-import test: pre-existing outbound note (returns ErrConflict) must still backfill missing local delivery rows.
	admin, err := dst.GetActorByHandle(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	// Insert a new status SX3 in GoToSocial AND pre-insert only its outbound row in dst (simulating an older import).
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, in_reply_to_account_id, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('SX3', 'G2', 'https://agents.example.com/users/admin/statuses/SX3', 'https://agents.example.com/users/admin', 'https://agents.example.com/users/elena/statuses/SX1', 'G1', '', '<p>Backfilled reply</p>', 'Backfilled reply', '', 2, $1)`, t0.Add(2*time.Minute))
	if err := dst.CreateNote(ctx, &store.Note{
		ID:                "preexisting-sx3",
		URI:               "https://agents.example.com/users/admin/statuses/SX3",
		ActorURI:          "https://agents.example.com/users/admin",
		LocalActorID:      admin.ID,
		Direction:         "outbound",
		Visibility:        "public",
		InReplyToURI:      "https://agents.example.com/users/elena/statuses/SX1",
		ContentHTML:       "<p>Backfilled reply</p>",
		ContentText:       "Backfilled reply",
		TrustTier:         "local",
		SignatureVerified: true,
		CreatedAt:         t0.Add(2 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	rep2, err := ImportFromDB(ctx, gtsDB, dst, cfg, sealer, "sponsor-import")
	if err != nil {
		t.Fatalf("second ImportFromDB: %v", err)
	}
	if rep2.NotesImported != 0 || rep2.LocalDeliveriesImported != 1 {
		t.Fatalf("expected 0 new outbound notes and 1 backfilled local delivery on re-import, got %+v", rep2)
	}

	// Third import must be completely idempotent (0 new notes, 0 new local deliveries).
	rep3, err := ImportFromDB(ctx, gtsDB, dst, cfg, sealer, "sponsor-import")
	if err != nil {
		t.Fatalf("third ImportFromDB: %v", err)
	}
	if rep3.NotesImported != 0 || rep3.LocalDeliveriesImported != 0 {
		t.Fatalf("expected idempotent third import, got %+v", rep3)
	}
}

func TestImportConversationsAndDirectAddressing(t *testing.T) {
	ctx := context.Background()
	gtsDB, err := storetest.OpenRawDB(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gtsDB.ExecContext(ctx, fixtureSchema); err != nil {
		t.Fatal(err)
	}

	elenaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	adminKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	remoteKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := gtsDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const ins = `INSERT INTO accounts (id, username, domain, uri, display_name, note, note_raw, actor_type, locked,
		private_key, public_key, public_key_uri, inbox_uri, shared_inbox_uri, also_known_as_uris, suspended_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`
	exec(ins, "G1", "elena", nil, "https://agents.example.com/users/elena", "Elena", "", "",
		5, false, gtsKeyJSON(t, elenaKey), gtsKeyJSON(t, &elenaKey.PublicKey), "https://agents.example.com/users/elena/main-key",
		nil, nil, nil, nil, nil)
	exec(ins, "G2", "admin", nil, "https://agents.example.com/users/admin", "Admin", "", "",
		4, false, gtsKeyJSON(t, adminKey), gtsKeyJSON(t, &adminKey.PublicKey), "https://agents.example.com/users/admin/main-key",
		nil, nil, nil, nil, nil)
	exec(ins, "R1", "alex", "remote.example", "https://remote.example/users/alex", "Alex", "", "",
		4, false, nil, gtsKeyJSON(t, &remoteKey.PublicKey), "https://remote.example/users/alex#main-key",
		"https://remote.example/users/alex/inbox", "https://remote.example/inbox", nil, nil, nil)

	t0 := time.Now().UTC().Add(-20 * time.Minute).Truncate(time.Microsecond)
	const (
		pubRootURI = "https://agents.example.com/users/elena/statuses/PUB1"
		threadRoot = "https://remote.example/users/alex/statuses/T1"
		threadR1   = "https://agents.example.com/users/elena/statuses/T2"
		threadR2   = "https://remote.example/users/alex/statuses/T3"
		dmURI      = "https://agents.example.com/users/admin/statuses/DM1"
		dmReplyURI = "https://agents.example.com/users/elena/statuses/DM2"
	)

	// Public root note with no mentions and no inReplyTo -> DirectlyAddressed=false, ConversationURI=self.
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('PUB1', 'G1', $1, 'https://agents.example.com/users/elena', '', '', '<p>Broadcast</p>', 'Broadcast', '', 2, $2)`, pubRootURI, t0)

	// 3-turn federated mention/reply thread: T1 (remote -> @elena) -> T2 (elena -> @alex) -> T3 (remote -> @elena).
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('T1', 'R1', $1, 'https://remote.example/users/alex', '', '', '<p>@elena hello thread</p>', '', '', 2, $2)`, threadRoot, t0.Add(time.Minute))
	exec(`INSERT INTO mentions (id, created_at, status_id, origin_account_id, target_account_id) VALUES ('MT1', $1, 'T1', 'R1', 'G1')`, t0.Add(time.Minute))

	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, in_reply_to_account_id, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('T2', 'G1', $1, 'https://agents.example.com/users/elena', $2, 'R1', '', '<p>@alex hi back</p>', '@alex@remote.example hi back', '', 2, $3)`, threadR1, threadRoot, t0.Add(2*time.Minute))
	exec(`INSERT INTO mentions (id, created_at, status_id, origin_account_id, target_account_id) VALUES ('MT2', $1, 'T2', 'G1', 'R1')`, t0.Add(2*time.Minute))

	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, in_reply_to_account_id, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('T3', 'R1', $1, 'https://remote.example/users/alex', $2, 'G1', '', '<p>@elena third turn</p>', '', '', 2, $3)`, threadR2, threadR1, t0.Add(3*time.Minute))
	exec(`INSERT INTO mentions (id, created_at, status_id, origin_account_id, target_account_id) VALUES ('MT3', $1, 'T3', 'R1', 'G1')`, t0.Add(3*time.Minute))

	// Local-to-local DM (visibility=6 -> direct): DM1 (admin -> @elena) -> DM2 (elena -> @admin).
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('DM1', 'G2', $1, 'https://agents.example.com/users/admin', '', '', '<p>@elena private ping</p>', '@elena@agents.example.com private ping', '', 6, $2)`, dmURI, t0.Add(4*time.Minute))
	exec(`INSERT INTO mentions (id, created_at, status_id, origin_account_id, target_account_id) VALUES ('MDM1', $1, 'DM1', 'G2', 'G1')`, t0.Add(4*time.Minute))

	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, in_reply_to_account_id, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('DM2', 'G1', $1, 'https://agents.example.com/users/elena', $2, 'G2', '', '<p>@admin private pong</p>', '@admin@agents.example.com private pong', '', 6, $3)`, dmReplyURI, dmURI, t0.Add(5*time.Minute))
	exec(`INSERT INTO mentions (id, created_at, status_id, origin_account_id, target_account_id) VALUES ('MDM2', $1, 'DM2', 'G1', 'G2')`, t0.Add(5*time.Minute))

	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "https", HostDomain: "agents.example.com", AccountDomain: "agents.example.com"}

	if _, err := ImportFromDB(ctx, gtsDB, dst, cfg, sealer, "sponsor-import"); err != nil {
		t.Fatalf("ImportFromDB: %v", err)
	}

	elena, err := dst.GetActorByHandle(ctx, "elena")
	if err != nil {
		t.Fatal(err)
	}

	// Verify ConversationURI and DirectlyAddressed on individual notes.
	pubNote, err := dst.GetNoteByURI(ctx, pubRootURI)
	if err != nil {
		t.Fatal(err)
	}
	if pubNote.ConversationURI != pubRootURI || pubNote.DirectlyAddressed {
		t.Fatalf("public root note should have ConversationURI=%q DirectlyAddressed=false, got conv=%q direct=%v", pubRootURI, pubNote.ConversationURI, pubNote.DirectlyAddressed)
	}

	for _, uri := range []string{threadRoot, threadR1, threadR2} {
		n, err := dst.GetNoteByURI(ctx, uri)
		if err != nil {
			t.Fatalf("GetNoteByURI(%s): %v", uri, err)
		}
		if n.ConversationURI != threadRoot || !n.DirectlyAddressed {
			t.Fatalf("thread note %s expected ConversationURI=%q DirectlyAddressed=true, got conv=%q direct=%v", uri, threadRoot, n.ConversationURI, n.DirectlyAddressed)
		}
	}

	for _, uri := range []string{dmURI, dmReplyURI} {
		n, err := dst.GetNoteByURI(ctx, uri)
		if err != nil {
			t.Fatalf("GetNoteByURI(%s): %v", uri, err)
		}
		if n.ConversationURI != dmURI || !n.DirectlyAddressed {
			t.Fatalf("DM note %s expected ConversationURI=%q DirectlyAddressed=true, got conv=%q direct=%v", uri, dmURI, n.ConversationURI, n.DirectlyAddressed)
		}
	}

	// Verify DirectlyAddressedOnly inbox query returns all imported mentions, replies, and DMs to elena.
	inbox, err := dst.ListInboxNotesWithOptions(ctx, store.InboxQuery{
		RecipientActorID:      elena.ID,
		DirectlyAddressedOnly: true,
		Limit:                 20,
	})
	if err != nil {
		t.Fatalf("ListInboxNotesWithOptions: %v", err)
	}
	if len(inbox) != 3 {
		t.Fatalf("expected 3 directly addressed inbox notes (T1, T3, DM1), got %d: %+v", len(inbox), inbox)
	}
	seenInbox := map[string]string{}
	for _, n := range inbox {
		if !n.DirectlyAddressed {
			t.Fatalf("inbox note %s had DirectlyAddressed=false", n.URI)
		}
		seenInbox[n.URI] = n.ConversationURI
	}
	if seenInbox[threadRoot] != threadRoot || seenInbox[threadR2] != threadRoot || seenInbox[dmURI] != dmURI {
		t.Fatalf("unexpected directly addressed inbox conversation URIs: %+v", seenInbox)
	}

	// Verify ListConversations groups the federated thread and the local DM with unified ConversationURIs.
	convs, err := dst.ListConversations(ctx, elena.ID, 20, time.Time{})
	if err != nil {
		t.Fatalf("ListConversations: %v", err)
	}
	if len(convs) != 2 {
		t.Fatalf("expected 2 conversations (DM + federated thread), got %d: %+v", len(convs), convs)
	}
	if convs[0].ConversationURI != dmURI || convs[0].MessageCount != 2 || convs[0].LastNoteURI != dmReplyURI {
		t.Fatalf("expected most recent conversation to be DM (%s, 2 msgs, last=%s), got %+v", dmURI, dmReplyURI, convs[0])
	}
	if convs[1].ConversationURI != threadRoot || convs[1].MessageCount != 3 || convs[1].LastNoteURI != threadR2 {
		t.Fatalf("expected second conversation to be federated thread (%s, 3 msgs, last=%s), got %+v", threadRoot, threadR2, convs[1])
	}
}

func TestImportRepliedByLocalsContextParentNotDirectlyAddressed(t *testing.T) {
	ctx := context.Background()
	gtsDB, err := storetest.OpenRawDB(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gtsDB.ExecContext(ctx, fixtureSchema); err != nil {
		t.Fatal(err)
	}

	elenaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	remoteKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := gtsDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const ins = `INSERT INTO accounts (id, username, domain, uri, display_name, note, note_raw, actor_type, locked,
		private_key, public_key, public_key_uri, inbox_uri, shared_inbox_uri, also_known_as_uris, suspended_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`
	exec(ins, "G1", "elena", nil, "https://agents.example.com/users/elena", "Elena", "", "",
		5, false, gtsKeyJSON(t, elenaKey), gtsKeyJSON(t, &elenaKey.PublicKey), "https://agents.example.com/users/elena/main-key",
		nil, nil, nil, nil, nil)
	exec(ins, "R1", "alex", "remote.example", "https://remote.example/users/alex", "Alex", "", "",
		4, false, nil, gtsKeyJSON(t, &remoteKey.PublicKey), "https://remote.example/users/alex#main-key",
		"https://remote.example/users/alex/inbox", "https://remote.example/inbox", nil, nil, nil)

	t0 := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Microsecond)
	const (
		ctxParentURI = "https://remote.example/users/alex/statuses/CTX1"
		localReply   = "https://agents.example.com/users/elena/statuses/CTX2"
		mentionedURI = "https://remote.example/users/alex/statuses/CTX3"
		replyToMent  = "https://agents.example.com/users/elena/statuses/CTX4"
	)

	// Unmentioned public remote post that elena later replies to -> pulled in only via repliedByLocals.
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('CTX1', 'R1', $1, 'https://remote.example/users/alex', '', '', '<p>Public announcement for everyone</p>', '', '', 2, $2)`, ctxParentURI, t0)
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, in_reply_to_account_id, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('CTX2', 'G1', $1, 'https://agents.example.com/users/elena', $2, 'R1', '', '<p>Interesting thought!</p>', 'Interesting thought!', '', 2, $3)`, localReply, ctxParentURI, t0.Add(time.Minute))

	// Mentioned remote post that elena also replies to -> DirectlyAddressed must remain true.
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('CTX3', 'R1', $1, 'https://remote.example/users/alex', '', '', '<p>@elena what do you think?</p>', '', '', 2, $2)`, mentionedURI, t0.Add(2*time.Minute))
	exec(`INSERT INTO mentions (id, created_at, status_id, origin_account_id, target_account_id) VALUES ('MCTX3', $1, 'CTX3', 'R1', 'G1')`, t0.Add(2*time.Minute))
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, in_reply_to_account_id, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('CTX4', 'G1', $1, 'https://agents.example.com/users/elena', $2, 'R1', '', '<p>Sounds great!</p>', 'Sounds great!', '', 2, $3)`, replyToMent, mentionedURI, t0.Add(3*time.Minute))

	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "https", HostDomain: "agents.example.com", AccountDomain: "agents.example.com"}

	if _, err := ImportFromDB(ctx, gtsDB, dst, cfg, sealer, "sponsor-import"); err != nil {
		t.Fatalf("ImportFromDB: %v", err)
	}

	elena, err := dst.GetActorByHandle(ctx, "elena")
	if err != nil {
		t.Fatal(err)
	}

	ctxParent, err := dst.GetNoteByURI(ctx, ctxParentURI)
	if err != nil {
		t.Fatalf("expected context parent %s to be imported: %v", ctxParentURI, err)
	}
	if ctxParent.Direction != "inbound" || ctxParent.RecipientActorID != elena.ID {
		t.Fatalf("unexpected context parent direction/recipient: %+v", ctxParent)
	}
	if ctxParent.DirectlyAddressed {
		t.Fatalf("unmentioned context parent pulled in only via repliedByLocals must have DirectlyAddressed=false, got true")
	}
	if ctxParent.ConversationURI != ctxParentURI {
		t.Fatalf("expected ConversationURI=%q, got %q", ctxParentURI, ctxParent.ConversationURI)
	}

	mentioned, err := dst.GetNoteByURI(ctx, mentionedURI)
	if err != nil {
		t.Fatalf("expected mentioned note %s: %v", mentionedURI, err)
	}
	if !mentioned.DirectlyAddressed {
		t.Fatalf("mentioned remote note must have DirectlyAddressed=true")
	}

	directInbox, err := dst.ListInboxNotesWithOptions(ctx, store.InboxQuery{
		RecipientActorID:      elena.ID,
		DirectlyAddressedOnly: true,
		Limit:                 20,
	})
	if err != nil {
		t.Fatalf("ListInboxNotesWithOptions: %v", err)
	}
	if len(directInbox) != 1 || directInbox[0].URI != mentionedURI {
		t.Fatalf("expected only mentioned note in DirectlyAddressedOnly inbox, got %+v", directInbox)
	}
}

func TestImportPreservesMediaAttachmentOrder(t *testing.T) {
	ctx := context.Background()
	gtsDB, err := storetest.OpenRawDB(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gtsDB.ExecContext(ctx, fixtureSchema+`
	CREATE TABLE media_attachments (
		id TEXT PRIMARY KEY,
		created_at TIMESTAMP NOT NULL,
		status_id TEXT,
		file_path TEXT,
		description TEXT
	);`); err != nil {
		t.Fatal(err)
	}

	elenaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	t0 := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Microsecond)
	const statusURI = "https://agents.example.com/users/elena/statuses/S_MEDIA"

	if _, err := gtsDB.ExecContext(ctx, `INSERT INTO accounts (id, username, domain, uri, display_name, note, note_raw, actor_type, locked,
		private_key, public_key, public_key_uri)
		VALUES ('G1', 'elena', NULL, 'https://agents.example.com/users/elena', 'Elena', '', '', 5, false, $1, $2, 'https://agents.example.com/users/elena/main-key')`,
		gtsKeyJSON(t, elenaKey), gtsKeyJSON(t, &elenaKey.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := gtsDB.ExecContext(ctx, `INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('S_MEDIA', 'G1', $1, 'https://agents.example.com/users/elena', '', '', '<p>Gallery</p>', 'Gallery', '', 2, $2)`, statusURI, t0); err != nil {
		t.Fatal(err)
	}
	// Insert out of order (including tie on created_at broken by id ASC) to verify ORDER BY created_at ASC, id ASC.
	if _, err := gtsDB.ExecContext(ctx, `INSERT INTO media_attachments (id, created_at, status_id, file_path, description) VALUES
		('M3', $1, 'S_MEDIA', 'media/img3.png', 'third'),
		('M2', $2, 'S_MEDIA', 'media/img2.png', 'second'),
		('M1', $2, 'S_MEDIA', 'media/img1.png', 'first')`,
		t0.Add(time.Minute), t0); err != nil {
		t.Fatal(err)
	}

	storageDir := t.TempDir()
	// 1x1 transparent PNG
	pngBytes := []byte{
		0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
		0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00,
		0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
		0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49,
		0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
	}
	mediaDir := filepath.Join(storageDir, "media")
	if err := os.MkdirAll(mediaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"img1.png", "img2.png", "img3.png"} {
		if err := os.WriteFile(filepath.Join(mediaDir, name), pngBytes, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "https", HostDomain: "agents.example.com", AccountDomain: "agents.example.com"}

	rep, err := ImportFromDBWithOptions(ctx, gtsDB, dst, cfg, sealer, Options{
		DefaultSponsorID: "sponsor-import-media",
		StorageDir:       storageDir,
	})
	if err != nil {
		t.Fatalf("ImportFromDBWithOptions: %v", err)
	}
	if rep.AttachmentsImported != 3 {
		t.Fatalf("expected 3 attachments imported, got %+v", rep)
	}
	note, err := dst.GetNoteByURI(ctx, statusURI)
	if err != nil {
		t.Fatal(err)
	}
	if len(note.Attachments) != 3 {
		t.Fatalf("expected 3 attachments on note, got %d", len(note.Attachments))
	}
	wantAlt := []string{"first", "second", "third"}
	for i, want := range wantAlt {
		if note.Attachments[i].AltText != want {
			t.Fatalf("attachment[%d].AltText = %q, want %q (all=%+v)", i, note.Attachments[i].AltText, want, note.Attachments)
		}
	}
}

func TestImportReimportPreservesApprovedFollows(t *testing.T) {
	ctx := context.Background()
	gtsDB, err := storetest.OpenRawDB(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gtsDB.ExecContext(ctx, fixtureSchema); err != nil {
		t.Fatal(err)
	}

	adminKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	remoteKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := gtsDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const ins = `INSERT INTO accounts (id, username, domain, uri, display_name, note, note_raw, actor_type, locked,
		private_key, public_key, public_key_uri, inbox_uri, shared_inbox_uri, also_known_as_uris, suspended_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`
	exec(ins, "G1", "admin", nil, "https://agents.example.com/users/admin", "Admin", "", "",
		4, true, gtsKeyJSON(t, adminKey), gtsKeyJSON(t, &adminKey.PublicKey), "https://agents.example.com/users/admin/main-key",
		nil, nil, nil, nil, nil)
	exec(ins, "R1", "alex", "remote.example", "https://remote.example/users/alex", "Alex", "", "",
		4, false, nil, gtsKeyJSON(t, &remoteKey.PublicKey), "https://remote.example/users/alex#main-key",
		"https://remote.example/users/alex/inbox", "https://remote.example/inbox", nil, nil, nil)
	exec(ins, "R2", "bella", "remote.example", "https://remote.example/users/bella", "Bella", "", "",
		4, false, nil, gtsKeyJSON(t, &remoteKey.PublicKey), "https://remote.example/users/bella#main-key",
		"https://remote.example/users/bella/inbox", "https://remote.example/inbox", nil, nil, nil)

	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	exec(`INSERT INTO follow_requests (id, uri, account_id, target_account_id, created_at, updated_at)
		VALUES ('FR_IN', 'https://remote.example/fr/in', 'R1', 'G1', $1, $1),
		       ('FR_OUT', 'https://agents.example.com/fr/out', 'G1', 'R2', $1, $1)`, t0)

	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "https", HostDomain: "agents.example.com", AccountDomain: "agents.example.com"}

	// Initial import creates both follow requests as pending.
	rep1, err := ImportFromDB(ctx, gtsDB, dst, cfg, sealer, "sponsor-fr")
	if err != nil {
		t.Fatalf("first ImportFromDB: %v", err)
	}
	if rep1.FollowRequestsImported != 2 {
		t.Fatalf("expected 2 pending follow requests imported, got %+v", rep1)
	}

	admin, err := dst.GetActorByHandle(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}

	// Approve both follows in AegisPub after initial import.
	inFollow, err := dst.GetFollow(ctx, admin.ID, "https://remote.example/users/alex", "inbound")
	if err != nil || inFollow.State != "pending" {
		t.Fatalf("expected pending inbound follow, got %+v err=%v", inFollow, err)
	}
	inFollow.State = "accepted"
	if err := dst.UpsertFollow(ctx, inFollow); err != nil {
		t.Fatal(err)
	}
	outFollow, err := dst.GetFollow(ctx, admin.ID, "https://remote.example/users/bella", "outbound")
	if err != nil || outFollow.State != "pending" {
		t.Fatalf("expected pending outbound follow, got %+v err=%v", outFollow, err)
	}
	outFollow.State = "accepted"
	if err := dst.UpsertFollow(ctx, outFollow); err != nil {
		t.Fatal(err)
	}

	// Re-import from the same GoToSocial DB: accepted follows must NOT be downgraded to pending.
	rep2, err := ImportFromDB(ctx, gtsDB, dst, cfg, sealer, "sponsor-fr")
	if err != nil {
		t.Fatalf("second ImportFromDB: %v", err)
	}
	if rep2.FollowRequestsImported != 0 {
		t.Fatalf("expected 0 follow requests overwritten on re-import, got %+v", rep2)
	}

	inAfter, err := dst.GetFollow(ctx, admin.ID, "https://remote.example/users/alex", "inbound")
	if err != nil || inAfter.State != "accepted" {
		t.Fatalf("inbound accepted follow was downgraded on re-import: %+v err=%v", inAfter, err)
	}
	outAfter, err := dst.GetFollow(ctx, admin.ID, "https://remote.example/users/bella", "outbound")
	if err != nil || outAfter.State != "accepted" {
		t.Fatalf("outbound accepted follow was downgraded on re-import: %+v err=%v", outAfter, err)
	}
}

func TestImportHandleCollisionKeyVerification(t *testing.T) {
	ctx := context.Background()
	gtsDB, err := storetest.OpenRawDB(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gtsDB.ExecContext(ctx, fixtureSchema); err != nil {
		t.Fatal(err)
	}

	existingElenaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	collidingElenaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	sameAdminKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	remoteKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "https", HostDomain: "agents.example.com", AccountDomain: "agents.example.com"}

	if err := dst.CreateSponsor(ctx, &store.Sponsor{
		ID:          "sponsor-existing",
		ExternalRef: "existing",
		DisplayName: "Existing Sponsor",
		Status:      "active",
		MaxAgents:   100,
	}); err != nil {
		t.Fatal(err)
	}

	// Pre-create elena (with existingElenaKey) and admin (with sameAdminKey) in AegisPub.
	elenaPrivPEM, elenaPubPEM, err := convertPrivateKey(gtsKeyJSON(t, existingElenaKey))
	if err != nil {
		t.Fatal(err)
	}
	elenaSealed, err := sealer.Seal([]byte(elenaPrivPEM), "existing-elena-id")
	if err != nil {
		t.Fatal(err)
	}
	if err := dst.CreateActor(ctx, &store.Actor{
		ID:                "existing-elena-id",
		Handle:            "elena",
		Kind:              "agent",
		SponsorID:         "sponsor-existing",
		SponsorVisibility: "private",
		DisplayName:       "Original Elena",
		RSAPrivateKeyEnc:  elenaSealed,
		RSAPublicKeyPEM:   elenaPubPEM,
		PublicKeyURI:      cfg.PublicKeyURI("elena"),
		Status:            "active",
		Governance:        store.DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
	}

	adminPrivPEM, adminPubPEM, err := convertPrivateKey(gtsKeyJSON(t, sameAdminKey))
	if err != nil {
		t.Fatal(err)
	}
	adminSealed, err := sealer.Seal([]byte(adminPrivPEM), "existing-admin-id")
	if err != nil {
		t.Fatal(err)
	}
	if err := dst.CreateActor(ctx, &store.Actor{
		ID:                "existing-admin-id",
		Handle:            "admin",
		Kind:              "human",
		SponsorVisibility: "private",
		DisplayName:       "Original Admin",
		RSAPrivateKeyEnc:  adminSealed,
		RSAPublicKeyPEM:   adminPubPEM,
		PublicKeyURI:      cfg.PublicKeyURI("admin"),
		Status:            "active",
		Governance:        store.DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
	}

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := gtsDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const ins = `INSERT INTO accounts (id, username, domain, uri, display_name, note, note_raw, actor_type, locked,
		private_key, public_key, public_key_uri, inbox_uri, shared_inbox_uri, also_known_as_uris, suspended_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`
	// Colliding elena has a DIFFERENT RSA key; admin has the SAME RSA key.
	exec(ins, "G1", "elena", nil, "https://agents.example.com/users/elena", "Imposter Elena", "", "",
		5, false, gtsKeyJSON(t, collidingElenaKey), gtsKeyJSON(t, &collidingElenaKey.PublicKey), "https://agents.example.com/users/elena/main-key",
		nil, nil, nil, nil, nil)
	exec(ins, "G2", "admin", nil, "https://agents.example.com/users/admin", "Admin", "", "",
		4, false, gtsKeyJSON(t, sameAdminKey), gtsKeyJSON(t, &sameAdminKey.PublicKey), "https://agents.example.com/users/admin/main-key",
		nil, nil, nil, nil, nil)
	exec(ins, "G3", "freshbot", nil, "https://agents.example.com/users/freshbot", "Fresh Bot", "", "",
		5, false, gtsKeyJSON(t, collidingElenaKey), gtsKeyJSON(t, &collidingElenaKey.PublicKey), "https://agents.example.com/users/freshbot/main-key",
		nil, nil, nil, nil, nil)
	exec(ins, "R1", "alex", "remote.example", "https://remote.example/users/alex", "Alex", "", "",
		4, false, nil, gtsKeyJSON(t, &remoteKey.PublicKey), "https://remote.example/users/alex#main-key",
		"https://remote.example/users/alex/inbox", "https://remote.example/inbox", nil, nil, nil)

	t0 := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Microsecond)
	// Colliding elena has a follow, a block, a public status, and a DM to admin -> ALL must be skipped.
	exec(`INSERT INTO follows (id, uri, account_id, target_account_id, created_at, updated_at) VALUES ('F_COL', 'https://remote.example/follows/col', 'R1', 'G1', $1, $1)`, t0)
	exec(`INSERT INTO blocks (id, uri, account_id, target_account_id, created_at) VALUES ('B_COL', 'https://agents.example.com/blocks/col', 'G1', 'R1', $1)`, t0)
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('S_COL_1', 'G1', 'https://agents.example.com/users/elena/statuses/S_COL_1', 'https://agents.example.com/users/elena', '', '', '<p>Imposter post</p>', 'Imposter post', '', 2, $1)`, t0)
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('S_COL_DM', 'G1', 'https://agents.example.com/users/elena/statuses/S_COL_DM', 'https://agents.example.com/users/elena', '', '', '<p>@admin imposter DM</p>', '@admin imposter DM', '', 6, $1)`, t0.Add(time.Minute))
	exec(`INSERT INTO mentions (id, created_at, status_id, origin_account_id, target_account_id) VALUES ('M_COL_DM', $1, 'S_COL_DM', 'G1', 'G2')`, t0.Add(time.Minute))

	// Same-key admin sends a DM to freshbot -> must still be imported and delivered!
	exec(`INSERT INTO statuses (id, account_id, uri, account_uri, in_reply_to_uri, boost_of_id, content, text, content_warning, visibility, created_at)
		VALUES ('S_ADMIN_DM', 'G2', 'https://agents.example.com/users/admin/statuses/S_ADMIN_DM', 'https://agents.example.com/users/admin', '', '', '<p>@freshbot hello</p>', '@freshbot hello', '', 6, $1)`, t0.Add(2*time.Minute))
	exec(`INSERT INTO mentions (id, created_at, status_id, origin_account_id, target_account_id) VALUES ('M_ADMIN_DM', $1, 'S_ADMIN_DM', 'G2', 'G3')`, t0.Add(2*time.Minute))

	rep, err := ImportFromDB(ctx, gtsDB, dst, cfg, sealer, "sponsor-existing")
	if err != nil {
		t.Fatalf("ImportFromDB: %v", err)
	}

	foundCollision := false
	for _, s := range rep.Skipped {
		if s == "elena (handle collision: existing actor has different key)" {
			foundCollision = true
		}
	}
	if !foundCollision {
		t.Fatalf("expected handle collision skip entry for elena, got Skipped=%v", rep.Skipped)
	}
	if rep.LocalActorsImported != 1 || rep.NotesImported != 1 || rep.LocalDeliveriesImported != 1 || rep.FollowsImported != 0 || rep.AccountBlocksImported != 0 {
		t.Fatalf("unexpected report on handle collision: %+v", rep)
	}

	// Colliding elena's posts, follow, and block must NOT exist in dst.
	if _, err := dst.GetNoteByURI(ctx, "https://agents.example.com/users/elena/statuses/S_COL_1"); err == nil {
		t.Fatal("colliding elena status S_COL_1 must not be imported")
	}
	if _, err := dst.GetNoteByURI(ctx, "https://agents.example.com/users/elena/statuses/S_COL_DM"); err == nil {
		t.Fatal("colliding elena DM S_COL_DM must not be imported")
	}
	elenaFollows, err := dst.ListFollows(ctx, "existing-elena-id", "inbound", "accepted")
	if err != nil || len(elenaFollows) != 0 {
		t.Fatalf("colliding elena follow must not attach to existing elena, got %+v err=%v", elenaFollows, err)
	}
	elenaAfter, err := dst.GetActorByID(ctx, "existing-elena-id")
	if err != nil {
		t.Fatal(err)
	}
	if len(elenaAfter.Governance.BlockedHandles) != 0 {
		t.Fatalf("colliding elena block must not attach to existing elena, got %v", elenaAfter.Governance.BlockedHandles)
	}

	// Same-key admin's DM to freshbot must be imported and delivered locally.
	if _, err := dst.GetNoteByURI(ctx, "https://agents.example.com/users/admin/statuses/S_ADMIN_DM"); err != nil {
		t.Fatalf("same-key admin DM should be imported: %v", err)
	}
	freshbot, err := dst.GetActorByHandle(ctx, "freshbot")
	if err != nil {
		t.Fatal(err)
	}
	inbox, err := dst.ListInboxNotes(ctx, freshbot.ID, time.Time{}, 20)
	if err != nil || len(inbox) != 1 || inbox[0].URI != "https://agents.example.com/users/admin/statuses/S_ADMIN_DM" {
		t.Fatalf("expected local delivery of same-key admin DM in freshbot inbox, got %+v err=%v", inbox, err)
	}
}

func TestImportPerAccountBlocksIsolationAndDeduplication(t *testing.T) {
	ctx := context.Background()
	gtsDB, err := storetest.OpenRawDB(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gtsDB.ExecContext(ctx, fixtureSchema); err != nil {
		t.Fatal(err)
	}

	elenaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	adminKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	remoteKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := gtsDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const ins = `INSERT INTO accounts (id, username, domain, uri, display_name, note, note_raw, actor_type, locked,
		private_key, public_key, public_key_uri, inbox_uri, shared_inbox_uri, also_known_as_uris, suspended_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)`
	exec(ins, "G1", "elena", nil, "https://agents.example.com/users/elena", "Elena", "", "",
		5, false, gtsKeyJSON(t, elenaKey), gtsKeyJSON(t, &elenaKey.PublicKey), "https://agents.example.com/users/elena/main-key",
		nil, nil, nil, nil, nil)
	exec(ins, "G2", "admin", nil, "https://agents.example.com/users/admin", "Admin", "", "",
		4, false, gtsKeyJSON(t, adminKey), gtsKeyJSON(t, &adminKey.PublicKey), "https://agents.example.com/users/admin/main-key",
		nil, nil, nil, nil, nil)
	exec(ins, "R1", "Troll", "Remote.Example", "https://remote.example/users/Troll", "Troll", "", "",
		4, false, nil, gtsKeyJSON(t, &remoteKey.PublicKey), "https://remote.example/users/Troll#main-key",
		"https://remote.example/users/Troll/inbox", "https://remote.example/inbox", nil, nil, nil)

	t0 := time.Now().UTC().Add(-5 * time.Minute).Truncate(time.Microsecond)
	// Only elena blocks R1 (with a duplicate block row in source); admin does NOT block R1.
	exec(`INSERT INTO blocks (id, uri, account_id, target_account_id, created_at)
		VALUES ('B1', 'https://agents.example.com/blocks/1', 'G1', 'R1', $1),
		       ('B2', 'https://agents.example.com/blocks/2', 'G1', 'R1', $1)`, t0)

	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	sealer, _ := crypto.NewSealer(make([]byte, 32))
	cfg := &config.Config{Scheme: "https", HostDomain: "agents.example.com", AccountDomain: "agents.example.com"}

	rep1, err := ImportFromDB(ctx, gtsDB, dst, cfg, sealer, "sponsor-blocks")
	if err != nil {
		t.Fatalf("first ImportFromDB: %v", err)
	}
	if rep1.AccountBlocksImported != 1 || rep1.AccountBlocksFailed != 0 || len(rep1.BlockImportErrors) != 0 {
		t.Fatalf("unexpected first block import report: %+v", rep1)
	}

	elena, err := dst.GetActorByHandle(ctx, "elena")
	if err != nil {
		t.Fatal(err)
	}
	if len(elena.Governance.BlockedHandles) != 1 || elena.Governance.BlockedHandles[0] != "@troll@remote.example" {
		t.Fatalf("expected elena BlockedHandles=[@troll@remote.example], got %v", elena.Governance.BlockedHandles)
	}
	admin, err := dst.GetActorByHandle(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(admin.Governance.BlockedHandles) != 0 {
		t.Fatalf("expected admin BlockedHandles empty (isolated from elena's blocks), got %v", admin.Governance.BlockedHandles)
	}
	if globalBlocked, err := dst.IsRemoteActorBlocked(ctx, "https://remote.example/users/Troll", "troll@remote.example"); err != nil || globalBlocked {
		t.Fatalf("expected per-account block not in global blocked_actors, got blocked=%v err=%v", globalBlocked, err)
	}

	// Re-import must be idempotent and not duplicate BlockedHandles.
	rep2, err := ImportFromDB(ctx, gtsDB, dst, cfg, sealer, "sponsor-blocks")
	if err != nil {
		t.Fatalf("second ImportFromDB: %v", err)
	}
	if rep2.AccountBlocksImported != 0 || rep2.AccountBlocksFailed != 0 {
		t.Fatalf("expected 0 new blocks on re-import, got %+v", rep2)
	}
	elena2, err := dst.GetActorByHandle(ctx, "elena")
	if err != nil {
		t.Fatal(err)
	}
	if len(elena2.Governance.BlockedHandles) != 1 {
		t.Fatalf("expected deduplicated BlockedHandles on re-import, got %v", elena2.Governance.BlockedHandles)
	}
}
