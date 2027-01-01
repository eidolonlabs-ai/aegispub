package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func seedActorWithKey(t *testing.T, s *Store, id, handle, status, baseURL string) {
	t.Helper()
	if err := s.CreateActor(context.Background(), &Actor{
		ID: id, Handle: handle, Kind: "human", DisplayName: handle, Status: status,
		RSAPrivateKeyEnc: "v1:x", RSAPublicKeyPEM: "x",
		PublicKeyURI: fmt.Sprintf("%s/users/%s#main-key", baseURL, handle),
		Governance:   DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMigration0012BackfillAndIdempotency(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "a1")

	now := time.Now().UTC().Truncate(time.Microsecond)
	// Insert a root note, two levels of replies, and a reply to an unstored remote root.
	notes := []*Note{
		{ID: "n-root", URI: "https://example.test/notes/root", ActorURI: "https://example.test/users/a1", LocalActorID: "a1", Direction: "outbound", Visibility: "public", ContentText: "root", CreatedAt: now},
		{ID: "n-r1", URI: "https://example.test/notes/r1", ActorURI: "https://remote.test/users/bob", RecipientActorID: "a1", Direction: "inbound", Visibility: "public", InReplyToURI: "https://example.test/notes/root", ContentText: "r1", CreatedAt: now.Add(time.Second)},
		{ID: "n-r2", URI: "https://example.test/notes/r2", ActorURI: "https://example.test/users/a1", LocalActorID: "a1", Direction: "outbound", Visibility: "public", InReplyToURI: "https://example.test/notes/r1", ContentText: "r2", CreatedAt: now.Add(2 * time.Second)},
		{ID: "n-orphan", URI: "https://remote.test/notes/orphan-reply", ActorURI: "https://remote.test/users/bob", RecipientActorID: "a1", Direction: "inbound", Visibility: "public", InReplyToURI: "https://remote.test/notes/missing-root", ContentText: "orphan", CreatedAt: now.Add(3 * time.Second)},
	}
	for _, n := range notes {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatalf("CreateNote %s: %v", n.ID, err)
		}
	}

	// Simulate pre-migration state by blanking conversation_uri and running 0012 SQL directly.
	if _, err := s.db.ExecContext(ctx, `UPDATE notes SET conversation_uri = ''`); err != nil {
		t.Fatal(err)
	}
	sqlBytes, err := migrationsFS.ReadFile("migrations/0012_conversations_and_addressing.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, string(sqlBytes)); err != nil {
		t.Fatalf("re-run 0012 migration SQL: %v", err)
	}
	// Run a second time to verify full idempotency.
	if _, err := s.db.ExecContext(ctx, string(sqlBytes)); err != nil {
		t.Fatalf("second run of 0012 migration SQL: %v", err)
	}

	want := map[string]string{
		"n-root":   "https://example.test/notes/root",
		"n-r1":     "https://example.test/notes/root",
		"n-r2":     "https://example.test/notes/root",
		"n-orphan": "https://remote.test/notes/missing-root",
	}
	for id, wantConv := range want {
		got, err := s.GetNoteByID(ctx, id)
		if err != nil {
			t.Fatalf("GetNoteByID %s: %v", id, err)
		}
		if got.ConversationURI != wantConv {
			t.Fatalf("note %s conversation_uri = %q, want %q", id, got.ConversationURI, wantConv)
		}
	}
}

func TestCreateNoteAndGetNoteByURIForRecipient(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "alice")
	seedActor(t, s, "bob")
	seedActor(t, s, "carol")

	now := time.Now().UTC().Truncate(time.Microsecond)
	sharedURI := "https://remote.test/notes/group-1"
	if err := s.CreateNote(ctx, &Note{
		ID: "copy-alice", URI: sharedURI, ActorURI: "https://remote.test/users/sender",
		RecipientActorID: "alice", Direction: "inbound", Visibility: "direct",
		DirectlyAddressed: true, ContentText: "hi group", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNote(ctx, &Note{
		ID: "copy-bob", URI: sharedURI, ActorURI: "https://remote.test/users/sender",
		RecipientActorID: "bob", Direction: "inbound", Visibility: "direct",
		DirectlyAddressed: false, ContentText: "hi group", CreatedAt: now.Add(time.Millisecond),
	}); err != nil {
		t.Fatal(err)
	}

	gotAlice, err := s.GetNoteByURIForRecipient(ctx, sharedURI, "alice")
	if err != nil {
		t.Fatalf("GetNoteByURIForRecipient alice: %v", err)
	}
	if gotAlice.ID != "copy-alice" || gotAlice.ConversationURI != sharedURI || !gotAlice.DirectlyAddressed {
		t.Fatalf("unexpected alice note: %+v", gotAlice)
	}

	gotBob, err := s.GetNoteByURIForRecipient(ctx, sharedURI, "bob")
	if err != nil {
		t.Fatalf("GetNoteByURIForRecipient bob: %v", err)
	}
	if gotBob.ID != "copy-bob" || gotBob.ConversationURI != sharedURI || gotBob.DirectlyAddressed {
		t.Fatalf("unexpected bob note: %+v", gotBob)
	}

	if _, err := s.GetNoteByURIForRecipient(ctx, sharedURI, "carol"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for carol, got %v", err)
	}
}

func TestListInboxNotesWithOptions(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "recip")

	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	// Three notes with identical created_at to test (created_at, id) tie-breaking, plus one unaddressed broadcast.
	seed := []*Note{
		{ID: "n-1", URI: "https://r.test/1", ActorURI: "https://r.test/u", RecipientActorID: "recip", Direction: "inbound", Visibility: "direct", DirectlyAddressed: true, ContentText: "1", CreatedAt: base},
		{ID: "n-2", URI: "https://r.test/2", ActorURI: "https://r.test/u", RecipientActorID: "recip", Direction: "inbound", Visibility: "followers", DirectlyAddressed: false, ContentText: "2", CreatedAt: base},
		{ID: "n-3", URI: "https://r.test/3", ActorURI: "https://r.test/u", RecipientActorID: "recip", Direction: "inbound", Visibility: "direct", DirectlyAddressed: true, ContentText: "3", CreatedAt: base},
		{ID: "n-4", URI: "https://r.test/4", ActorURI: "https://r.test/u", RecipientActorID: "recip", Direction: "local", Visibility: "direct", DirectlyAddressed: true, ContentText: "4", CreatedAt: base.Add(time.Second)},
	}
	for _, n := range seed {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	// All notes (no since -> DESC).
	all, err := s.ListInboxNotesWithOptions(ctx, InboxQuery{RecipientActorID: "recip", Limit: 10})
	if err != nil || len(all) != 4 {
		t.Fatalf("all inbox len=%d err=%v, want 4", len(all), err)
	}
	// DirectlyAddressedOnly excludes n-2.
	addr, err := s.ListInboxNotesWithOptions(ctx, InboxQuery{RecipientActorID: "recip", DirectlyAddressedOnly: true, Limit: 10})
	if err != nil || len(addr) != 3 {
		t.Fatalf("addressed inbox len=%d err=%v, want 3", len(addr), err)
	}
	for _, n := range addr {
		if n.ID == "n-2" {
			t.Fatalf("unaddressed note n-2 leaked into DirectlyAddressedOnly query")
		}
	}

	// Cursor pagination with (Since, SinceID) tie-breaker on identical timestamps.
	page, err := s.ListInboxNotesWithOptions(ctx, InboxQuery{
		RecipientActorID:      "recip",
		DirectlyAddressedOnly: true,
		Since:                 base,
		SinceID:               "n-1",
		Limit:                 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(page) != 2 || page[0].ID != "n-3" || page[1].ID != "n-4" {
		t.Fatalf("expected [n-3, n-4] after (base, n-1), got %+v", page)
	}
}

func TestListThreadNotesAndForActor(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "actor_a")
	seedActor(t, s, "actor_b")

	base := time.Date(2026, 5, 1, 13, 0, 0, 0, time.UTC)
	// Build a 12-note public thread and ensure target #10 is not dropped when limit=5.
	prevURI := ""
	for i := 1; i <= 12; i++ {
		u := fmt.Sprintf("https://example.test/notes/pub-%02d", i)
		if err := s.CreateNote(ctx, &Note{
			ID: fmt.Sprintf("pub-%02d", i), URI: u, ActorURI: "https://example.test/users/actor_a",
			LocalActorID: "actor_a", Direction: "outbound", Visibility: "public",
			InReplyToURI: prevURI, ConversationURI: "https://example.test/notes/pub-01",
			ContentText: fmt.Sprintf("msg %d", i), CreatedAt: base.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
		prevURI = u
	}

	targetURI := "https://example.test/notes/pub-10"
	window, err := s.ListThreadNotes(ctx, targetURI, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(window) != 5 {
		t.Fatalf("expected 5 notes in windowed thread, got %d", len(window))
	}
	foundTarget := false
	for _, n := range window {
		if n.URI == targetURI {
			foundTarget = true
		}
	}
	if !foundTarget {
		t.Fatalf("target %s was dropped from windowed ListThreadNotes result", targetURI)
	}

	// Build a private DM thread for actor_a (inbound + actor_a's outbound reply).
	dm1 := "https://remote.test/notes/dm-1"
	dm2 := "https://example.test/notes/dm-2"
	dm3 := "https://remote.test/notes/dm-3"
	for _, n := range []*Note{
		{ID: "dm-1", URI: dm1, ActorURI: "https://remote.test/users/alice", RecipientActorID: "actor_a", Direction: "inbound", Visibility: "direct", ConversationURI: dm1, DirectlyAddressed: true, ContentText: "hey", CreatedAt: base.Add(time.Minute)},
		{ID: "dm-2", URI: dm2, ActorURI: "https://example.test/users/actor_a", LocalActorID: "actor_a", Direction: "outbound", Visibility: "direct", InReplyToURI: dm1, ConversationURI: dm1, ContentText: "hi back", CreatedAt: base.Add(2 * time.Minute)},
		{ID: "dm-3", URI: dm3, ActorURI: "https://remote.test/users/alice", RecipientActorID: "actor_a", Direction: "inbound", Visibility: "direct", InReplyToURI: dm2, ConversationURI: dm1, DirectlyAddressed: true, ContentText: "follow up", CreatedAt: base.Add(3 * time.Minute)},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	// Public ListThreadNotes must not leak private DMs.
	if pubDM, err := s.ListThreadNotes(ctx, dm2, 20); err != nil || len(pubDM) != 0 {
		t.Fatalf("ListThreadNotes leaked private DM: len=%d err=%v", len(pubDM), err)
	}
	// Actor B must not see Actor A's DM thread.
	if bDM, err := s.ListThreadNotesForActor(ctx, "actor_b", dm2, 20); err != nil || len(bDM) != 0 {
		t.Fatalf("ListThreadNotesForActor(actor_b) leaked actor_a's DM: len=%d err=%v", len(bDM), err)
	}
	// Actor A sees all 3 notes in chronological order (including outbound dm-2).
	aDM, err := s.ListThreadNotesForActor(ctx, "actor_a", dm2, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(aDM) != 3 || aDM[0].URI != dm1 || aDM[1].URI != dm2 || aDM[2].URI != dm3 {
		t.Fatalf("unexpected actor_a DM thread: %+v", aDM)
	}
}

func TestListConversations(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "me")
	seedActor(t, s, "other")

	base := time.Date(2026, 5, 1, 14, 0, 0, 0, time.UTC)
	seed := []*Note{
		// Conv 1: 2-turn DM.
		{ID: "c1-1", URI: "https://r.test/c1/1", ActorURI: "https://r.test/users/alice", RecipientActorID: "me", Direction: "inbound", Visibility: "direct", ConversationURI: "https://r.test/c1/1", DirectlyAddressed: true, Mentions: []string{"@me@example.test"}, ContentText: "first", CreatedAt: base},
		{ID: "c1-2", URI: "https://e.test/c1/2", ActorURI: "https://e.test/users/me", LocalActorID: "me", Direction: "outbound", Visibility: "direct", InReplyToURI: "https://r.test/c1/1", ConversationURI: "https://r.test/c1/1", Mentions: []string{"@alice@r.test"}, ContentText: "second", CreatedAt: base.Add(2 * time.Minute)},
		// Conv 2: Addressed public reply (more recent).
		{ID: "c2-1", URI: "https://r.test/c2/1", ActorURI: "https://r.test/users/bob", RecipientActorID: "me", Direction: "inbound", Visibility: "public", InReplyToURI: "https://e.test/root", ConversationURI: "https://e.test/root", DirectlyAddressed: true, Mentions: []string{"@me@example.test"}, ContentText: "public mention", CreatedAt: base.Add(5 * time.Minute)},
		// Excluded: unaddressed followers broadcast.
		{ID: "bcast", URI: "https://r.test/bcast", ActorURI: "https://r.test/users/bob", RecipientActorID: "me", Direction: "inbound", Visibility: "followers", DirectlyAddressed: false, ContentText: "broadcast", CreatedAt: base.Add(6 * time.Minute)},
		// Excluded: another actor's DM.
		{ID: "other-dm", URI: "https://r.test/other", ActorURI: "https://r.test/users/alice", RecipientActorID: "other", Direction: "inbound", Visibility: "direct", DirectlyAddressed: true, ContentText: "secret", CreatedAt: base.Add(7 * time.Minute)},
	}
	for _, n := range seed {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	convs, err := s.ListConversations(ctx, "me", 10, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(convs) != 2 {
		t.Fatalf("expected 2 conversations, got %d: %+v", len(convs), convs)
	}
	if convs[0].ConversationURI != "https://e.test/root" || convs[0].MessageCount != 1 || convs[0].LastContentText != "public mention" {
		t.Fatalf("unexpected first conversation: %+v", convs[0])
	}
	if convs[1].ConversationURI != "https://r.test/c1/1" || convs[1].MessageCount != 2 || convs[1].LastNoteURI != "https://e.test/c1/2" || convs[1].LastDirection != "outbound" {
		t.Fatalf("unexpected second conversation: %+v", convs[1])
	}

	// Paginate with before = convs[0].LastCreatedAt -> returns only Conv 1.
	older, err := s.ListConversations(ctx, "me", 10, convs[0].LastCreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	if len(older) != 1 || older[0].ConversationURI != "https://r.test/c1/1" {
		t.Fatalf("unexpected paginated conversations: %+v", older)
	}
}

func TestLocalFollowersAndConversationHelpers(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	baseURL := "https://local.test"
	seedActorWithKey(t, s, "target", "target", "active", baseURL)
	seedActorWithKey(t, s, "f_active", "f_active", "active", baseURL)
	seedActorWithKey(t, s, "f_pending", "f_pending", "active", baseURL)
	seedActorWithKey(t, s, "f_paused", "f_paused", "paused", baseURL)

	// f_active follows target (accepted).
	if err := s.UpsertFollow(ctx, &Follow{ID: "f1", LocalActorID: "target", RemoteActorURI: baseURL + "/users/f_active", Direction: "inbound", ActivityURI: "act-1", State: "accepted"}); err != nil {
		t.Fatal(err)
	}
	// f_pending follows target (pending -> excluded).
	if err := s.UpsertFollow(ctx, &Follow{ID: "f2", LocalActorID: "target", RemoteActorURI: baseURL + "/users/f_pending", Direction: "inbound", ActivityURI: "act-2", State: "pending"}); err != nil {
		t.Fatal(err)
	}
	// f_paused follows target (paused actor -> excluded).
	if err := s.UpsertFollow(ctx, &Follow{ID: "f3", LocalActorID: "target", RemoteActorURI: baseURL + "/users/f_paused", Direction: "inbound", ActivityURI: "act-3", State: "accepted"}); err != nil {
		t.Fatal(err)
	}
	// Remote follower (not a local actor -> excluded).
	if err := s.UpsertFollow(ctx, &Follow{ID: "f4", LocalActorID: "target", RemoteActorURI: "https://remote.test/users/f_active", Direction: "inbound", ActivityURI: "act-4", State: "accepted"}); err != nil {
		t.Fatal(err)
	}

	localIDs, err := s.ListLocalFollowerIDs(ctx, "target")
	if err != nil {
		t.Fatal(err)
	}
	if len(localIDs) != 1 || localIDs[0] != "f_active" {
		t.Fatalf("ListLocalFollowerIDs = %v, want [f_active]", localIDs)
	}

	// Outbound follows of a remote actor for sharedInbox fan-out.
	remoteURI := "https://remote.test/users/alice"
	for _, f := range []*Follow{
		{ID: "rf1", LocalActorID: "target", RemoteActorURI: remoteURI, Direction: "outbound", State: "accepted"},
		{ID: "rf2", LocalActorID: "f_active", RemoteActorURI: remoteURI, Direction: "outbound", State: "accepted"},
		{ID: "rf3", LocalActorID: "f_pending", RemoteActorURI: remoteURI, Direction: "outbound", State: "pending"},
		{ID: "rf4", LocalActorID: "f_paused", RemoteActorURI: remoteURI, Direction: "outbound", State: "accepted"},
	} {
		if err := s.UpsertFollow(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	followers, err := s.ListLocalFollowersOfRemote(ctx, remoteURI)
	if err != nil {
		t.Fatal(err)
	}
	if len(followers) != 2 || followers[0].Handle != "f_active" || followers[1].Handle != "target" {
		t.Fatalf("ListLocalFollowersOfRemote = %+v, want [f_active, target]", followers)
	}

	// Conversation-scoped inbound and outbound mention helpers.
	t0 := time.Date(2026, 5, 1, 15, 0, 0, 0, time.UTC)
	for _, n := range []*Note{
		{ID: "conv1-in", URI: "https://r.test/c1/in", ActorURI: remoteURI, RecipientActorID: "target", Direction: "inbound", Visibility: "direct", ConversationURI: "conv-1", DirectlyAddressed: true, CreatedAt: t0},
		{ID: "conv1-out", URI: "https://l.test/c1/out", ActorURI: baseURL + "/users/target", LocalActorID: "target", Direction: "outbound", Visibility: "direct", InReplyToURI: "https://r.test/c1/in", ConversationURI: "conv-1", Mentions: []string{"@alice@remote.test"}, CreatedAt: t0.Add(time.Minute)},
		{ID: "conv2-in", URI: "https://r.test/c2/in", ActorURI: remoteURI, RecipientActorID: "target", Direction: "inbound", Visibility: "direct", ConversationURI: "conv-2", DirectlyAddressed: true, CreatedAt: t0.Add(2 * time.Minute)},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	last1, err := s.LastInboundInConversation(ctx, "target", "conv-1", remoteURI)
	if err != nil || !last1.Equal(t0) {
		t.Fatalf("LastInboundInConversation(conv-1) = %v (err %v), want %v", last1, err, t0)
	}
	last2, err := s.LastInboundInConversation(ctx, "target", "conv-2", remoteURI)
	if err != nil || !last2.Equal(t0.Add(2*time.Minute)) {
		t.Fatalf("LastInboundInConversation(conv-2) = %v (err %v), want %v", last2, err, t0.Add(2*time.Minute))
	}
	cnt1, err := s.CountDirectMentionsInConversationSince(ctx, "target", "conv-1", "@alice@remote.test", last1)
	if err != nil || cnt1 != 1 {
		t.Fatalf("CountDirectMentionsInConversationSince(conv-1) = %d (err %v), want 1", cnt1, err)
	}
	cnt2, err := s.CountDirectMentionsInConversationSince(ctx, "target", "conv-2", "@alice@remote.test", last2)
	if err != nil || cnt2 != 0 {
		t.Fatalf("CountDirectMentionsInConversationSince(conv-2) = %d (err %v), want 0", cnt2, err)
	}
}

func TestMigration0013IndexesAndIdempotency(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}

	sqlBytes, err := migrationsFS.ReadFile("migrations/0013_conversation_and_follower_indexes.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, string(sqlBytes)); err != nil {
		t.Fatalf("re-run 0013 migration SQL: %v", err)
	}

	for _, idxName := range []string{
		"idx_notes_conversation_uri",
		"idx_actors_public_key_uri",
		"idx_follows_activity_uri",
	} {
		var count int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_indexes WHERE indexname = $1`, idxName).Scan(&count); err != nil {
			t.Fatalf("query pg_indexes %s: %v", idxName, err)
		}
		if count != 1 {
			t.Fatalf("expected index %s to exist, count=%d", idxName, count)
		}
	}
}

func TestStoreUTCNormalization(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "utc_actor")

	plus5 := time.FixedZone("UTC+5", 5*3600)
	tUTC := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	tLocal := tUTC.In(plus5) // 15:00+05:00 == 10:00Z

	if err := s.CreateNote(ctx, &Note{
		ID: "utc-in", URI: "https://r.test/utc-in", ActorURI: "https://r.test/users/alice",
		RecipientActorID: "utc_actor", Direction: "inbound", Visibility: "direct",
		ConversationURI: "conv-utc", DirectlyAddressed: true, ContentText: "hi", CreatedAt: tLocal,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateNote(ctx, &Note{
		ID: "utc-out", URI: "https://e.test/utc-out", ActorURI: "https://e.test/users/utc_actor",
		LocalActorID: "utc_actor", Direction: "outbound", Visibility: "direct",
		ConversationURI: "conv-utc", Mentions: []string{"@alice@r.test"}, ContentText: "yo", CreatedAt: tLocal.Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	gotIn, err := s.GetNoteByID(ctx, "utc-in")
	if err != nil || !gotIn.CreatedAt.Equal(tUTC) {
		t.Fatalf("CreateNote did not normalize CreatedAt to UTC: got=%v want=%v err=%v", gotIn.CreatedAt, tUTC, err)
	}

	// Querying with a non-UTC Since just before tUTC must find utc-in; at tUTC must return empty.
	inbox, err := s.ListInboxNotesWithOptions(ctx, InboxQuery{
		RecipientActorID: "utc_actor",
		Since:            tLocal.Add(-time.Second),
		Limit:            10,
	})
	if err != nil || len(inbox) != 1 || inbox[0].ID != "utc-in" {
		t.Fatalf("ListInboxNotesWithOptions non-UTC Since failed: len=%d err=%v", len(inbox), err)
	}

	outCnt, err := s.CountOutboundNotesSince(ctx, "utc_actor", "direct", tLocal.Add(30*time.Second))
	if err != nil || outCnt != 1 {
		t.Fatalf("CountOutboundNotesSince non-UTC since = %d err=%v, want 1", outCnt, err)
	}

	dmCnt, err := s.CountDirectMentionsSince(ctx, "utc_actor", "@alice@r.test", tLocal)
	if err != nil || dmCnt != 1 {
		t.Fatalf("CountDirectMentionsSince non-UTC since = %d err=%v, want 1", dmCnt, err)
	}

	convs, err := s.ListConversationsWithCursor(ctx, "utc_actor", 10, tLocal.Add(2*time.Minute), "")
	if err != nil || len(convs) != 1 {
		t.Fatalf("ListConversationsWithCursor non-UTC before len=%d err=%v, want 1", len(convs), err)
	}
}

func TestListThreadNotesOpaqueConversationURI(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "act_a")
	seedActor(t, s, "act_b")

	base := time.Date(2026, 6, 2, 12, 0, 0, 0, time.UTC)
	opaquePubConv := "tag:mastodon.social,2026-06-02:objectId=42:objectType=Conversation"
	opaqueDMConv := "https://pleroma.example/contexts/uuid-secret-dm"

	for _, n := range []*Note{
		{ID: "op-1", URI: "https://m.test/notes/1", ActorURI: "https://m.test/users/alice", RecipientActorID: "act_a", Direction: "inbound", Visibility: "public", ConversationURI: opaquePubConv, ContentText: "first", CreatedAt: base},
		{ID: "op-2", URI: "https://m.test/notes/2", ActorURI: "https://m.test/users/bob", RecipientActorID: "act_a", Direction: "inbound", Visibility: "public", InReplyToURI: "https://m.test/notes/1", ConversationURI: opaquePubConv, ContentText: "second", CreatedAt: base.Add(time.Second)},
		// Descendant whose conversation_uri was not populated, reachable via LATERAL in_reply_to_uri walk.
		{ID: "op-3", URI: "https://m.test/notes/3", ActorURI: "https://m.test/users/alice", RecipientActorID: "act_a", Direction: "inbound", Visibility: "public", InReplyToURI: "https://m.test/notes/2", ConversationURI: "", ContentText: "third", CreatedAt: base.Add(2 * time.Second)},
		// Private DM under opaque conversation URI visible only to act_a.
		{ID: "dm-op-1", URI: "https://p.test/notes/dm1", ActorURI: "https://p.test/users/alice", RecipientActorID: "act_a", Direction: "inbound", Visibility: "direct", ConversationURI: opaqueDMConv, DirectlyAddressed: true, ContentText: "secret 1", CreatedAt: base.Add(3 * time.Second)},
		{ID: "dm-op-2", URI: "https://e.test/notes/dm2", ActorURI: "https://e.test/users/act_a", LocalActorID: "act_a", Direction: "outbound", Visibility: "direct", InReplyToURI: "https://p.test/notes/dm1", ConversationURI: opaqueDMConv, ContentText: "secret 2", CreatedAt: base.Add(4 * time.Second)},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	pubThread, err := s.ListThreadNotes(ctx, opaquePubConv, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(pubThread) != 3 || pubThread[0].URI != "https://m.test/notes/1" || pubThread[1].URI != "https://m.test/notes/2" || pubThread[2].URI != "https://m.test/notes/3" {
		t.Fatalf("unexpected opaque public thread: %+v", pubThread)
	}

	// Private opaque conversation must NOT leak to public ListThreadNotes or to act_b.
	if leaked, err := s.ListThreadNotes(ctx, opaqueDMConv, 20); err != nil || len(leaked) != 0 {
		t.Fatalf("ListThreadNotes leaked opaque private conversation: len=%d err=%v", len(leaked), err)
	}
	if leaked, err := s.ListThreadNotesForActor(ctx, "act_b", opaqueDMConv, 20); err != nil || len(leaked) != 0 {
		t.Fatalf("ListThreadNotesForActor(act_b) leaked opaque private conversation: len=%d err=%v", len(leaked), err)
	}
	dmThread, err := s.ListThreadNotesForActor(ctx, "act_a", opaqueDMConv, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(dmThread) != 2 || dmThread[0].URI != "https://p.test/notes/dm1" || dmThread[1].URI != "https://e.test/notes/dm2" {
		t.Fatalf("unexpected opaque private thread for act_a: %+v", dmThread)
	}
}

func TestListConversationsRootPostAndCursorTieBreaker(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "me")

	base := time.Date(2026, 6, 3, 12, 0, 0, 0, time.UTC)
	rootURI := "https://e.test/users/me/notes/root-1"
	for _, n := range []*Note{
		// Top-level unmentioned public root note by me.
		{ID: "root-1", URI: rootURI, ActorURI: "https://e.test/users/me", LocalActorID: "me", Direction: "outbound", Visibility: "public", ConversationURI: rootURI, ContentText: "announcement", CreatedAt: base},
		// Unreplied top-level public note by me (must NOT appear in conversations).
		{ID: "root-alone", URI: "https://e.test/users/me/notes/alone", ActorURI: "https://e.test/users/me", LocalActorID: "me", Direction: "outbound", Visibility: "public", ContentText: "solo", CreatedAt: base.Add(time.Minute)},
		// Bob replies to root-1 at base + 5m.
		{ID: "reply-bob", URI: "https://r.test/notes/bob-1", ActorURI: "https://r.test/users/bob", RecipientActorID: "me", Direction: "inbound", Visibility: "public", InReplyToURI: rootURI, ConversationURI: rootURI, DirectlyAddressed: true, Mentions: []string{"@me@e.test"}, ContentText: "nice post", CreatedAt: base.Add(5 * time.Minute)},
		// Two DMs with the EXACT same timestamp (base + 5m) to test (before, beforeURI) tie-breaking.
		{ID: "tie-a", URI: "https://r.test/conv-a", ActorURI: "https://r.test/users/alice", RecipientActorID: "me", Direction: "inbound", Visibility: "direct", ConversationURI: "https://r.test/conv-a", DirectlyAddressed: true, ContentText: "a", CreatedAt: base.Add(5 * time.Minute)},
		{ID: "tie-b", URI: "https://r.test/conv-b", ActorURI: "https://r.test/users/carol", RecipientActorID: "me", Direction: "inbound", Visibility: "direct", ConversationURI: "https://r.test/conv-b", DirectlyAddressed: true, ContentText: "b", CreatedAt: base.Add(5 * time.Minute)},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	// Page through all 3 conversations (all at base+5m, ordered by conv_uri DESC) 1 at a time using cursor.
	var seen []string
	var cursorTime time.Time
	var cursorURI string
	for i := 0; i < 4; i++ {
		page, err := s.ListConversationsWithCursor(ctx, "me", 1, cursorTime, cursorURI)
		if err != nil {
			t.Fatalf("page %d: %v", i, err)
		}
		if len(page) == 0 {
			break
		}
		cs := page[0]
		seen = append(seen, cs.ConversationURI)
		if cs.ConversationURI == rootURI {
			if cs.MessageCount != 2 {
				t.Fatalf("expected root conversation MessageCount=2 (root + reply), got %d", cs.MessageCount)
			}
			hasMe := false
			for _, p := range cs.Participants {
				if p == "https://e.test/users/me" {
					hasMe = true
				}
			}
			if !hasMe {
				t.Fatalf("expected root author in Participants, got %v", cs.Participants)
			}
		}
		cursorTime = cs.LastCreatedAt
		cursorURI = cs.ConversationURI
	}
	if len(seen) != 3 || seen[0] != "https://r.test/conv-b" || seen[1] != "https://r.test/conv-a" || seen[2] != rootURI {
		t.Fatalf("unexpected cursor-paginated order: %v", seen)
	}
}

func TestUpdateDraftNoteClaimed(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSponsor(ctx, &Sponsor{ID: "sp-cas", DisplayName: "CAS", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateActor(ctx, &Actor{
		ID: "act-cas", Handle: "act_cas", Kind: "agent", SponsorID: "sp-cas",
		DisplayName: "CAS", Status: "active", RSAPrivateKeyEnc: "v1:x", RSAPublicKeyPEM: "x",
		PublicKeyURI: "https://e.test/users/act_cas#main-key", Governance: DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
	}
	draft := &DraftNote{
		ID: "draft-cas-1", ActorID: "act-cas", SponsorID: "sp-cas",
		Visibility: "public", ContentText: "hello", Status: "pending_approval",
	}
	if err := s.CreateDraftNote(ctx, draft); err != nil {
		t.Fatal(err)
	}
	claimed, err := s.ClaimDraftForApproval(ctx, draft.ID, "claiming:tok-a", time.Minute)
	if err != nil || !claimed {
		t.Fatalf("ClaimDraftForApproval: claimed=%v err=%v", claimed, err)
	}

	now := time.Now().UTC()
	draft.Status = "approved"
	draft.DecidedBy = "sponsor:sp-cas"
	draft.PublishedNoteID = "note-1"
	draft.DecidedAt = &now

	// Wrong claim token must fail CAS.
	ok, err := s.UpdateDraftNoteClaimed(ctx, draft, "claiming:tok-b")
	if err != nil || ok {
		t.Fatalf("expected false with wrong claim token, got ok=%v err=%v", ok, err)
	}
	// Correct claim token succeeds.
	ok, err = s.UpdateDraftNoteClaimed(ctx, draft, "claiming:tok-a")
	if err != nil || !ok {
		t.Fatalf("expected true with matching claim token, got ok=%v err=%v", ok, err)
	}
	// Re-finalizing after approval must fail CAS.
	ok, err = s.UpdateDraftNoteClaimed(ctx, draft, "claiming:tok-a")
	if err != nil || ok {
		t.Fatalf("expected false on second finalize, got ok=%v err=%v", ok, err)
	}
}

func TestCountDirectMentionsAliasesSince(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "sender")

	t0 := time.Date(2026, 6, 4, 12, 0, 0, 0, time.UTC)
	for _, n := range []*Note{
		{ID: "al-1", URI: "https://e.test/al-1", ActorURI: "https://e.test/users/sender", LocalActorID: "sender", Direction: "outbound", Visibility: "direct", ConversationURI: "conv-1", Mentions: []string{"@alice@remote.test"}, CreatedAt: t0.Add(time.Minute)},
		{ID: "al-2", URI: "https://e.test/al-2", ActorURI: "https://e.test/users/sender", LocalActorID: "sender", Direction: "outbound", Visibility: "direct", ConversationURI: "conv-1", Mentions: []string{"alice@alias.example"}, CreatedAt: t0.Add(2 * time.Minute)},
		// Mentions both aliases in one note -> must count as 1 distinct note.
		{ID: "al-3", URI: "https://e.test/al-3", ActorURI: "https://e.test/users/sender", LocalActorID: "sender", Direction: "outbound", Visibility: "direct", ConversationURI: "conv-1", Mentions: []string{"@alice@remote.test", "@alice@alias.example"}, CreatedAt: t0.Add(3 * time.Minute)},
		// Different conversation.
		{ID: "al-4", URI: "https://e.test/al-4", ActorURI: "https://e.test/users/sender", LocalActorID: "sender", Direction: "outbound", Visibility: "direct", ConversationURI: "conv-2", Mentions: []string{"@alice@alias.example"}, CreatedAt: t0.Add(4 * time.Minute)},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	aliases := []string{"@alice@remote.test", "ALICE@ALIAS.EXAMPLE"}
	convCnt, err := s.CountDirectMentionsAliasesSince(ctx, "sender", "conv-1", aliases, t0)
	if err != nil || convCnt != 3 {
		t.Fatalf("CountDirectMentionsAliasesSince(conv-1) = %d err=%v, want 3", convCnt, err)
	}
	globCnt, err := s.CountDirectMentionsAliasesSince(ctx, "sender", "", aliases, t0)
	if err != nil || globCnt != 4 {
		t.Fatalf("CountDirectMentionsAliasesSince(global) = %d err=%v, want 4", globCnt, err)
	}
}

func TestListLocalFollowerIDsUnionBranchesAndReleaseDeferred(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	baseURL := "https://local.test"
	seedActorWithKey(t, s, "target", "target", "active", baseURL)
	seedActorWithKey(t, s, "other_target", "other_target", "active", baseURL)
	// Branch 1 follower with /main-key suffix.
	if err := s.CreateActor(ctx, &Actor{
		ID: "f_slash", Handle: "f_slash", Kind: "human", DisplayName: "f_slash", Status: "active",
		RSAPrivateKeyEnc: "v1:x", RSAPublicKeyPEM: "x",
		PublicKeyURI: baseURL + "/users/f_slash/main-key", Governance: DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
	}
	// Branch 2 follower whose public_key_uri differs from remote_actor_uri, matched via activity_uri + target_a.
	if err := s.CreateActor(ctx, &Actor{
		ID: "f_acturi", Handle: "f_acturi", Kind: "human", DisplayName: "f_acturi", Status: "active",
		RSAPrivateKeyEnc: "v1:x", RSAPublicKeyPEM: "x",
		PublicKeyURI: "https://alt.test/users/f_acturi#main-key", Governance: DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
	}
	// Actor with a colliding activity_uri pointing to other_target (must NOT match target).
	seedActorWithKey(t, s, "f_spoof", "f_spoof", "active", baseURL)

	for _, f := range []*Follow{
		{ID: "ff1", LocalActorID: "target", RemoteActorURI: baseURL + "/users/f_slash", Direction: "inbound", ActivityURI: "a-slash", State: "accepted"},
		{ID: "ff2", LocalActorID: "target", RemoteActorURI: baseURL + "/users/f_acturi", Direction: "inbound", ActivityURI: "a-shared", State: "accepted"},
		{ID: "ff3", LocalActorID: "f_acturi", RemoteActorURI: baseURL + "/users/target", Direction: "outbound", ActivityURI: "a-shared", State: "accepted"},
		{ID: "ff4", LocalActorID: "target", RemoteActorURI: "https://remote.test/users/x", Direction: "inbound", ActivityURI: "a-collide", State: "accepted"},
		{ID: "ff5", LocalActorID: "f_spoof", RemoteActorURI: baseURL + "/users/other_target", Direction: "outbound", ActivityURI: "a-collide", State: "accepted"},
	} {
		if err := s.UpsertFollow(ctx, f); err != nil {
			t.Fatal(err)
		}
	}

	got, err := s.ListLocalFollowerIDs(ctx, "target")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "f_acturi" || got[1] != "f_slash" {
		t.Fatalf("ListLocalFollowerIDs = %v, want [f_acturi, f_slash]", got)
	}

	// H3 / L4: ReleaseDeferredDeliveries wakes jobs deferred within the 6m governance window
	// (including retried jobs) or fresh jobs with last_error = '', while preserving multi-hour
	// transport exponential backoffs. Global unfreeze only wakes active agents.
	seedActorWithKey(t, s, "paused_agent", "paused_agent", "paused", baseURL)
	if err := s.CreateSponsor(ctx, &Sponsor{ID: "sp-rel", DisplayName: "Rel", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateActor(ctx, &Actor{
		ID: "active_agent", Handle: "active_agent", Kind: "agent", SponsorID: "sp-rel",
		DisplayName: "Active Agent", Status: "active", RSAPrivateKeyEnc: "v1:x", RSAPublicKeyPEM: "x",
		PublicKeyURI: baseURL + "/users/active_agent#main-key", Governance: DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateActor(ctx, &Actor{
		ID: "paused_agent_2", Handle: "paused_agent_2", Kind: "agent", SponsorID: "sp-rel",
		DisplayName: "Paused Agent 2", Status: "paused", RSAPrivateKeyEnc: "v1:x", RSAPublicKeyPEM: "x",
		PublicKeyURI: baseURL + "/users/paused_agent_2#main-key", Governance: DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	for _, j := range []*DeliveryJob{
		// Within 6m governance deferral window with prior error -> wakes on per-actor release.
		{ID: "job-retried-5m", LocalActorID: "target", TargetInbox: "https://remote.test/inbox", ActivityID: "act-1", ActivityJSON: "{}", Attempt: 2, LastError: "503 upstream", NextAttemptAt: now.Add(5 * time.Minute), Status: "pending"},
		// Long transport backoff (> 6m) with error -> must NOT wake on per-actor release.
		{ID: "job-backoff-30m", LocalActorID: "target", TargetInbox: "https://remote.test/inbox", ActivityID: "act-2", ActivityJSON: "{}", Attempt: 4, LastError: "429 too many requests", NextAttemptAt: now.Add(30 * time.Minute), Status: "pending"},
		// Fresh job (last_error == '') even > 6m -> wakes on per-actor release.
		{ID: "job-fresh-10m", LocalActorID: "target", TargetInbox: "https://remote.test/inbox", ActivityID: "act-3", ActivityJSON: "{}", Attempt: 0, LastError: "", NextAttemptAt: now.Add(10 * time.Minute), Status: "pending"},
		// Other actor's job -> untouched by per-actor release for "target".
		{ID: "job-other", LocalActorID: "other_target", TargetInbox: "https://remote.test/inbox", ActivityID: "act-4", ActivityJSON: "{}", Attempt: 1, LastError: "503 upstream", NextAttemptAt: now.Add(4 * time.Minute), Status: "pending"},
	} {
		if err := s.EnqueueDeliveryJob(ctx, j); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ReleaseDeferredDeliveries(ctx, "target"); err != nil {
		t.Fatal(err)
	}
	due, err := s.ClaimDueDeliveryJobs(ctx, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	gotIDs := map[string]bool{}
	for _, j := range due {
		gotIDs[j.ID] = true
	}
	if len(gotIDs) != 2 || !gotIDs["job-retried-5m"] || !gotIDs["job-fresh-10m"] {
		t.Fatalf("expected only job-retried-5m and job-fresh-10m to wake, got %+v", gotIDs)
	}

	// Global ReleaseDeferredDeliveries(ctx, "") must only wake active agents within window (or last_error='').
	for _, j := range []*DeliveryJob{
		{ID: "glob-active-5m", LocalActorID: "active_agent", TargetInbox: "https://remote.test/inbox", ActivityID: "g-1", ActivityJSON: "{}", Attempt: 2, LastError: "502 bad gateway", NextAttemptAt: now.Add(5 * time.Minute), Status: "pending"},
		{ID: "glob-active-backoff", LocalActorID: "active_agent", TargetInbox: "https://remote.test/inbox", ActivityID: "g-2", ActivityJSON: "{}", Attempt: 5, LastError: "429 rate limited", NextAttemptAt: now.Add(2 * time.Hour), Status: "pending"},
		{ID: "glob-paused-agent", LocalActorID: "paused_agent_2", TargetInbox: "https://remote.test/inbox", ActivityID: "g-3", ActivityJSON: "{}", Attempt: 0, LastError: "", NextAttemptAt: now.Add(3 * time.Minute), Status: "pending"},
	} {
		if err := s.EnqueueDeliveryJob(ctx, j); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ReleaseDeferredDeliveries(ctx, ""); err != nil {
		t.Fatal(err)
	}
	dueGlob, err := s.ClaimDueDeliveryJobs(ctx, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(dueGlob) != 1 || dueGlob[0].ID != "glob-active-5m" {
		t.Fatalf("expected only glob-active-5m to wake on global release, got %+v", dueGlob)
	}
}

func TestQueueTimestampUTCNormalization(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "tz_actor")

	jst := time.FixedZone("JST", 9*3600)
	pst := time.FixedZone("PST", -8*3600)
	pastJST := time.Now().In(jst).Add(-2 * time.Second)
	futurePST := time.Now().In(pst).Add(5 * time.Minute)

	// EnqueueDeliveryJob & EnqueueDeliveryJobs with non-UTC NextAttemptAt.
	if err := s.EnqueueDeliveryJob(ctx, &DeliveryJob{
		ID: "tz-del-past", LocalActorID: "tz_actor", TargetInbox: "https://r.test/inbox",
		ActivityID: "a1", ActivityJSON: "{}", NextAttemptAt: pastJST,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.EnqueueDeliveryJobs(ctx, []*DeliveryJob{{
		ID: "tz-del-future", LocalActorID: "tz_actor", TargetInbox: "https://r.test/inbox",
		ActivityID: "a2", ActivityJSON: "{}", NextAttemptAt: futurePST,
	}}); err != nil {
		t.Fatal(err)
	}
	claimedDel, err := s.ClaimDueDeliveryJobs(ctx, 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(claimedDel) != 1 || claimedDel[0].ID != "tz-del-past" {
		t.Fatalf("expected only tz-del-past to be claimed, got %+v", claimedDel)
	}
	// DeferDeliveryJob with non-UTC future timestamp must prevent immediate reclaim.
	if err := s.DeferDeliveryJob(ctx, "tz-del-past", futurePST); err != nil {
		t.Fatal(err)
	}
	if again, err := s.ClaimDueDeliveryJobs(ctx, 10, time.Minute); err != nil || len(again) != 0 {
		t.Fatalf("expected deferred job not to be reclaimed before futurePST, got len=%d err=%v", len(again), err)
	}
	// FailDeliveryJob with non-UTC past timestamp must make it immediately claimable.
	if err := s.FailDeliveryJob(ctx, "tz-del-past", 1, pastJST, "pending", "retry"); err != nil {
		t.Fatal(err)
	}
	if again, err := s.ClaimDueDeliveryJobs(ctx, 10, time.Minute); err != nil || len(again) != 1 || again[0].ID != "tz-del-past" {
		t.Fatalf("expected failed job with pastJST to be immediately claimable, got %+v err=%v", again, err)
	}

	// EnqueueWebhookDelivery & EnqueueInboxItem with non-UTC NextAttemptAt.
	if err := s.EnqueueWebhookDelivery(ctx, &WebhookDelivery{
		ID: "tz-wh-future", ActorID: "tz_actor", EventType: "note", TargetURL: "https://r.test/wh",
		PayloadJSON: "{}", NextAttemptAt: futurePST,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.EnqueueWebhookDelivery(ctx, &WebhookDelivery{
		ID: "tz-wh-past", ActorID: "tz_actor", EventType: "note", TargetURL: "https://r.test/wh",
		PayloadJSON: "{}", NextAttemptAt: pastJST,
	}); err != nil {
		t.Fatal(err)
	}
	whs, err := s.ClaimDueWebhookDeliveries(ctx, 10, time.Minute)
	if err != nil || len(whs) != 1 || whs[0].ID != "tz-wh-past" {
		t.Fatalf("expected only tz-wh-past to be claimed, got %+v err=%v", whs, err)
	}

	if err := s.EnqueueInboxItem(ctx, &InboxItem{
		ID: "tz-in-future", RemoteActorURI: "https://r.test/users/a", TargetHandle: "tz_actor",
		ActivityJSON: "{}", NextAttemptAt: futurePST,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.EnqueueInboxItem(ctx, &InboxItem{
		ID: "tz-in-past", RemoteActorURI: "https://r.test/users/a", TargetHandle: "tz_actor",
		ActivityJSON: "{}", NextAttemptAt: pastJST,
	}); err != nil {
		t.Fatal(err)
	}
	ins, err := s.ClaimDueInboxItems(ctx, 10, time.Minute)
	if err != nil || len(ins) != 1 || ins[0].ID != "tz-in-past" {
		t.Fatalf("expected only tz-in-past to be claimed, got %+v err=%v", ins, err)
	}
}

func TestFollowByActivityEmptyGuardAndUnpredicatedIndexes(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "act_fguard")

	remoteURI := "https://remote.test/users/alice"
	for _, f := range []*Follow{
		{ID: "fg-out", LocalActorID: "act_fguard", RemoteActorURI: remoteURI, Direction: "outbound", ActivityURI: "", State: "pending"},
		{ID: "fg-in", LocalActorID: "act_fguard", RemoteActorURI: remoteURI, Direction: "inbound", ActivityURI: "", State: "accepted"},
	} {
		if err := s.UpsertFollow(ctx, f); err != nil {
			t.Fatal(err)
		}
	}

	if n, err := s.AcceptOutboundFollowByActivity(ctx, "", remoteURI); err != nil || n != 0 {
		t.Fatalf("AcceptOutboundFollowByActivity empty = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := s.DeleteOutboundFollowByActivity(ctx, "   ", remoteURI); err != nil || n != 0 {
		t.Fatalf("DeleteOutboundFollowByActivity blank = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := s.DeleteInboundFollowByActivity(ctx, "", remoteURI); err != nil || n != 0 {
		t.Fatalf("DeleteInboundFollowByActivity empty = (%d, %v), want (0, nil)", n, err)
	}
	// Verify both rows still exist intact.
	if has, err := s.HasFollow(ctx, "act_fguard", remoteURI, "inbound"); err != nil || !has {
		t.Fatalf("inbound follow with empty activity_uri was unexpectedly removed: has=%v err=%v", has, err)
	}

	// Verify migration 0014 dropped partial indexes and created unpredicated B-tree indexes.
	for _, dropped := range []string{"idx_notes_conversation_uri", "idx_actors_public_key_uri", "idx_follows_activity_uri"} {
		var cnt int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexname = $1`, dropped).Scan(&cnt); err != nil {
			t.Fatal(err)
		}
		if cnt != 0 {
			t.Fatalf("expected old partial index %s to be dropped, found %d", dropped, cnt)
		}
	}
	for _, created := range []string{"idx_notes_conversation_uri_full", "idx_actors_public_key_uri_full", "idx_follows_activity_uri_full"} {
		var def string
		if err := s.db.QueryRowContext(ctx, `SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND indexname = $1`, created).Scan(&def); err != nil {
			t.Fatalf("expected unpredicated index %s to exist: %v", created, err)
		}
		if strings.Contains(strings.ToUpper(def), " WHERE ") {
			t.Fatalf("expected %s to be unpredicated, got: %s", created, def)
		}
	}
}

func TestListThreadNotesMissingIntermediateAndTrustTierMasking(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "act_a")
	seedActor(t, s, "act_b")

	base := time.Date(2026, 6, 5, 12, 0, 0, 0, time.UTC)
	convURI := "https://remote.test/contexts/broken-chain-1"
	note1URI := "https://remote.test/notes/1"
	missingNote2URI := "https://remote.test/notes/2-missing"
	note3URI := "https://remote.test/notes/3"
	note4URI := "https://local.test/users/act_a/notes/4"

	for _, n := range []*Note{
		// Note 1: root, delivered to act_a with TrustTier="follower" and DirectlyAddressed=true.
		{ID: "gap-1", URI: note1URI, ActorURI: "https://remote.test/users/alice", RecipientActorID: "act_a", Direction: "inbound", Visibility: "public", ConversationURI: convURI, DirectlyAddressed: true, TrustTier: "follower", ContentText: "root", CreatedAt: base},
		// Note 2 is never federated.
		// Note 3 replies to missing Note 2, shares ConversationURI.
		{ID: "gap-3", URI: note3URI, ActorURI: "https://remote.test/users/bob", RecipientActorID: "act_a", Direction: "inbound", Visibility: "public", InReplyToURI: missingNote2URI, ConversationURI: convURI, DirectlyAddressed: true, TrustTier: "follower", ContentText: "reply to missing 2", CreatedAt: base.Add(2 * time.Second)},
		// Note 4: outbound reply by act_a to Note 3 with empty ConversationURI.
		{ID: "gap-4", URI: note4URI, ActorURI: "https://local.test/users/act_a", LocalActorID: "act_a", Direction: "outbound", Visibility: "public", InReplyToURI: note3URI, ConversationURI: "", DirectlyAddressed: true, TrustTier: "local", ContentText: "outbound reply", CreatedAt: base.Add(3 * time.Second)},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	// M5 + L3: Public ListThreadNotes(note3URI) must recover Note 1 via conversation_uri AND mask recipient/addressing/trust_tier.
	pub, err := s.ListThreadNotes(ctx, note3URI, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != 3 || pub[0].URI != note1URI || pub[1].URI != note3URI || pub[2].URI != note4URI {
		t.Fatalf("ListThreadNotes missing intermediate recovery failed: got %+v", pub)
	}
	for _, n := range pub {
		if n.RecipientActorID != "" || n.DirectlyAddressed {
			t.Fatalf("ListThreadNotes leaked recipient/addressing on %s: recipient=%q addressed=%v", n.URI, n.RecipientActorID, n.DirectlyAddressed)
		}
		wantTier := "stranger"
		if n.Direction == "outbound" || n.Direction == "local" {
			wantTier = "local"
		}
		if n.TrustTier != wantTier {
			t.Fatalf("ListThreadNotes trust_tier on %s = %q, want %q", n.URI, n.TrustTier, wantTier)
		}
	}

	// L3: ListThreadNotesForActor(act_b) must mask act_a's recipient_actor_id, directly_addressed, and trust_tier.
	forB, err := s.ListThreadNotesForActor(ctx, "act_b", note3URI, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(forB) != 3 || forB[0].URI != note1URI || forB[1].URI != note3URI || forB[2].URI != note4URI {
		t.Fatalf("ListThreadNotesForActor(act_b) recovery failed: got %+v", forB)
	}
	for _, n := range forB {
		if n.RecipientActorID != "" || n.DirectlyAddressed {
			t.Fatalf("ListThreadNotesForActor(act_b) leaked act_a metadata on %s: recipient=%q addressed=%v", n.URI, n.RecipientActorID, n.DirectlyAddressed)
		}
		wantTier := "stranger"
		if n.Direction == "outbound" || n.Direction == "local" {
			wantTier = "local"
		}
		if n.TrustTier != wantTier {
			t.Fatalf("ListThreadNotesForActor(act_b) trust_tier on %s = %q, want %q", n.URI, n.TrustTier, wantTier)
		}
	}

	// ListThreadNotesForActor(act_a) must preserve act_a's own recipient/addressing/trust_tier metadata.
	forA, err := s.ListThreadNotesForActor(ctx, "act_a", note3URI, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(forA) != 3 || forA[0].RecipientActorID != "act_a" || !forA[0].DirectlyAddressed || forA[0].TrustTier != "follower" {
		t.Fatalf("ListThreadNotesForActor(act_a) unexpectedly masked own note: %+v", forA[0])
	}
}

func TestGetRemoteActorByDomainAndUser(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 6, 6, 12, 0, 0, 0, time.UTC)
	for _, ra := range []*RemoteActor{
		{
			URI: "https://ap.remote.test/users/alice", Handle: "@alice@remote.test",
			Domain: "ap.remote.test", InboxURI: "https://ap.remote.test/inbox", FetchedAt: t0,
		},
		{
			URI: "https://misskey.test/@Bob_1", Handle: "",
			Domain: "Misskey.Test", InboxURI: "https://misskey.test/inbox", IsBot: true, FetchedAt: t0.Add(time.Second),
		},
		{
			URI: "https://ap.opaque.test/users/uuid-999", Handle: "@carol@opaque.test",
			Domain: "ap.opaque.test", InboxURI: "https://ap.opaque.test/inbox", FetchedAt: t0.Add(2 * time.Second),
		},
	} {
		if err := s.UpsertRemoteActor(ctx, ra); err != nil {
			t.Fatal(err)
		}
	}

	gotAlice, err := s.GetRemoteActorByDomainAndUser(ctx, "AP.REMOTE.TEST", "Alice")
	if err != nil || gotAlice.URI != "https://ap.remote.test/users/alice" {
		t.Fatalf("GetRemoteActorByDomainAndUser split-domain alice = %+v, err=%v", gotAlice, err)
	}

	gotBob, err := s.GetRemoteActorByDomainAndUser(ctx, "misskey.test", "@bob_1")
	if err != nil || gotBob.URI != "https://misskey.test/@Bob_1" || !gotBob.IsBot {
		t.Fatalf("GetRemoteActorByDomainAndUser /@Bob_1 = %+v, err=%v", gotBob, err)
	}

	gotCarol, err := s.GetRemoteActorByDomainAndUser(ctx, "ap.opaque.test", "CAROL")
	if err != nil || gotCarol.URI != "https://ap.opaque.test/users/uuid-999" {
		t.Fatalf("GetRemoteActorByDomainAndUser handle fallback carol = %+v, err=%v", gotCarol, err)
	}

	if _, err := s.GetRemoteActorByDomainAndUser(ctx, "ap.remote.test", "nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown user, got %v", err)
	}
	if _, err := s.GetRemoteActorByDomainAndUser(ctx, "unknown.test", "alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unknown domain, got %v", err)
	}
	if _, err := s.GetRemoteActorByDomainAndUser(ctx, "", "alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for empty domain, got %v", err)
	}
}

func TestListThreadNotesPrivateConversationAndBotHopMasking(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "act_a")
	seedActor(t, s, "act_b")
	seedActor(t, s, "act_c")

	base := time.Date(2026, 6, 7, 12, 0, 0, 0, time.UTC)
	secretConv := "urn:secret-dm-thread"
	dm1URI := "https://remote.test/notes/priv-dm-1"
	dm2URI := "https://local.test/users/act_a/notes/priv-dm-2"
	pubBotBranchURI := "https://remote.test/notes/pub-bot-branch"
	pubHumanBranchURI := "https://remote.test/notes/pub-human-branch"
	pubDisjointURI := "https://remote.test/notes/pub-disjoint-same-conv"

	for _, n := range []*Note{
		// 2-hop private bot DM thread belonging to act_a under opaque conversation URI secretConv.
		{
			ID: "m4-dm-1", URI: dm1URI, ActorURI: "https://remote.test/users/bot1",
			RecipientActorID: "act_a", Direction: "inbound", Visibility: "direct",
			ConversationURI: secretConv, DirectlyAddressed: true,
			BotHopCount: 1, SenderIsBot: true, TrustTier: "follower",
			ContentText: "private dm 1", CreatedAt: base,
		},
		{
			ID: "m4-dm-2", URI: dm2URI, ActorURI: "https://local.test/users/act_a",
			LocalActorID: "act_a", Direction: "outbound", Visibility: "direct",
			InReplyToURI: dm1URI, ConversationURI: secretConv, DirectlyAddressed: true,
			BotHopCount: 2, SenderIsBot: true, TrustTier: "local",
			ContentText: "private dm 2", CreatedAt: base.Add(time.Second),
		},
		// Inbound public bot reply branching off act_a's private DM (stored only for act_a with BotHopCount=3 and ConversationURI=secretConv).
		{
			ID: "m4-pub-bot", URI: pubBotBranchURI, ActorURI: "https://remote.test/users/bot1",
			RecipientActorID: "act_a", Direction: "inbound", Visibility: "public",
			InReplyToURI: dm2URI, ConversationURI: secretConv, DirectlyAddressed: true,
			BotHopCount: 3, SenderIsBot: true, TrustTier: "follower",
			ContentText: "public bot branch reply", CreatedAt: base.Add(2 * time.Second),
		},
		// Inbound public human reply branching off act_a's private DM (BotHopCount=0 or legacy >0, SenderIsBot=false).
		{
			ID: "m4-pub-human", URI: pubHumanBranchURI, ActorURI: "https://remote.test/users/alice",
			RecipientActorID: "act_a", Direction: "inbound", Visibility: "public",
			InReplyToURI: dm2URI, ConversationURI: secretConv, DirectlyAddressed: true,
			BotHopCount: 2, SenderIsBot: false, TrustTier: "follower",
			ContentText: "public human branch reply", CreatedAt: base.Add(3 * time.Second),
		},
		// Another public note carrying secretConv without a public in_reply_to chain from pubBotBranchURI.
		{
			ID: "m4-pub-disjoint", URI: pubDisjointURI, ActorURI: "https://remote.test/users/carol",
			RecipientActorID: "act_a", Direction: "inbound", Visibility: "public",
			InReplyToURI: "https://remote.test/notes/missing-dm", ConversationURI: secretConv,
			BotHopCount: 1, SenderIsBot: true, TrustTier: "stranger",
			ContentText: "disjoint public note with same conv token", CreatedAt: base.Add(4 * time.Second),
		},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Probing opaque private conversation_uri directly must return [] even when public branch notes carry that conversation_uri.
	if leaked, err := s.ListThreadNotes(ctx, secretConv, 20); err != nil || len(leaked) != 0 {
		t.Fatalf("ListThreadNotes(%q) leaked notes from private conversation_uri: len=%d err=%v", secretConv, len(leaked), err)
	}
	if leaked, err := s.ListThreadNotesForActor(ctx, "act_b", secretConv, 20); err != nil || len(leaked) != 0 {
		t.Fatalf("ListThreadNotesForActor(act_b, %q) leaked notes from act_a's private conversation_uri: len=%d err=%v", secretConv, len(leaked), err)
	}

	// 2. Public ListThreadNotes on pubBotBranchURI must NOT expand conv_seeds via secretConv,
	//    must mask conversation_uri to pubBotBranchURI, and must mask bot_hop_count from 3 -> 1.
	pubBotThread, err := s.ListThreadNotes(ctx, pubBotBranchURI, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(pubBotThread) != 1 || pubBotThread[0].URI != pubBotBranchURI {
		t.Fatalf("expected only [%s] in public branch view, got %+v", pubBotBranchURI, pubBotThread)
	}
	if pubBotThread[0].ConversationURI != pubBotBranchURI {
		t.Fatalf("ListThreadNotes leaked private conversation_uri: got %q, want %q", pubBotThread[0].ConversationURI, pubBotBranchURI)
	}
	if pubBotThread[0].BotHopCount != 1 {
		t.Fatalf("ListThreadNotes leaked private bot_hop_count on bot reply: got %d, want 1", pubBotThread[0].BotHopCount)
	}

	// Human reply branching off private DM must mask bot_hop_count to 0.
	pubHumanThread, err := s.ListThreadNotes(ctx, pubHumanBranchURI, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(pubHumanThread) != 1 || pubHumanThread[0].ConversationURI != pubHumanBranchURI || pubHumanThread[0].BotHopCount != 0 {
		t.Fatalf("unexpected human branch masking in ListThreadNotes: %+v", pubHumanThread)
	}

	// 3. ListThreadNotesForActor(act_b) must likewise mask act_a's private conversation_uri and bot_hop_count,
	//    and avoid expanding conv_seeds across act_a's private conversation_uri.
	bBotThread, err := s.ListThreadNotesForActor(ctx, "act_b", pubBotBranchURI, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(bBotThread) != 1 || bBotThread[0].URI != pubBotBranchURI {
		t.Fatalf("expected only [%s] for act_b, got %+v", pubBotBranchURI, bBotThread)
	}
	if bBotThread[0].ConversationURI != pubBotBranchURI || bBotThread[0].BotHopCount != 1 {
		t.Fatalf("ListThreadNotesForActor(act_b) leaked act_a private metadata: conv=%q hops=%d", bBotThread[0].ConversationURI, bBotThread[0].BotHopCount)
	}
	bHumanThread, err := s.ListThreadNotesForActor(ctx, "act_b", pubHumanBranchURI, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(bHumanThread) != 1 || bHumanThread[0].ConversationURI != pubHumanBranchURI || bHumanThread[0].BotHopCount != 0 {
		t.Fatalf("unexpected human branch masking for act_b: %+v", bHumanThread)
	}

	// 4. ListThreadNotesForActor(act_a) must still see the full thread and unmasked conversation_uri / bot_hop_count.
	aThread, err := s.ListThreadNotesForActor(ctx, "act_a", secretConv, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(aThread) != 5 {
		t.Fatalf("expected act_a to see all 5 notes in own thread, got %d: %+v", len(aThread), aThread)
	}
	for _, n := range aThread {
		if n.ConversationURI != secretConv {
			t.Fatalf("act_a note %s conversation_uri = %q, want %q", n.URI, n.ConversationURI, secretConv)
		}
		if n.URI == pubBotBranchURI && n.BotHopCount != 3 {
			t.Fatalf("act_a own pubBotBranch bot_hop_count = %d, want 3", n.BotHopCount)
		}
	}

	// 5. Local-to-local DM (outbound row for act_a + local row for act_c sharing URI & opaque conversation_uri):
	//    both participants can query by opaque conversation_uri, while act_b and public get [].
	localSharedConv := "urn:local-dm-ac"
	localDMURI := "https://local.test/users/act_a/notes/local-dm-1"
	for _, n := range []*Note{
		{
			ID: "m4-loc-out", URI: localDMURI, ActorURI: "https://local.test/users/act_a",
			LocalActorID: "act_a", Direction: "outbound", Visibility: "direct",
			ConversationURI: localSharedConv, DirectlyAddressed: true, ContentText: "hi c", CreatedAt: base.Add(10 * time.Second),
		},
		{
			ID: "m4-loc-in", URI: localDMURI, ActorURI: "https://local.test/users/act_a",
			RecipientActorID: "act_c", Direction: "local", Visibility: "direct",
			ConversationURI: localSharedConv, DirectlyAddressed: true, ContentText: "hi c", CreatedAt: base.Add(10 * time.Second),
		},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	if gotA, err := s.ListThreadNotesForActor(ctx, "act_a", localSharedConv, 20); err != nil || len(gotA) != 1 {
		t.Fatalf("expected act_a to read shared local DM by conv URI, len=%d err=%v", len(gotA), err)
	}
	if gotC, err := s.ListThreadNotesForActor(ctx, "act_c", localSharedConv, 20); err != nil || len(gotC) != 1 {
		t.Fatalf("expected act_c to read shared local DM by conv URI, len=%d err=%v", len(gotC), err)
	}
	if gotB, err := s.ListThreadNotesForActor(ctx, "act_b", localSharedConv, 20); err != nil || len(gotB) != 0 {
		t.Fatalf("ListThreadNotesForActor(act_b) leaked shared local DM: len=%d err=%v", len(gotB), err)
	}
}

func TestMigration0015IndexesAndIdempotency(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}

	sqlBytes, err := migrationsFS.ReadFile("migrations/0015_private_thread_and_domain_indexes.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, string(sqlBytes)); err != nil {
		t.Fatalf("re-run 0015 migration SQL: %v", err)
	}

	for _, idxName := range []string{
		"idx_notes_private_uri",
		"idx_notes_private_conv",
		"idx_remote_actors_lower_domain",
	} {
		var count int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexname = $1`, idxName).Scan(&count); err != nil {
			t.Fatalf("query pg_indexes %s: %v", idxName, err)
		}
		if count != 1 {
			t.Fatalf("expected index %s to exist, count=%d", idxName, count)
		}
	}
}

func TestListThreadNotesPrivateSideRepliesDoNotTaintPublicThread(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "act_a")
	seedActor(t, s, "act_b")

	base := time.Date(2026, 6, 8, 12, 0, 0, 0, time.UTC)
	pubConv := "tag:mastodon.example,2026-06-08:objectId=777:objectType=Conversation"
	pubRoot := "https://remote.test/notes/h1-pub-root"
	pubReply := "https://remote.test/notes/h1-pub-reply"
	privDM := "https://remote.test/notes/h1-priv-dm-side"
	privFollowers := "https://remote.test/notes/h1-priv-followers-side"

	// Missing-root public thread with a private side-reply to a stored public reply.
	missingRootConv := "tag:mastodon.example,2026-06-08:objectId=778:objectType=Conversation"
	missingPubParent := "https://remote.test/notes/h1-missing-pub-root"
	storedPubChild := "https://remote.test/notes/h1-stored-pub-child"
	privSideOfChild := "https://remote.test/notes/h1-priv-side-of-child"

	// Genuinely private-rooted opaque conversation (with missing private root + unstored parent).
	privMissingRootConv := "urn:h1-private-missing-root-conv"
	privOrphanDM := "https://remote.test/notes/h1-priv-orphan-dm"
	pubBranchOfPriv := "https://remote.test/notes/h1-pub-branch-of-priv"

	for _, n := range []*Note{
		{ID: "h1-pub-root", URI: pubRoot, ActorURI: "https://remote.test/users/alice", RecipientActorID: "act_a", Direction: "inbound", Visibility: "public", ConversationURI: pubConv, ContentText: "public root", CreatedAt: base},
		{ID: "h1-pub-reply", URI: pubReply, ActorURI: "https://remote.test/users/bob", RecipientActorID: "act_a", Direction: "inbound", Visibility: "public", InReplyToURI: pubRoot, ConversationURI: pubConv, ContentText: "public reply", CreatedAt: base.Add(time.Second)},
		// Third-party direct & followers side-replies to the public thread, carrying pubConv.
		{ID: "h1-priv-dm", URI: privDM, ActorURI: "https://remote.test/users/carol", RecipientActorID: "act_a", Direction: "inbound", Visibility: "direct", InReplyToURI: pubRoot, ConversationURI: pubConv, DirectlyAddressed: true, ContentText: "private dm side reply", CreatedAt: base.Add(2 * time.Second)},
		{ID: "h1-priv-fol", URI: privFollowers, ActorURI: "https://remote.test/users/dave", RecipientActorID: "act_a", Direction: "inbound", Visibility: "followers", InReplyToURI: pubReply, ConversationURI: pubConv, ContentText: "followers-only side reply", CreatedAt: base.Add(3 * time.Second)},

		// Missing public root + stored public reply + private side-reply to the stored public reply.
		{ID: "h1-pub-child", URI: storedPubChild, ActorURI: "https://remote.test/users/alice", RecipientActorID: "act_a", Direction: "inbound", Visibility: "public", InReplyToURI: missingPubParent, ConversationURI: missingRootConv, ContentText: "public child", CreatedAt: base.Add(10 * time.Second)},
		{ID: "h1-priv-side-child", URI: privSideOfChild, ActorURI: "https://remote.test/users/carol", RecipientActorID: "act_a", Direction: "inbound", Visibility: "direct", InReplyToURI: storedPubChild, ConversationURI: missingRootConv, DirectlyAddressed: true, ContentText: "dm side of public child", CreatedAt: base.Add(11 * time.Second)},

		// Private-rooted opaque conversation whose root was never stored.
		{ID: "h1-priv-orphan", URI: privOrphanDM, ActorURI: "https://remote.test/users/carol", RecipientActorID: "act_a", Direction: "inbound", Visibility: "direct", InReplyToURI: "https://remote.test/notes/unstored-dm-root", ConversationURI: privMissingRootConv, DirectlyAddressed: true, ContentText: "orphan dm", CreatedAt: base.Add(20 * time.Second)},
		{ID: "h1-pub-branch-priv", URI: pubBranchOfPriv, ActorURI: "https://remote.test/users/eve", RecipientActorID: "act_a", Direction: "inbound", Visibility: "public", InReplyToURI: privOrphanDM, ConversationURI: privMissingRootConv, ContentText: "public branch", CreatedAt: base.Add(21 * time.Second)},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Public ListThreadNotes by opaque conversation_uri MUST return both public notes with intact ConversationURI.
	pubByConv, err := s.ListThreadNotes(ctx, pubConv, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(pubByConv) != 2 || pubByConv[0].URI != pubRoot || pubByConv[1].URI != pubReply {
		t.Fatalf("ListThreadNotes(pubConv) tainted by private side-replies: got %+v", pubByConv)
	}
	for _, n := range pubByConv {
		if n.ConversationURI != pubConv {
			t.Fatalf("ListThreadNotes rewrote public ConversationURI on %s: got %q, want %q", n.URI, n.ConversationURI, pubConv)
		}
	}

	// 2. Public ListThreadNotes by pubReply MUST also keep ConversationURI intact.
	pubByReply, err := s.ListThreadNotes(ctx, pubReply, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(pubByReply) != 2 || pubByReply[0].ConversationURI != pubConv || pubByReply[1].ConversationURI != pubConv {
		t.Fatalf("ListThreadNotes(pubReply) unexpected: %+v", pubByReply)
	}

	// 3. Uninvolved actor act_b sees both public notes with intact ConversationURI and neither private side-reply.
	bThread, err := s.ListThreadNotesForActor(ctx, "act_b", pubConv, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(bThread) != 2 || bThread[0].URI != pubRoot || bThread[1].URI != pubReply {
		t.Fatalf("ListThreadNotesForActor(act_b, pubConv) got %+v", bThread)
	}
	for _, n := range bThread {
		if n.ConversationURI != pubConv {
			t.Fatalf("ListThreadNotesForActor(act_b) rewrote ConversationURI on %s: got %q, want %q", n.URI, n.ConversationURI, pubConv)
		}
	}

	// 4. Involved actor act_a sees all 4 notes (public + own private side-replies).
	aThread, err := s.ListThreadNotesForActor(ctx, "act_a", pubConv, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(aThread) != 4 {
		t.Fatalf("ListThreadNotesForActor(act_a, pubConv) len=%d, want 4", len(aThread))
	}

	// 5. Missing public root + private side-reply to stored public reply must NOT taint missingRootConv.
	pubMissingRoot, err := s.ListThreadNotes(ctx, missingRootConv, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(pubMissingRoot) != 1 || pubMissingRoot[0].URI != storedPubChild || pubMissingRoot[0].ConversationURI != missingRootConv {
		t.Fatalf("ListThreadNotes(missingRootConv) tainted: got %+v", pubMissingRoot)
	}

	// 6. Genuinely private-rooted opaque conversation (even with missing root) MUST still return [] to uninvolved callers.
	if leaked, err := s.ListThreadNotes(ctx, privMissingRootConv, 50); err != nil || len(leaked) != 0 {
		t.Fatalf("ListThreadNotes(privMissingRootConv) leaked: len=%d err=%v", len(leaked), err)
	}
	if leaked, err := s.ListThreadNotesForActor(ctx, "act_b", privMissingRootConv, 50); err != nil || len(leaked) != 0 {
		t.Fatalf("ListThreadNotesForActor(act_b, privMissingRootConv) leaked: len=%d err=%v", len(leaked), err)
	}
	// Probing pubBranchOfPriv directly masks its conversation_uri to pubBranchOfPriv.
	branchView, err := s.ListThreadNotes(ctx, pubBranchOfPriv, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(branchView) != 1 || branchView[0].ConversationURI != pubBranchOfPriv {
		t.Fatalf("expected masked ConversationURI on pubBranchOfPriv, got %+v", branchView)
	}
}

func TestListThreadNotesMultiHundredPerformanceNoJITStall(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "perf_actor")

	base := time.Date(2026, 6, 9, 12, 0, 0, 0, time.UTC)
	convURI := "https://remote.test/contexts/perf-thread-250"
	rootURI := "https://remote.test/notes/perf-root"
	if err := s.CreateNote(ctx, &Note{
		ID: "perf-root", URI: rootURI, ActorURI: "https://remote.test/users/alice",
		RecipientActorID: "perf_actor", Direction: "inbound", Visibility: "public",
		ConversationURI: convURI, ContentText: "root", CreatedAt: base,
	}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 250; i++ {
		parent := rootURI
		if i > 1 && i%5 != 0 {
			parent = fmt.Sprintf("https://remote.test/notes/perf-%03d", i-1)
		}
		if err := s.CreateNote(ctx, &Note{
			ID: fmt.Sprintf("perf-%03d", i), URI: fmt.Sprintf("https://remote.test/notes/perf-%03d", i),
			ActorURI: "https://remote.test/users/bob", RecipientActorID: "perf_actor",
			Direction: "inbound", Visibility: "public", InReplyToURI: parent,
			ConversationURI: convURI, ContentText: fmt.Sprintf("msg %d", i),
			CreatedAt: base.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.ExecContext(ctx, `ANALYZE notes`); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	gotPub, err := s.ListThreadNotes(ctx, "https://remote.test/notes/perf-200", 50)
	pubElapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotPub) != 50 {
		t.Fatalf("ListThreadNotes perf thread len=%d, want 50", len(gotPub))
	}
	if pubElapsed > 500*time.Millisecond {
		t.Fatalf("ListThreadNotes on 251-note thread took %v (expected < 500ms, no JIT stall)", pubElapsed)
	}

	start = time.Now()
	gotAct, err := s.ListThreadNotesForActor(ctx, "perf_actor", "https://remote.test/notes/perf-200", 50)
	actElapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotAct) != 50 {
		t.Fatalf("ListThreadNotesForActor perf thread len=%d, want 50", len(gotAct))
	}
	if actElapsed > 500*time.Millisecond {
		t.Fatalf("ListThreadNotesForActor on 251-note thread took %v (expected < 500ms, no JIT stall)", actElapsed)
	}
}

func TestGetRemoteActorByDomainAndUserManyActorsOnSplitDomain(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	// Older target accounts on split-domain ap.split.test.
	for _, ra := range []*RemoteActor{
		{
			URI: "https://ap.split.test/users/alice", Handle: "@alice@split.test",
			Domain: "ap.split.test", InboxURI: "https://ap.split.test/inbox", FetchedAt: t0,
		},
		{
			URI: "https://ap.split.test/@bob_1", Handle: "@bob_1@split.test",
			Domain: "ap.split.test", InboxURI: "https://ap.split.test/inbox", FetchedAt: t0.Add(time.Second),
		},
		{
			URI: "https://ap.split.test/@bobX1", Handle: "@bobX1@split.test",
			Domain: "ap.split.test", InboxURI: "https://ap.split.test/inbox", FetchedAt: t0.Add(2 * time.Second),
		},
	} {
		if err := s.UpsertRemoteActor(ctx, ra); err != nil {
			t.Fatal(err)
		}
	}
	// 30 newer accounts on the same domain (exceeding the LIMIT 25 cap).
	for i := 1; i <= 30; i++ {
		u := fmt.Sprintf("newer%02d", i)
		if err := s.UpsertRemoteActor(ctx, &RemoteActor{
			URI:       "https://ap.split.test/users/" + u,
			Handle:    "@" + u + "@split.test",
			Domain:    "ap.split.test",
			InboxURI:  "https://ap.split.test/inbox",
			FetchedAt: t0.Add(time.Duration(i+10) * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Also insert a newer prefix-colliding account alice2 to verify Go exact-match filtering.
	if err := s.UpsertRemoteActor(ctx, &RemoteActor{
		URI: "https://ap.split.test/users/alice2", Handle: "@alice2@split.test",
		Domain: "ap.split.test", InboxURI: "https://ap.split.test/inbox", FetchedAt: t0.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}

	gotAlice, err := s.GetRemoteActorByDomainAndUser(ctx, "ap.split.test", "alice")
	if err != nil || gotAlice.URI != "https://ap.split.test/users/alice" {
		t.Fatalf("GetRemoteActorByDomainAndUser(ap.split.test, alice) = %+v, err=%v", gotAlice, err)
	}
	gotBob, err := s.GetRemoteActorByDomainAndUser(ctx, "ap.split.test", "bob_1")
	if err != nil || gotBob.URI != "https://ap.split.test/@bob_1" {
		t.Fatalf("GetRemoteActorByDomainAndUser(ap.split.test, bob_1) = %+v, err=%v", gotBob, err)
	}
}

func TestFindPrivateConversationNote(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "act_h2")

	base := time.Date(2026, 6, 11, 12, 0, 0, 0, time.UTC)
	privConv := "urn:h2-priv-dm"
	privOrphanConv := "urn:h2-priv-orphan"
	pubConv := "urn:h2-pub-with-priv-side"
	pubMissingRootConv := "urn:h2-pub-missing-root-with-priv-side"

	for _, n := range []*Note{
		// Private DM root + private reply.
		{ID: "h2-dm-root", URI: "https://r.test/h2/dm-root", ActorURI: "https://r.test/users/alice", RecipientActorID: "act_h2", Direction: "inbound", Visibility: "direct", ConversationURI: privConv, DirectlyAddressed: true, ContentText: "dm root", CreatedAt: base},
		{ID: "h2-dm-reply", URI: "https://r.test/h2/dm-reply", ActorURI: "https://r.test/users/bob", RecipientActorID: "act_h2", Direction: "inbound", Visibility: "direct", InReplyToURI: "https://r.test/h2/dm-root", ConversationURI: privConv, DirectlyAddressed: true, ContentText: "dm reply", CreatedAt: base.Add(time.Second)},

		// Missing private root + private reply whose parent is unstored.
		{ID: "h2-dm-orphan", URI: "https://r.test/h2/dm-orphan", ActorURI: "https://r.test/users/alice", RecipientActorID: "act_h2", Direction: "inbound", Visibility: "direct", InReplyToURI: "https://r.test/h2/unstored-root", ConversationURI: privOrphanConv, DirectlyAddressed: true, ContentText: "dm orphan", CreatedAt: base.Add(2 * time.Second)},

		// Public-rooted conversation with a private DM side-reply.
		{ID: "h2-pub-root", URI: "https://r.test/h2/pub-root", ActorURI: "https://r.test/users/alice", RecipientActorID: "act_h2", Direction: "inbound", Visibility: "public", ConversationURI: pubConv, ContentText: "pub root", CreatedAt: base.Add(3 * time.Second)},
		{ID: "h2-pub-priv-side", URI: "https://r.test/h2/pub-priv-side", ActorURI: "https://r.test/users/bob", RecipientActorID: "act_h2", Direction: "inbound", Visibility: "direct", InReplyToURI: "https://r.test/h2/pub-root", ConversationURI: pubConv, DirectlyAddressed: true, ContentText: "priv side", CreatedAt: base.Add(4 * time.Second)},

		// Missing public root + stored public reply + private DM side-reply to the public reply.
		{ID: "h2-pub-child", URI: "https://r.test/h2/pub-child", ActorURI: "https://r.test/users/alice", RecipientActorID: "act_h2", Direction: "inbound", Visibility: "public", InReplyToURI: "https://r.test/h2/missing-pub-root", ConversationURI: pubMissingRootConv, ContentText: "pub child", CreatedAt: base.Add(5 * time.Second)},
		{ID: "h2-pub-child-priv", URI: "https://r.test/h2/pub-child-priv", ActorURI: "https://r.test/users/bob", RecipientActorID: "act_h2", Direction: "inbound", Visibility: "direct", InReplyToURI: "https://r.test/h2/pub-child", ConversationURI: pubMissingRootConv, DirectlyAddressed: true, ContentText: "priv side of pub child", CreatedAt: base.Add(6 * time.Second)},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	gotRoot, err := s.FindPrivateConversationNote(ctx, privConv)
	if err != nil || gotRoot.ID != "h2-dm-root" {
		t.Fatalf("FindPrivateConversationNote(privConv) = %+v, err=%v; want h2-dm-root", gotRoot, err)
	}
	gotOrphan, err := s.FindPrivateConversationNote(ctx, privOrphanConv)
	if err != nil || gotOrphan.ID != "h2-dm-orphan" {
		t.Fatalf("FindPrivateConversationNote(privOrphanConv) = %+v, err=%v; want h2-dm-orphan", gotOrphan, err)
	}
	if _, err := s.FindPrivateConversationNote(ctx, pubConv); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindPrivateConversationNote(pubConv) err=%v, want ErrNotFound", err)
	}
	if _, err := s.FindPrivateConversationNote(ctx, pubMissingRootConv); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindPrivateConversationNote(pubMissingRootConv) err=%v, want ErrNotFound", err)
	}
	if _, err := s.FindPrivateConversationNote(ctx, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindPrivateConversationNote(empty) err=%v, want ErrNotFound", err)
	}
	if _, err := s.FindPrivateConversationNote(ctx, "urn:does-not-exist"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindPrivateConversationNote(unknown) err=%v, want ErrNotFound", err)
	}
}

func TestH1GroupDMSubReplyAndMultiHopPrivateSideChain(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "act_a")
	seedActor(t, s, "act_b")
	seedActor(t, s, "act_c")

	base := time.Date(2026, 6, 12, 12, 0, 0, 0, time.UTC)

	// Part 1: Group DM root D0 delivered to act_a and act_b under opaque conversation C.
	// Later act_a and remote alice exchange 1:1 sub-replies D1 -> D2 omitting act_b,
	// and D3 re-adds act_b. act_b MUST NOT be locked out of C or lose D0 via conv_seeds.
	groupConv := "tag:remote.test,2026-06-12:group-dm-1"
	d0URI := "https://remote.test/notes/gdm-0"
	d1URI := "https://local.test/users/act_a/notes/gdm-1"
	d2URI := "https://remote.test/notes/gdm-2"
	d3URI := "https://remote.test/notes/gdm-3"

	for _, n := range []*Note{
		{ID: "gdm-0-a", URI: d0URI, ActorURI: "https://remote.test/users/alice", RecipientActorID: "act_a", Direction: "inbound", Visibility: "direct", ConversationURI: groupConv, DirectlyAddressed: true, ContentText: "hello a & b", CreatedAt: base},
		{ID: "gdm-0-b", URI: d0URI, ActorURI: "https://remote.test/users/alice", RecipientActorID: "act_b", Direction: "inbound", Visibility: "direct", ConversationURI: groupConv, DirectlyAddressed: true, ContentText: "hello a & b", CreatedAt: base},
		// 1:1 sub-reply D1 -> D2 omitting act_b.
		{ID: "gdm-1-a", URI: d1URI, ActorURI: "https://local.test/users/act_a", LocalActorID: "act_a", Direction: "outbound", Visibility: "direct", InReplyToURI: d0URI, ConversationURI: groupConv, DirectlyAddressed: true, ContentText: "1:1 side to alice", CreatedAt: base.Add(time.Second)},
		{ID: "gdm-2-a", URI: d2URI, ActorURI: "https://remote.test/users/alice", RecipientActorID: "act_a", Direction: "inbound", Visibility: "direct", InReplyToURI: d1URI, ConversationURI: groupConv, DirectlyAddressed: true, ContentText: "1:1 reply back to a", CreatedAt: base.Add(2 * time.Second)},
		// D3 replies to D2 and re-adds act_b.
		{ID: "gdm-3-a", URI: d3URI, ActorURI: "https://remote.test/users/alice", RecipientActorID: "act_a", Direction: "inbound", Visibility: "direct", InReplyToURI: d2URI, ConversationURI: groupConv, DirectlyAddressed: true, ContentText: "looping b back in", CreatedAt: base.Add(3 * time.Second)},
		{ID: "gdm-3-b", URI: d3URI, ActorURI: "https://remote.test/users/alice", RecipientActorID: "act_b", Direction: "inbound", Visibility: "direct", InReplyToURI: d2URI, ConversationURI: groupConv, DirectlyAddressed: true, ContentText: "looping b back in", CreatedAt: base.Add(3 * time.Second)},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	bByConv, err := s.ListThreadNotesForActor(ctx, "act_b", groupConv, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(bByConv) != 2 || bByConv[0].URI != d0URI || bByConv[1].URI != d3URI {
		t.Fatalf("ListThreadNotesForActor(act_b, groupConv) = %+v, want [D0, D3]", bByConv)
	}
	bByD3, err := s.ListThreadNotesForActor(ctx, "act_b", d3URI, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(bByD3) != 2 || bByD3[0].URI != d0URI || bByD3[1].URI != d3URI {
		t.Fatalf("ListThreadNotesForActor(act_b, d3URI) = %+v, want [D0, D3]", bByD3)
	}
	// Uninvolved act_c and public viewer must still see nothing.
	if cGot, err := s.ListThreadNotesForActor(ctx, "act_c", groupConv, 50); err != nil || len(cGot) != 0 {
		t.Fatalf("ListThreadNotesForActor(act_c, groupConv) leaked: len=%d err=%v", len(cGot), err)
	}
	if pubGot, err := s.ListThreadNotes(ctx, groupConv, 50); err != nil || len(pubGot) != 0 {
		t.Fatalf("ListThreadNotes(groupConv) leaked: len=%d err=%v", len(pubGot), err)
	}

	// Part 2: 2+ hop private DM chain (P1_pub -> R1_dm -> R2_dm -> R3_dm) on a missing-root
	// opaque public thread C (with sibling P2_pub) MUST NOT black-hole ListThreadNotes or FindPrivateConversationNote.
	missingRootPubConv := "tag:mastodon.example,2026-06-12:objectId=9001:objectType=Conversation"
	unstoredPubRoot := "https://remote.test/notes/missing-pub-root-9001"
	p1PubURI := "https://remote.test/notes/p1-pub-9001"
	p2PubURI := "https://remote.test/notes/p2-pub-9001"
	r1DMURI := "https://remote.test/notes/r1-dm-9001"
	r2DMURI := "https://local.test/users/act_a/notes/r2-dm-9001"
	r3DMURI := "https://remote.test/notes/r3-dm-9001"

	for _, n := range []*Note{
		{ID: "mr-p1", URI: p1PubURI, ActorURI: "https://remote.test/users/alice", RecipientActorID: "act_a", Direction: "inbound", Visibility: "public", InReplyToURI: unstoredPubRoot, ConversationURI: missingRootPubConv, ContentText: "p1 pub", CreatedAt: base.Add(10 * time.Second)},
		{ID: "mr-p2", URI: p2PubURI, ActorURI: "https://remote.test/users/bob", RecipientActorID: "act_a", Direction: "inbound", Visibility: "public", InReplyToURI: unstoredPubRoot, ConversationURI: missingRootPubConv, ContentText: "p2 pub", CreatedAt: base.Add(11 * time.Second)},
		{ID: "mr-r1", URI: r1DMURI, ActorURI: "https://remote.test/users/carol", RecipientActorID: "act_a", Direction: "inbound", Visibility: "direct", InReplyToURI: p1PubURI, ConversationURI: missingRootPubConv, DirectlyAddressed: true, ContentText: "r1 dm", CreatedAt: base.Add(12 * time.Second)},
		{ID: "mr-r2", URI: r2DMURI, ActorURI: "https://local.test/users/act_a", LocalActorID: "act_a", Direction: "outbound", Visibility: "direct", InReplyToURI: r1DMURI, ConversationURI: missingRootPubConv, DirectlyAddressed: true, ContentText: "r2 dm", CreatedAt: base.Add(13 * time.Second)},
		{ID: "mr-r3", URI: r3DMURI, ActorURI: "https://remote.test/users/carol", RecipientActorID: "act_a", Direction: "inbound", Visibility: "direct", InReplyToURI: r2DMURI, ConversationURI: missingRootPubConv, DirectlyAddressed: true, ContentText: "r3 dm", CreatedAt: base.Add(14 * time.Second)},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	pubThread, err := s.ListThreadNotes(ctx, missingRootPubConv, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(pubThread) != 2 || pubThread[0].URI != p1PubURI || pubThread[1].URI != p2PubURI {
		t.Fatalf("ListThreadNotes(missingRootPubConv) black-holed by 3-hop private side-chain: got %+v", pubThread)
	}
	for _, n := range pubThread {
		if n.ConversationURI != missingRootPubConv {
			t.Fatalf("ListThreadNotes masked public ConversationURI on %s: got %q, want %q", n.URI, n.ConversationURI, missingRootPubConv)
		}
	}
	bPubThread, err := s.ListThreadNotesForActor(ctx, "act_b", p1PubURI, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(bPubThread) != 2 || bPubThread[0].URI != p1PubURI || bPubThread[1].URI != p2PubURI {
		t.Fatalf("ListThreadNotesForActor(act_b, p1PubURI) dropped sibling P2_pub: got %+v", bPubThread)
	}
	if _, err := s.FindPrivateConversationNote(ctx, missingRootPubConv); !errors.Is(err, ErrNotFound) {
		t.Fatalf("FindPrivateConversationNote(missingRootPubConv) err=%v, want ErrNotFound", err)
	}

	// Conversely, a 2-hop orphan private-rooted chain (unstored_dm_root -> priv0 -> priv1 -> pub_branch)
	// MUST still be classified as privately rooted.
	orphanPrivConv := "urn:h1-orphan-2hop-priv"
	priv0URI := "https://remote.test/notes/orphan-priv-0"
	priv1URI := "https://remote.test/notes/orphan-priv-1"
	pubBranchURI := "https://remote.test/notes/orphan-pub-branch"
	for _, n := range []*Note{
		{ID: "op2-0", URI: priv0URI, ActorURI: "https://remote.test/users/carol", RecipientActorID: "act_a", Direction: "inbound", Visibility: "direct", InReplyToURI: "https://remote.test/notes/unstored-dm-0", ConversationURI: orphanPrivConv, DirectlyAddressed: true, ContentText: "priv 0", CreatedAt: base.Add(20 * time.Second)},
		{ID: "op2-1", URI: priv1URI, ActorURI: "https://local.test/users/act_a", LocalActorID: "act_a", Direction: "outbound", Visibility: "direct", InReplyToURI: priv0URI, ConversationURI: orphanPrivConv, DirectlyAddressed: true, ContentText: "priv 1", CreatedAt: base.Add(21 * time.Second)},
		{ID: "op2-pub", URI: pubBranchURI, ActorURI: "https://remote.test/users/carol", RecipientActorID: "act_a", Direction: "inbound", Visibility: "public", InReplyToURI: priv1URI, ConversationURI: orphanPrivConv, ContentText: "pub branch", CreatedAt: base.Add(22 * time.Second)},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	if leaked, err := s.ListThreadNotes(ctx, orphanPrivConv, 50); err != nil || len(leaked) != 0 {
		t.Fatalf("ListThreadNotes(orphanPrivConv) leaked: len=%d err=%v", len(leaked), err)
	}
	if leaked, err := s.ListThreadNotesForActor(ctx, "act_b", orphanPrivConv, 50); err != nil || len(leaked) != 0 {
		t.Fatalf("ListThreadNotesForActor(act_b, orphanPrivConv) leaked: len=%d err=%v", len(leaked), err)
	}
	if gotPriv, err := s.FindPrivateConversationNote(ctx, orphanPrivConv); err != nil || gotPriv.URI != priv0URI {
		t.Fatalf("FindPrivateConversationNote(orphanPrivConv) = %+v, err=%v; want %s", gotPriv, err, priv0URI)
	}
}

func TestInspectPrivateConversation(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "alice")
	seedActor(t, s, "eve")

	// Empty convURI returns zeroed inspection cleanly.
	emptyInsp, err := s.InspectPrivateConversation(ctx, "   ", "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	if emptyInsp.IsPrivatelyRooted || emptyInsp.UnauthorizedToActor || emptyInsp.HasDirectNote || len(emptyInsp.ActorPrivateNotes) != 0 {
		t.Fatalf("unexpected empty inspection: %+v", emptyInsp)
	}

	base := time.Date(2026, 6, 13, 12, 0, 0, 0, time.UTC)

	// 1. Multi-turn DM participant addition (dm-1 between bob & alice; dm-2 adds @carol@bob.example)
	//    + cross-recipient 1:1 DM collision when bob sends a separate DM to eve reusing convC.
	convC := "https://bob.example/contexts/dm-conv-1"
	dm1URI := "https://bob.example/notes/dm-1"
	dm2URI := "https://local.test/users/alice/notes/dm-2"
	for _, n := range []*Note{
		{
			ID: "insp-dm-1", URI: dm1URI, ActorURI: "https://bob.example/users/bob",
			RecipientActorID: "alice", Direction: "inbound", Visibility: "direct",
			ConversationURI: convC, DirectlyAddressed: true,
			Mentions: []string{"@alice@local.test"}, ContentText: "hi alice", CreatedAt: base,
		},
		{
			ID: "insp-dm-2", URI: dm2URI, ActorURI: "https://local.test/users/alice",
			LocalActorID: "alice", Direction: "outbound", Visibility: "direct",
			InReplyToURI: dm1URI, ConversationURI: convC, DirectlyAddressed: true,
			Mentions: []string{"@bob@bob.example", "@carol@bob.example"}, ContentText: "adding carol", CreatedAt: base.Add(time.Second),
		},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	// Inspecting for alice returns IsPrivatelyRooted=true, UnauthorizedToActor=false, HasDirectNote=true,
	// and both dm-2 (with carol in Mentions) and dm-1 ordered newest-first.
	aliceInsp, err := s.InspectPrivateConversation(ctx, convC, "alice", "https://bob.example/notes/dm-3")
	if err != nil {
		t.Fatal(err)
	}
	if !aliceInsp.IsPrivatelyRooted || aliceInsp.UnauthorizedToActor || !aliceInsp.HasDirectNote {
		t.Fatalf("unexpected aliceInsp flags: %+v", aliceInsp)
	}
	if len(aliceInsp.ActorPrivateNotes) != 2 || aliceInsp.ActorPrivateNotes[0].URI != dm2URI || aliceInsp.ActorPrivateNotes[1].URI != dm1URI {
		t.Fatalf("unexpected aliceInsp ActorPrivateNotes: %+v", aliceInsp.ActorPrivateNotes)
	}

	// Cross-recipient collision: inspecting convC for eve detects IsPrivatelyRooted=true and UnauthorizedToActor=true.
	eveInsp, err := s.InspectPrivateConversation(ctx, convC, "eve", "https://bob.example/notes/dm-eve")
	if err != nil {
		t.Fatal(err)
	}
	if !eveInsp.IsPrivatelyRooted || !eveInsp.UnauthorizedToActor || !eveInsp.HasDirectNote || len(eveInsp.ActorPrivateNotes) != 0 {
		t.Fatalf("unexpected eveInsp on cross-recipient collision: %+v", eveInsp)
	}

	// Multi-recipient single inbound Create exclusion: after storing alice's copy of a brand-new group DM,
	// inspecting with excludeNoteURI = newGroupURI for second recipient eve sees no prior private root.
	newGroupConv := "https://bob.example/contexts/new-group-dm"
	newGroupURI := "https://bob.example/notes/new-group-1"
	if err := s.CreateNote(ctx, &Note{
		ID: "insp-new-grp-alice", URI: newGroupURI, ActorURI: "https://bob.example/users/bob",
		RecipientActorID: "alice", Direction: "inbound", Visibility: "direct",
		ConversationURI: newGroupConv, DirectlyAddressed: true, ContentText: "group hi", CreatedAt: base.Add(5 * time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	inFlightInsp, err := s.InspectPrivateConversation(ctx, newGroupConv, "eve", newGroupURI)
	if err != nil {
		t.Fatal(err)
	}
	if inFlightInsp.IsPrivatelyRooted || inFlightInsp.UnauthorizedToActor || inFlightInsp.HasDirectNote || len(inFlightInsp.ActorPrivateNotes) != 0 {
		t.Fatalf("expected excludeNoteURI to exclude in-flight first-recipient copy, got %+v", inFlightInsp)
	}

	// 2. Public thread (missing-root + 2-hop private side-reply for alice):
	//    IsPrivatelyRooted=false, UnauthorizedToActor=false, HasDirectNote=true,
	//    ActorPrivateNotes populated for alice and empty for eve.
	pubConv := "tag:mastodon.example,2026-06-13:pub-conv"
	pubChild := "https://bob.example/notes/pub-child"
	sideDM1 := "https://bob.example/notes/pub-side-dm-1"
	sideDM2 := "https://local.test/users/alice/notes/pub-side-dm-2"
	for _, n := range []*Note{
		{ID: "insp-pub-1", URI: pubChild, ActorURI: "https://bob.example/users/bob", RecipientActorID: "alice", Direction: "inbound", Visibility: "public", InReplyToURI: "https://bob.example/notes/missing-root", ConversationURI: pubConv, ContentText: "pub", CreatedAt: base.Add(10 * time.Second)},
		{ID: "insp-side-1", URI: sideDM1, ActorURI: "https://bob.example/users/bob", RecipientActorID: "alice", Direction: "inbound", Visibility: "direct", InReplyToURI: pubChild, ConversationURI: pubConv, DirectlyAddressed: true, ContentText: "side 1", CreatedAt: base.Add(11 * time.Second)},
		{ID: "insp-side-2", URI: sideDM2, ActorURI: "https://local.test/users/alice", LocalActorID: "alice", Direction: "outbound", Visibility: "direct", InReplyToURI: sideDM1, ConversationURI: pubConv, DirectlyAddressed: true, ContentText: "side 2", CreatedAt: base.Add(12 * time.Second)},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}
	pubAliceInsp, err := s.InspectPrivateConversation(ctx, pubConv, "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	if pubAliceInsp.IsPrivatelyRooted || pubAliceInsp.UnauthorizedToActor || !pubAliceInsp.HasDirectNote || len(pubAliceInsp.ActorPrivateNotes) != 2 {
		t.Fatalf("unexpected pubAliceInsp: %+v", pubAliceInsp)
	}
	pubEveInsp, err := s.InspectPrivateConversation(ctx, pubConv, "eve", "")
	if err != nil {
		t.Fatal(err)
	}
	if pubEveInsp.IsPrivatelyRooted || pubEveInsp.UnauthorizedToActor || !pubEveInsp.HasDirectNote || len(pubEveInsp.ActorPrivateNotes) != 0 {
		t.Fatalf("unexpected pubEveInsp: %+v", pubEveInsp)
	}
	pubAnonInsp, err := s.InspectPrivateConversation(ctx, pubConv, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if pubAnonInsp.IsPrivatelyRooted || pubAnonInsp.UnauthorizedToActor || !pubAnonInsp.HasDirectNote || len(pubAnonInsp.ActorPrivateNotes) != 0 {
		t.Fatalf("unexpected pubAnonInsp: %+v", pubAnonInsp)
	}
}

func TestDomainPolicyIDNPunycodeCanonicalization(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}

	dp := &DomainPolicy{
		Domain: "bücher.example.",
		Action: "block",
		Reason: "idn block test",
	}
	if err := s.UpsertDomainPolicy(ctx, dp); err != nil {
		t.Fatal(err)
	}
	if dp.Domain != "xn--bcher-kva.example" {
		t.Fatalf("UpsertDomainPolicy normalized Domain = %q, want %q", dp.Domain, "xn--bcher-kva.example")
	}

	for _, lookup := range []string{
		"xn--bcher-kva.example",
		"XN--BCHER-KVA.EXAMPLE.",
		"bücher.example",
		"BÜCHER.EXAMPLE.:8443",
		"sub.bücher.example",
		"sub.xn--bcher-kva.example",
	} {
		got, err := s.GetDomainPolicy(ctx, lookup)
		if err != nil {
			t.Fatalf("GetDomainPolicy(%q) err=%v", lookup, err)
		}
		if got.Domain != "xn--bcher-kva.example" || got.Action != "block" {
			t.Fatalf("GetDomainPolicy(%q) = %+v, want xn--bcher-kva.example/block", lookup, got)
		}
	}

	// Updating via punycode updates the same row in place (no duplicate row).
	if err := s.UpsertDomainPolicy(ctx, &DomainPolicy{
		Domain: "XN--BCHER-KVA.EXAMPLE",
		Action: "silence",
		Reason: "downgraded",
	}); err != nil {
		t.Fatal(err)
	}
	all, err := s.ListDomainPolicies(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 1 || all[0].Action != "silence" {
		t.Fatalf("ListDomainPolicies = %+v, want 1 silenced row", all)
	}
	if err := s.DeleteDomainPolicy(ctx, "Bücher.Example."); err != nil {
		t.Fatalf("DeleteDomainPolicy Unicode failed: %v", err)
	}
	if _, err := s.GetDomainPolicy(ctx, "xn--bcher-kva.example"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestUpdateNoteAttachmentsSyncsLocalDeliveryCopies(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "author")
	seedActor(t, s, "recip1")
	seedActor(t, s, "recip2")

	now := time.Date(2026, 6, 14, 12, 0, 0, 0, time.UTC)
	sharedURI := "https://local.test/users/author/notes/with-media"
	otherURI := "https://local.test/users/author/notes/other"

	for _, n := range []*Note{
		{ID: "att-out", URI: sharedURI, ActorURI: "https://local.test/users/author", LocalActorID: "author", Direction: "outbound", Visibility: "public", ContentText: "photo post", CreatedAt: now},
		{ID: "att-loc-1", URI: sharedURI, ActorURI: "https://local.test/users/author", LocalActorID: "author", RecipientActorID: "recip1", Direction: "local", Visibility: "public", ContentText: "photo post", CreatedAt: now},
		{ID: "att-loc-2", URI: sharedURI, ActorURI: "https://local.test/users/author", LocalActorID: "author", RecipientActorID: "recip2", Direction: "local", Visibility: "public", ContentText: "photo post", CreatedAt: now},
		{ID: "att-other", URI: otherURI, ActorURI: "https://local.test/users/author", LocalActorID: "author", Direction: "outbound", Visibility: "public", ContentText: "unrelated", CreatedAt: now.Add(time.Second)},
	} {
		if err := s.CreateNote(ctx, n); err != nil {
			t.Fatal(err)
		}
	}

	atts := []NoteAttachment{
		{ID: "m1", URL: "https://local.test/media/attachments/m1", MediaType: "image/png", AltText: "first"},
		{ID: "m2", URL: "https://local.test/media/attachments/m2", MediaType: "image/jpeg", AltText: "second"},
	}
	if err := s.UpdateNoteAttachments(ctx, "att-out", atts); err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"att-out", "att-loc-1", "att-loc-2"} {
		got, err := s.GetNoteByID(ctx, id)
		if err != nil {
			t.Fatalf("GetNoteByID(%s): %v", id, err)
		}
		if len(got.Attachments) != 2 || got.Attachments[0].ID != "m1" || got.Attachments[1].ID != "m2" {
			t.Fatalf("note %s attachments = %+v, want [m1, m2]", id, got.Attachments)
		}
	}
	unrelated, err := s.GetNoteByID(ctx, "att-other")
	if err != nil {
		t.Fatal(err)
	}
	if len(unrelated.Attachments) != 0 {
		t.Fatalf("unrelated note attachments modified: %+v", unrelated.Attachments)
	}
}

func TestListThreadNotesDeepLinearChainNoCTEAmplification(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	seedActor(t, s, "deep_actor")

	base := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	convURI := "https://remote.test/contexts/deep-linear-600"
	const chainLen = 600
	prevURI := ""
	for i := 0; i < chainLen; i++ {
		u := fmt.Sprintf("https://remote.test/notes/deep-%04d", i)
		if err := s.CreateNote(ctx, &Note{
			ID: fmt.Sprintf("deep-%04d", i), URI: u,
			ActorURI: "https://remote.test/users/alice", RecipientActorID: "deep_actor",
			Direction: "inbound", Visibility: "public",
			InReplyToURI: prevURI, ConversationURI: convURI,
			ContentText: fmt.Sprintf("turn %d", i),
			CreatedAt:   base.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
		prevURI = u
	}
	// Extra tail note without conversation_uri to verify thread_uris recursive arm still walks non-conv_seeds children.
	tailNoConvURI := "https://remote.test/notes/deep-tail-noconv"
	if err := s.CreateNote(ctx, &Note{
		ID: "deep-tail-noconv", URI: tailNoConvURI,
		ActorURI: "https://remote.test/users/bob", RecipientActorID: "deep_actor",
		Direction: "inbound", Visibility: "public",
		InReplyToURI: prevURI, ConversationURI: "",
		ContentText: "tail without conv", CreatedAt: base.Add(chainLen * time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `ANALYZE notes`); err != nil {
		t.Fatal(err)
	}

	targetURI := "https://remote.test/notes/deep-0595"
	start := time.Now()
	gotPub, err := s.ListThreadNotes(ctx, targetURI, 50)
	pubElapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotPub) != 50 {
		t.Fatalf("ListThreadNotes deep chain len=%d, want 50", len(gotPub))
	}
	if gotPub[len(gotPub)-1].URI != tailNoConvURI {
		t.Fatalf("expected non-conv_seeds tail %s at end of window, got %s", tailNoConvURI, gotPub[len(gotPub)-1].URI)
	}
	if pubElapsed > 500*time.Millisecond {
		t.Fatalf("ListThreadNotes on 601-note deep linear chain took %v (expected < 500ms)", pubElapsed)
	}

	start = time.Now()
	gotAct, err := s.ListThreadNotesForActor(ctx, "deep_actor", targetURI, 50)
	actElapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotAct) != 50 || gotAct[len(gotAct)-1].URI != tailNoConvURI {
		t.Fatalf("ListThreadNotesForActor deep chain unexpected len=%d last=%v", len(gotAct), gotAct)
	}
	if actElapsed > 500*time.Millisecond {
		t.Fatalf("ListThreadNotesForActor on 601-note deep linear chain took %v (expected < 500ms)", actElapsed)
	}

	// Verify directly in SQL that the outer NOT EXISTS (conv_seeds) anti-join produces exactly 601 CTE rows (not ~30,000+).
	var cteRows int
	if err := s.db.QueryRowContext(ctx, `WITH RECURSIVE
		conv_seeds AS (
			SELECT DISTINCT n.uri FROM notes n WHERE n.conversation_uri = $1
		),
		thread_uris(uri, depth, visited) AS (
			SELECT cs.uri, 0, ARRAY[cs.uri] FROM conv_seeds cs
			UNION ALL
			SELECT c.uri, t.depth + 1, t.visited || c.uri
			FROM thread_uris t
			CROSS JOIN LATERAL (
				SELECT DISTINCT n.uri FROM notes n WHERE n.in_reply_to_uri = t.uri
			) c
			WHERE t.depth < 50
			  AND NOT (c.uri = ANY(t.visited))
			  AND NOT EXISTS (SELECT 1 FROM conv_seeds cs WHERE cs.uri = c.uri)
		)
		SELECT COUNT(*) FROM thread_uris`, convURI).Scan(&cteRows); err != nil {
		t.Fatal(err)
	}
	if cteRows != chainLen+1 {
		t.Fatalf("thread_uris CTE emitted %d rows on 601-note linear chain, want %d (no 50x amplification)", cteRows, chainLen+1)
	}
}

func TestGetRemoteActorByDomainAndUserAnchoredPathNoPrefixEviction(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 6, 16, 12, 0, 0, 0, time.UTC)
	// Older target accounts with empty/split handles so lookup relies on anchored URI path matching.
	for _, ra := range []*RemoteActor{
		{
			URI: "https://ap.botfarm.test/users/bot", Handle: "",
			Domain: "ap.botfarm.test", InboxURI: "https://ap.botfarm.test/inbox", IsBot: true, FetchedAt: t0,
		},
		{
			URI: "https://ap.botfarm.test/@ai/?ref=profile#actor", Handle: "",
			Domain: "ap.botfarm.test", InboxURI: "https://ap.botfarm.test/inbox", IsBot: true, FetchedAt: t0.Add(time.Second),
		},
	} {
		if err := s.UpsertRemoteActor(ctx, ra); err != nil {
			t.Fatal(err)
		}
	}
	// 30 newer /users/bot01..bot30 and /@ai01..ai30 actors on the same split domain.
	for i := 1; i <= 30; i++ {
		if err := s.UpsertRemoteActor(ctx, &RemoteActor{
			URI:       fmt.Sprintf("https://ap.botfarm.test/users/bot%02d", i),
			Handle:    fmt.Sprintf("@bot%02d@botfarm.test", i),
			Domain:    "ap.botfarm.test",
			InboxURI:  "https://ap.botfarm.test/inbox",
			FetchedAt: t0.Add(time.Duration(i+10) * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.UpsertRemoteActor(ctx, &RemoteActor{
			URI:       fmt.Sprintf("https://ap.botfarm.test/@ai%02d", i),
			Handle:    fmt.Sprintf("@ai%02d@botfarm.test", i),
			Domain:    "ap.botfarm.test",
			InboxURI:  "https://ap.botfarm.test/inbox",
			FetchedAt: t0.Add(time.Duration(i+50) * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
	}

	gotBot, err := s.GetRemoteActorByDomainAndUser(ctx, "ap.botfarm.test", "bot")
	if err != nil || gotBot.URI != "https://ap.botfarm.test/users/bot" {
		t.Fatalf("GetRemoteActorByDomainAndUser(ap.botfarm.test, bot) = %+v, err=%v", gotBot, err)
	}
	gotAI, err := s.GetRemoteActorByDomainAndUser(ctx, "ap.botfarm.test", "@ai")
	if err != nil || gotAI.URI != "https://ap.botfarm.test/@ai/?ref=profile#actor" {
		t.Fatalf("GetRemoteActorByDomainAndUser(ap.botfarm.test, @ai) = %+v, err=%v", gotAI, err)
	}
}
