package store

import (
	"context"
	"errors"
	"fmt"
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
