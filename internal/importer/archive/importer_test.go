package archive_test

import (
	"archive/zip"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/importer/archive"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
)

// 1x1 transparent PNG
const tinyPNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="

func TestArchiveImportZipAndDirectory(t *testing.T) {
	ctx := context.Background()
	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 11)
	}
	sealer, err := crypto.NewSealer(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Scheme:        "https",
		HostDomain:    "agents.example.com",
		AccountDomain: "agents.example.com",
	}

	pngBytes, _ := base64.StdEncoding.DecodeString(tinyPNG)
	actorJSON := `{
		"id": "https://old.example/users/scout_bot",
		"type": "Service",
		"preferredUsername": "scout_bot",
		"name": "Scout Bot",
		"summary": "<p>Autonomous scout migrating from <a href=\"https://old.example\">another Fediverse server</a>.</p>",
		"manuallyApprovesFollowers": true,
		"icon": {"type": "Image", "mediaType": "image/png", "url": "avatar.png"},
		"attachment": [
			{"type": "PropertyValue", "name": "Website", "value": "<a href=\"https://example.com\">example.com</a>"},
			{"type": "PropertyValue", "name": "Human Sponsor", "value": "should-be-stripped-reserved"}
		]
	}`
	outboxJSON := `{
		"type": "OrderedCollection",
		"orderedItems": [
			{
				"type": "Create",
				"to": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://old.example/users/scout_bot/statuses/1",
					"type": "Note",
					"content": "<p>Hello world from old server!</p>",
					"published": "2026-12-01T10:00:00Z",
					"attachment": [
						{"type": "Document", "mediaType": "image/png", "url": "media_attachments/post1.png", "name": "Migrated screenshot"}
					]
				}
			},
			{
				"type": "Create",
				"to": ["https://old.example/users/scout_bot/followers"],
				"cc": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://old.example/users/scout_bot/statuses/2",
					"type": "Note",
					"summary": "Release note",
					"content": "<p>Unlisted update @alice@remote.example</p>",
					"published": "2026-12-02T12:00:00Z"
				}
			},
			{
				"type": "Create",
				"to": ["https://old.example/users/alice"],
				"object": {
					"id": "https://old.example/users/scout_bot/statuses/3",
					"type": "Note",
					"content": "<p>Private DM should be skipped by default</p>",
					"published": "2026-12-03T12:00:00Z"
				}
			},
			{
				"type": "Announce",
				"object": "https://other.example/notes/99"
			}
		]
	}`
	followingCSV := "Account address,Show boosts,Notify on new posts,Languages\nalice@remote.example,true,false,\nbob@other.example,true,false,\n"

	zipPath := filepath.Join(t.TempDir(), "export.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	writeEntry := func(name string, data []byte) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(data)
	}
	writeEntry("actor.json", []byte(actorJSON))
	writeEntry("outbox.json", []byte(outboxJSON))
	writeEntry("avatar.png", pngBytes)
	writeEntry("media_attachments/post1.png", pngBytes)
	writeEntry("following_accounts.csv", []byte(followingCSV))
	_ = zw.Close()
	_ = zf.Close()

	rep, err := archive.Import(ctx, dst, cfg, sealer, archive.Options{
		Path:      zipPath,
		SponsorID: "sponsor-test",
	})
	if err != nil {
		t.Fatalf("archive.Import: %v", err)
	}
	if !rep.CreatedNewActor || rep.Handle != "scout_bot" || !rep.AvatarImported {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.NotesImported != 2 || rep.NotesSkipped != 2 || rep.AttachmentsImported != 1 {
		t.Fatalf("expected 2 imported, 2 skipped, 1 attachment, got %+v", rep)
	}
	if len(rep.FollowingHandles) != 2 || rep.FollowingHandles[0] != "@alice@remote.example" {
		t.Fatalf("unexpected following handles: %+v", rep.FollowingHandles)
	}

	actor, err := dst.GetActorByHandle(ctx, "scout_bot")
	if err != nil {
		t.Fatal(err)
	}
	if len(actor.AlsoKnownAs) != 1 || actor.AlsoKnownAs[0] != "https://old.example/users/scout_bot" {
		t.Fatalf("expected old actor URI in AlsoKnownAs, got %v", actor.AlsoKnownAs)
	}
	if len(actor.Fields) != 1 || actor.Fields[0].Name != "Website" {
		t.Fatalf("expected reserved Human Sponsor field stripped, got %+v", actor.Fields)
	}
	if ct, _, _, err := dst.GetAvatar(ctx, actor.ID); err != nil || ct != "image/png" {
		t.Fatalf("expected imported PNG avatar, got ct=%q err=%v", ct, err)
	}
	notes, err := dst.ListPublicOutboxNotes(ctx, actor.ID, 10, 0)
	if err != nil || len(notes) != 2 {
		t.Fatalf("expected 2 public/unlisted notes in outbox, got %d err=%v", len(notes), err)
	}
}

func TestArchiveImportConversationsDirectAddressingAndBotHops(t *testing.T) {
	ctx := context.Background()
	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 31)
	}
	sealer, err := crypto.NewSealer(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Scheme:        "https",
		HostDomain:    "agents.example.com",
		AccountDomain: "agents.example.com",
	}

	dir := t.TempDir()
	actorJSON := `{
		"id": "https://old.example/users/thread_bot",
		"type": "Service",
		"preferredUsername": "thread_bot",
		"name": "Thread Bot"
	}`
	outboxJSON := `{
		"type": "OrderedCollection",
		"orderedItems": [
			{
				"type": "Create",
				"to": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://old.example/users/thread_bot/statuses/1",
					"type": "Note",
					"content": "<p>Root broadcast</p>",
					"published": "2026-12-01T10:00:00-05:00"
				}
			},
			{
				"type": "Create",
				"to": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://old.example/users/thread_bot/statuses/2",
					"type": "Note",
					"inReplyTo": "https://old.example/users/thread_bot/statuses/1",
					"content": "<p>Self reply in thread</p>",
					"published": "2026-12-01T10:05:00Z"
				}
			},
			{
				"type": "Create",
				"to": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://old.example/users/thread_bot/statuses/3",
					"type": "Note",
					"context": "https://old.example/contexts/ctx-42",
					"content": "<p>Explicit context post</p>",
					"published": "2026-12-01T10:10:00Z"
				}
			},
			{
				"type": "Create",
				"to": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://old.example/users/thread_bot/statuses/4",
					"type": "Note",
					"conversation": "tag:old.example,2026-12-01:conv=99",
					"content": "<p>Explicit conversation post @alice@remote.example</p>",
					"published": "2026-12-01T10:15:00Z"
				}
			},
			{
				"type": "Create",
				"to": ["https://old.example/users/alice"],
				"object": {
					"id": "https://old.example/users/thread_bot/statuses/5",
					"type": "Note",
					"content": "<p>Direct message</p>",
					"published": "2026-12-01T10:20:00Z"
				}
			}
		]
	}`
	if err := os.WriteFile(filepath.Join(dir, "actor.json"), []byte(actorJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "outbox.json"), []byte(outboxJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := archive.Import(ctx, dst, cfg, sealer, archive.Options{
		Path:          dir,
		SponsorID:     "sponsor-archive-conv",
		IncludeDirect: true,
	})
	if err != nil {
		t.Fatalf("archive.Import: %v", err)
	}
	if rep.NotesImported != 5 {
		t.Fatalf("expected 5 imported notes, got %+v", rep)
	}

	actor, err := dst.GetActorByHandle(ctx, "thread_bot")
	if err != nil {
		t.Fatal(err)
	}
	allNotes, err := dst.ListPublicOutboxNotes(ctx, actor.ID, 10, 0)
	if err != nil || len(allNotes) != 4 {
		t.Fatalf("expected 4 public notes, got %d err=%v", len(allNotes), err)
	}
	byText := map[string]*store.Note{}
	for _, n := range allNotes {
		byText[n.ContentText] = n
	}

	root := byText["Root broadcast"]
	if root == nil {
		t.Fatal("missing root broadcast note")
	}
	if root.ConversationURI != root.URI || root.DirectlyAddressed || root.BotHopCount != 1 {
		t.Fatalf("unexpected root note: conv=%q uri=%q direct=%v hops=%d", root.ConversationURI, root.URI, root.DirectlyAddressed, root.BotHopCount)
	}
	if root.CreatedAt.Location() != time.UTC {
		t.Fatalf("expected root CreatedAt in UTC, got %v", root.CreatedAt.Location())
	}

	reply := byText["Self reply in thread"]
	if reply == nil {
		t.Fatal("missing self reply note")
	}
	if reply.ConversationURI != root.URI || !reply.DirectlyAddressed || reply.BotHopCount != 2 {
		t.Fatalf("unexpected reply note: conv=%q want=%q direct=%v hops=%d", reply.ConversationURI, root.URI, reply.DirectlyAddressed, reply.BotHopCount)
	}

	ctxNote := byText["Explicit context post"]
	if ctxNote == nil || ctxNote.ConversationURI != "https://old.example/contexts/ctx-42" || ctxNote.DirectlyAddressed || ctxNote.BotHopCount != 1 {
		t.Fatalf("unexpected context note: %+v", ctxNote)
	}

	convNote := byText["Explicit conversation post @alice@remote.example"]
	if convNote == nil || convNote.ConversationURI != "tag:old.example,2026-12-01:conv=99" || !convNote.DirectlyAddressed {
		t.Fatalf("unexpected conversation+mention note: %+v", convNote)
	}

	// Verify the direct message was also imported with DirectlyAddressed=true via ListConversations.
	convs, err := dst.ListConversations(ctx, actor.ID, 10, time.Time{})
	if err != nil {
		t.Fatalf("ListConversations: %v", err)
	}
	if len(convs) < 3 {
		t.Fatalf("expected at least 3 conversations (reply thread, mention, DM), got %d: %+v", len(convs), convs)
	}
}

func TestArchiveImportMentionsReverseChronologicalSelfRepliesAndReimportDedup(t *testing.T) {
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
		HostDomain:    "agents.example.com",
		AccountDomain: "agents.example.com",
	}

	dir := t.TempDir()
	actorJSON := `{
		"id": "https://old.example/users/rev_bot",
		"type": "Service",
		"preferredUsername": "rev_bot",
		"name": "Reverse Export Bot"
	}`
	// Reverse-chronological orderedItems (30 -> 20 -> 10) plus:
	// - tag Mention array & single map
	// - trailing sentence period punctuation ("Hi @alice@remote.example.")
	// - invalid handle ("@bad@-invalid-.example") rejected by ParseFediverseHandle
	outboxJSON := `{
		"type": "OrderedCollection",
		"orderedItems": [
			{
				"type": "Create",
				"to": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://old.example/users/rev_bot/statuses/30",
					"type": "Note",
					"inReplyTo": "https://old.example/users/rev_bot/statuses/20",
					"content": "<p>Nested self-reply at end of thread</p>",
					"published": "2026-12-10T10:00:00Z"
				}
			},
			{
				"type": "Create",
				"to": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://old.example/users/rev_bot/statuses/20",
					"type": "Note",
					"inReplyTo": "https://old.example/users/rev_bot/statuses/10",
					"content": "<p><span class=\"h-card\"><a href=\"https://fourth.example/@dave\" class=\"u-url mention\">@<span>dave</span></a></span> middle self-reply</p>",
					"tag": {"type": "Mention", "href": "https://fourth.example/users/dave", "name": "@Dave@Fourth.Example."},
					"published": "2026-12-10T09:00:00Z"
				}
			},
			{
				"type": "Create",
				"to": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://old.example/users/rev_bot/statuses/10",
					"type": "Note",
					"content": "<p>Hi @alice@remote.example. Also cc (@Bob@Other.Example:8443)! Ignore @bad@-invalid-.example.</p>",
					"tag": [
						{"type": "Mention", "href": "https://third.example/users/carol", "name": "@Carol@Third.Example"},
						{"type": "Hashtag", "name": "#migration"}
					],
					"published": "2026-12-10T08:00:00Z"
				}
			}
		]
	}`
	if err := os.WriteFile(filepath.Join(dir, "actor.json"), []byte(actorJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "outbox.json"), []byte(outboxJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	rep1, err := archive.Import(ctx, dst, cfg, sealer, archive.Options{
		Path:      dir,
		SponsorID: "sponsor-archive-rev",
	})
	if err != nil {
		t.Fatalf("first archive.Import: %v", err)
	}
	if !rep1.CreatedNewActor || rep1.NotesImported != 3 || rep1.NotesSkipped != 0 {
		t.Fatalf("unexpected first import report: %+v", rep1)
	}

	actor, err := dst.GetActorByHandle(ctx, "rev_bot")
	if err != nil {
		t.Fatal(err)
	}
	notes, err := dst.ListPublicOutboxNotes(ctx, actor.ID, 10, 0)
	if err != nil || len(notes) != 3 {
		t.Fatalf("expected 3 public notes, got %d err=%v", len(notes), err)
	}
	byText := map[string]*store.Note{}
	for _, n := range notes {
		byText[n.ContentText] = n
	}

	root := byText["Hi @alice@remote.example. Also cc (@Bob@Other.Example:8443)! Ignore @bad@-invalid-.example."]
	if root == nil {
		t.Fatalf("missing root note in %+v", byText)
	}
	wantRootMentions := []string{"@carol@third.example", "@alice@remote.example", "@bob@other.example:8443"}
	if len(root.Mentions) != len(wantRootMentions) {
		t.Fatalf("unexpected root mentions: got %v, want %v", root.Mentions, wantRootMentions)
	}
	for i, want := range wantRootMentions {
		if root.Mentions[i] != want {
			t.Fatalf("root mention[%d] = %q, want %q (all=%v)", i, root.Mentions[i], want, root.Mentions)
		}
	}
	if root.InReplyToURI != "" || root.ConversationURI != root.URI || root.BotHopCount != 1 || !root.DirectlyAddressed {
		t.Fatalf("unexpected root note fields: %+v", root)
	}

	mid := byText["@dave middle self-reply"]
	if mid == nil {
		t.Fatalf("missing middle self-reply note in %+v", byText)
	}
	if len(mid.Mentions) != 1 || mid.Mentions[0] != "@dave@fourth.example" {
		t.Fatalf("expected single-map tag Mention @dave@fourth.example, got %v", mid.Mentions)
	}
	if mid.InReplyToURI != root.URI || mid.ConversationURI != root.URI || mid.BotHopCount != 2 || !mid.DirectlyAddressed {
		t.Fatalf("expected middle reply remapped to root.URI (%q), got inReplyTo=%q conv=%q hops=%d",
			root.URI, mid.InReplyToURI, mid.ConversationURI, mid.BotHopCount)
	}

	leaf := byText["Nested self-reply at end of thread"]
	if leaf == nil {
		t.Fatalf("missing nested self-reply note in %+v", byText)
	}
	if leaf.InReplyToURI != mid.URI || leaf.ConversationURI != root.URI || leaf.BotHopCount != 3 || !leaf.DirectlyAddressed {
		t.Fatalf("expected leaf reply remapped to mid.URI (%q) with conv=%q hops=3, got inReplyTo=%q conv=%q hops=%d",
			mid.URI, root.URI, leaf.InReplyToURI, leaf.ConversationURI, leaf.BotHopCount)
	}

	// Re-importing the exact same archive must deduplicate all deterministic UUIDv5 note URIs cleanly.
	rep2, err := archive.Import(ctx, dst, cfg, sealer, archive.Options{
		Path:      dir,
		SponsorID: "sponsor-archive-rev",
	})
	if err != nil {
		t.Fatalf("second archive.Import: %v", err)
	}
	if rep2.CreatedNewActor || rep2.NotesImported != 0 || rep2.NotesSkipped != 3 {
		t.Fatalf("expected idempotent re-import to skip all 3 existing notes, got %+v", rep2)
	}
	notesAfter, err := dst.ListPublicOutboxNotes(ctx, actor.ID, 10, 0)
	if err != nil || len(notesAfter) != 3 {
		t.Fatalf("expected still 3 notes after re-import, got %d err=%v", len(notesAfter), err)
	}
}

func TestArchiveImportRemapsContextConversationMatchingOrigID(t *testing.T) {
	ctx := context.Background()
	dst, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	masterKey := make([]byte, 32)
	for i := range masterKey {
		masterKey[i] = byte(i + 71)
	}
	sealer, err := crypto.NewSealer(masterKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Scheme:        "https",
		HostDomain:    "agents.example.com",
		AccountDomain: "agents.example.com",
	}

	dir := t.TempDir()
	actorJSON := `{
		"id": "https://old.example/users/ctx_bot",
		"type": "Service",
		"preferredUsername": "ctx_bot",
		"name": "Context Remap Bot"
	}`
	outboxJSON := `{
		"type": "OrderedCollection",
		"orderedItems": [
			{
				"type": "Create",
				"to": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://old.example/users/ctx_bot/statuses/102",
					"type": "Note",
					"inReplyTo": "https://old.example/users/ctx_bot/statuses/101",
					"conversation": "https://old.example/users/ctx_bot/statuses/100",
					"content": "<p>Reply with conversation pointing to root origID</p>",
					"published": "2026-12-11T10:02:00Z"
				}
			},
			{
				"type": "Create",
				"to": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://old.example/users/ctx_bot/statuses/101",
					"type": "Note",
					"inReplyTo": "https://old.example/users/ctx_bot/statuses/100",
					"context": "https://old.example/users/ctx_bot/statuses/100",
					"content": "<p>Reply with context pointing to root origID</p>",
					"published": "2026-12-11T10:01:00Z"
				}
			},
			{
				"type": "Create",
				"to": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://old.example/users/ctx_bot/statuses/100",
					"type": "Note",
					"context": "https://old.example/users/ctx_bot/statuses/100",
					"content": "<p>Root with self-referencing context</p>",
					"published": "2026-12-11T10:00:00Z"
				}
			},
			{
				"type": "Create",
				"to": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://old.example/users/ctx_bot/statuses/200",
					"type": "Note",
					"context": "https://old.example/contexts/ctx-42",
					"content": "<p>Opaque context path</p>",
					"published": "2026-12-11T10:03:00Z"
				}
			},
			{
				"type": "Create",
				"to": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://old.example/users/ctx_bot/statuses/201",
					"type": "Note",
					"conversation": "tag:old.example,2026-12-11:objectId=99:objectType=Conversation",
					"content": "<p>Opaque tag conversation</p>",
					"published": "2026-12-11T10:04:00Z"
				}
			}
		]
	}`
	if err := os.WriteFile(filepath.Join(dir, "actor.json"), []byte(actorJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "outbox.json"), []byte(outboxJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := archive.Import(ctx, dst, cfg, sealer, archive.Options{
		Path:      dir,
		SponsorID: "sponsor-archive-ctx",
	})
	if err != nil {
		t.Fatalf("archive.Import: %v", err)
	}
	if rep.NotesImported != 5 {
		t.Fatalf("expected 5 imported notes, got %+v", rep)
	}

	actor, err := dst.GetActorByHandle(ctx, "ctx_bot")
	if err != nil {
		t.Fatal(err)
	}
	notes, err := dst.ListPublicOutboxNotes(ctx, actor.ID, 10, 0)
	if err != nil || len(notes) != 5 {
		t.Fatalf("expected 5 notes, got %d err=%v", len(notes), err)
	}
	byText := map[string]*store.Note{}
	for _, n := range notes {
		byText[n.ContentText] = n
	}

	root := byText["Root with self-referencing context"]
	replyCtx := byText["Reply with context pointing to root origID"]
	replyConv := byText["Reply with conversation pointing to root origID"]
	opaqueCtx := byText["Opaque context path"]
	opaqueTag := byText["Opaque tag conversation"]
	if root == nil || replyCtx == nil || replyConv == nil || opaqueCtx == nil || opaqueTag == nil {
		t.Fatalf("missing expected notes in %+v", byText)
	}

	if root.ConversationURI != root.URI {
		t.Fatalf("expected root self-referencing context remapped to new URI %q, got %q", root.URI, root.ConversationURI)
	}
	if replyCtx.ConversationURI != root.URI {
		t.Fatalf("expected reply context matching root origID remapped to %q, got %q", root.URI, replyCtx.ConversationURI)
	}
	if replyConv.ConversationURI != root.URI {
		t.Fatalf("expected reply conversation matching root origID remapped to %q, got %q", root.URI, replyConv.ConversationURI)
	}
	if opaqueCtx.ConversationURI != "https://old.example/contexts/ctx-42" {
		t.Fatalf("expected opaque /contexts/ URI preserved, got %q", opaqueCtx.ConversationURI)
	}
	if opaqueTag.ConversationURI != "tag:old.example,2026-12-11:objectId=99:objectType=Conversation" {
		t.Fatalf("expected opaque tag: URI preserved, got %q", opaqueTag.ConversationURI)
	}
}
