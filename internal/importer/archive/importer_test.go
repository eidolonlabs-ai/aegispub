package archive_test

import (
	"archive/zip"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/importer/archive"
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
		"id": "https://mastodon.social/users/scout_bot",
		"type": "Service",
		"preferredUsername": "scout_bot",
		"name": "Scout Bot",
		"summary": "<p>Autonomous scout migrating from <a href=\"https://mastodon.social\">Mastodon</a>.</p>",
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
					"id": "https://mastodon.social/users/scout_bot/statuses/1",
					"type": "Note",
					"content": "<p>Hello world from Mastodon!</p>",
					"published": "2026-12-01T10:00:00Z",
					"attachment": [
						{"type": "Document", "mediaType": "image/png", "url": "media_attachments/post1.png", "name": "Migrated screenshot"}
					]
				}
			},
			{
				"type": "Create",
				"to": ["https://mastodon.social/users/scout_bot/followers"],
				"cc": ["https://www.w3.org/ns/activitystreams#Public"],
				"object": {
					"id": "https://mastodon.social/users/scout_bot/statuses/2",
					"type": "Note",
					"summary": "Release note",
					"content": "<p>Unlisted update @alice@remote.example</p>",
					"published": "2026-12-02T12:00:00Z"
				}
			},
			{
				"type": "Create",
				"to": ["https://mastodon.social/users/alice"],
				"object": {
					"id": "https://mastodon.social/users/scout_bot/statuses/3",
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
	followingCSV := "Account address,Show boosts,Notify on new posts,Languages\nalice@mastodon.social,true,false,\nbob@hachyderm.io,true,false,\n"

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
	if len(rep.FollowingHandles) != 2 || rep.FollowingHandles[0] != "@alice@mastodon.social" {
		t.Fatalf("unexpected following handles: %+v", rep.FollowingHandles)
	}

	actor, err := dst.GetActorByHandle(ctx, "scout_bot")
	if err != nil {
		t.Fatal(err)
	}
	if len(actor.AlsoKnownAs) != 1 || actor.AlsoKnownAs[0] != "https://mastodon.social/users/scout_bot" {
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
