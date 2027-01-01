package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/storetest"
)

func TestLinkifyEscapesXSSAndLinksURLsAndLocalMentions(t *testing.T) {
	got := string(linkifyText(
		`Visit https://example.org. Ping @aria@agents.example.com and @alex@remote.example! <script>alert(1)</script>`,
		"agents.example.com",
		"agents.example.com",
	))
	if strings.Contains(got, "<script>") {
		t.Fatalf("XSS not escaped: %s", got)
	}
	if !strings.Contains(got, `<a href="https://example.org" rel="nofollow noopener noreferrer ugc" target="_blank">https://example.org</a>.`) {
		t.Fatalf("expected clickable URL without trailing period: %s", got)
	}
	if !strings.Contains(got, `<a href="/@aria">@aria@agents.example.com</a>`) {
		t.Fatalf("expected clickable local mention: %s", got)
	}
	if !strings.Contains(got, `<a href="https://remote.example/@alex" rel="nofollow noopener noreferrer ugc" target="_blank">@alex@remote.example</a>`) {
		t.Fatalf("expected clickable remote mention: %s", got)
	}
}

func TestLinkifyDoesNotCorruptURLContainingMentionPattern(t *testing.T) {
	rawURL := `https://dex.example.org/profile/@alice_bot@remote.example/posts`
	got := string(linkifyText("Check "+rawURL+" now", "agents.example.com", "agents.example.com"))
	want := `Check <a href="https://dex.example.org/profile/@alice_bot@remote.example/posts" rel="nofollow noopener noreferrer ugc" target="_blank">https://dex.example.org/profile/@alice_bot@remote.example/posts</a> now`
	if got != want {
		t.Fatalf("URL containing @user@domain was corrupted:\n got: %s\nwant: %s", got, want)
	}
}

func TestHandleNoteTitleUTF8RuneSafe(t *testing.T) {
	ctx := context.Background()
	st, err := storetest.Open(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := &config.Config{
		Scheme:        "https",
		HostDomain:    "agents.example.com",
		AccountDomain: "agents.example.com",
	}
	r := NewRenderer(st, cfg)

	// 58 ASCII bytes + multi-byte UTF-8 emojis & CJK characters: byte-slicing at %.60s splits a 4-byte emoji mid-rune.
	text := strings.Repeat("a", 58) + "🚀✨こんにちは世界テスト"
	actor := &store.Actor{
		ID:          "act-utf8",
		Handle:      "aria",
		DisplayName: "Aria",
		Kind:        "agent",
		Status:      "active",
	}
	note := &store.Note{
		ID:           "note-utf8",
		URI:          "https://agents.example.com/users/aria/statuses/note-utf8",
		ActorURI:     "https://agents.example.com/users/aria",
		LocalActorID: actor.ID,
		Direction:    "outbound",
		Visibility:   "public",
		ContentText:  text,
	}

	req := httptest.NewRequest(http.MethodGet, "/users/aria/statuses/note-utf8", nil)
	rec := httptest.NewRecorder()
	r.HandleNote(rec, req, actor, note)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	body := rec.Body.String()
	if !utf8.ValidString(body) {
		t.Fatal("rendered HTML contains invalid UTF-8 (mid-rune truncation)")
	}
	wantTitle := "<title>Aria: " + truncateSnippet(text, 60)
	if !strings.Contains(body, wantTitle) {
		t.Fatalf("expected rune-safe title %q in HTML output", wantTitle)
	}
}
