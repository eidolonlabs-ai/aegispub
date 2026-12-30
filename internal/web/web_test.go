package web

import (
	"strings"
	"testing"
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
