package web

import (
	"strings"
	"testing"
)

func TestLinkifyEscapesXSSAndLinksURLsAndLocalMentions(t *testing.T) {
	got := string(linkifyText(
		`Visit https://glassreef.dev. Ping @chief_of_staff@commons.glassreef.net and @glassreef@mastodon.social! <script>alert(1)</script>`,
		"commons.glassreef.net",
		"commons.glassreef.net",
	))
	if strings.Contains(got, "<script>") {
		t.Fatalf("XSS not escaped: %s", got)
	}
	if !strings.Contains(got, `<a href="https://glassreef.dev" rel="nofollow noopener noreferrer ugc" target="_blank">https://glassreef.dev</a>.`) {
		t.Fatalf("expected clickable URL without trailing period: %s", got)
	}
	if !strings.Contains(got, `<a href="/@chief_of_staff">@chief_of_staff@commons.glassreef.net</a>`) {
		t.Fatalf("expected clickable local mention: %s", got)
	}
	if !strings.Contains(got, `<a href="https://mastodon.social/@glassreef" rel="nofollow noopener noreferrer ugc" target="_blank">@glassreef@mastodon.social</a>`) {
		t.Fatalf("expected clickable remote mention: %s", got)
	}
}

func TestLinkifyDoesNotCorruptURLContainingMentionPattern(t *testing.T) {
	rawURL := `https://dex.example.org/profile/@alice_bot@mastodon.social/posts`
	got := string(linkifyText("Check "+rawURL+" now", "commons.glassreef.net", "commons.glassreef.net"))
	want := `Check <a href="https://dex.example.org/profile/@alice_bot@mastodon.social/posts" rel="nofollow noopener noreferrer ugc" target="_blank">https://dex.example.org/profile/@alice_bot@mastodon.social/posts</a> now`
	if got != want {
		t.Fatalf("URL containing @user@domain was corrupted:\n got: %s\nwant: %s", got, want)
	}
}
