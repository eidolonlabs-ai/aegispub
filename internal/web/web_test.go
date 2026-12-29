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
