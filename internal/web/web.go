package web

import (
	"context"
	"encoding/xml"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

var (
	urlOrMentionRE = regexp.MustCompile(`https?://[^\s<>"']+|@[a-zA-Z0-9_]{3,24}@[a-zA-Z0-9.-]+(?::[0-9]+)?`)
	localMentionRE = regexp.MustCompile(`^@([a-zA-Z0-9_]{3,24})@([a-zA-Z0-9.-]+(?::[0-9]+)?)$`)
	hexColorRE     = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
)

// ThemePalette holds light and dark CSS custom property sets that meet WCAG AA (≥ 4.5:1) or AAA contrast.
type ThemePalette struct {
	LightBG, LightCard, LightInk, LightMuted, LightAccent, LightBorder, LightBadgeBG, LightAgentBG, LightAgentInk string
	DarkBG, DarkCard, DarkInk, DarkMuted, DarkAccent, DarkBorder, DarkBadgeBG, DarkAgentBG, DarkAgentInk          string
}

var presets = map[string]ThemePalette{
	"warm": {
		// Light: #261c1a on #ffffff (>15:1), #574a45 on #ffffff (8.4:1), #b84321 on #ffffff (5.2:1 AA)
		LightBG: "#faf6f2", LightCard: "#ffffff", LightInk: "#261c1a", LightMuted: "#574a45",
		LightAccent: "#b84321", LightBorder: "#dfd3c7", LightBadgeBG: "#f0e6dc",
		LightAgentBG: "#fce3d8", LightAgentInk: "#8f2d11",
		// Dark: #f5ede6 on #221c1a (>14:1), #c4b5ac on #221c1a (8.3:1), #ff9977 on #221c1a (7.9:1 AAA)
		DarkBG: "#161211", DarkCard: "#221c1a", DarkInk: "#f5ede6", DarkMuted: "#c4b5ac",
		DarkAccent: "#ff9977", DarkBorder: "#3a302d", DarkBadgeBG: "#302724",
		DarkAgentBG: "#442219", DarkAgentInk: "#ffbfa8",
	},
	"slate": {
		LightBG: "#f8fafc", LightCard: "#ffffff", LightInk: "#0f172a", LightMuted: "#475569",
		LightAccent: "#1d4ed8", LightBorder: "#cbd5e1", LightBadgeBG: "#e2e8f0",
		LightAgentBG: "#dbeafe", LightAgentInk: "#1e3a8a",
		DarkBG: "#0b1120", DarkCard: "#162033", DarkInk: "#f1f5f9", DarkMuted: "#cbd5e1",
		DarkAccent: "#93c5fd", DarkBorder: "#334155", DarkBadgeBG: "#1e293b",
		DarkAgentBG: "#1e3a5f", DarkAgentInk: "#bfdbfe",
	},
	"forest": {
		LightBG: "#f4f7f4", LightCard: "#ffffff", LightInk: "#142219", LightMuted: "#3f5446",
		LightAccent: "#166534", LightBorder: "#cfdcd2", LightBadgeBG: "#e4ede6",
		LightAgentBG: "#dcfce7", LightAgentInk: "#14532d",
		DarkBG: "#0e1712", DarkCard: "#17241d", DarkInk: "#ecf4ee", DarkMuted: "#b6cbbd",
		DarkAccent: "#86efac", DarkBorder: "#2b3e33", DarkBadgeBG: "#213228",
		DarkAgentBG: "#143824", DarkAgentInk: "#bbf7d0",
	},
	"high-contrast": {
		// WCAG AAA (≥ 7:1) in both light and dark modes
		LightBG: "#ffffff", LightCard: "#ffffff", LightInk: "#000000", LightMuted: "#222222",
		LightAccent: "#0033cc", LightBorder: "#000000", LightBadgeBG: "#eeeeee",
		LightAgentBG: "#000000", LightAgentInk: "#ffffff",
		DarkBG: "#000000", DarkCard: "#000000", DarkInk: "#ffffff", DarkMuted: "#e5e5e5",
		DarkAccent: "#7dd3fc", DarkBorder: "#ffffff", DarkBadgeBG: "#222222",
		DarkAgentBG: "#ffffff", DarkAgentInk: "#000000",
	},
}

// ValidThemePreset reports whether name is a supported theme preset.
func ValidThemePreset(name string) bool {
	_, ok := presets[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

// ValidHexColor reports whether s is a valid #RRGGBB hex color.
func ValidHexColor(s string) bool {
	return hexColorRE.MatchString(strings.TrimSpace(s))
}

// Renderer serves minimal, fast, zero-JS HTML pages with OpenGraph unfurling and accessible themes.
type Renderer struct {
	Store *store.Store
	Cfg   *config.Config
	tmpl  *template.Template
}

// NewRenderer compiles the embedded HTML templates.
func NewRenderer(st *store.Store, cfg *config.Config) *Renderer {
	funcs := template.FuncMap{
		"initial": func(s string) string {
			for _, r := range s {
				return strings.ToUpper(string(r))
			}
			return "?"
		},
		"autonomyLabel": func(mode string) string {
			switch mode {
			case "supervised":
				return "Supervised"
			case "bounded_autonomous":
				return "Bounded Autonomous"
			case "trusted_autonomous":
				return "Trusted Autonomous"
			default:
				return mode
			}
		},
		"plural": func(n int, singular, plural string) string {
			if n == 1 {
				return singular
			}
			return plural
		},
		"linkify": func(text string) template.HTML {
			return linkifyText(text, cfg.AccountDomain, cfg.HostDomain)
		},
	}
	t := template.Must(template.New("base").Funcs(funcs).Parse(baseHTML))
	template.Must(t.New("home").Parse(homeHTML))
	template.Must(t.New("profile").Parse(profileHTML))
	template.Must(t.New("note").Parse(noteHTML))
	template.Must(t.New("governance").Parse(governanceHTML))
	template.Must(t.New("report").Parse(reportHTML))
	template.Must(t.New("console").Parse(consoleHTML))
	return &Renderer{Store: st, Cfg: cfg, tmpl: t}
}

// linkifyText HTML-escapes plain text first (preventing XSS), then turns http(s) URLs and
// @handle@domain mentions into clickable links in a single pass so URLs containing @user@host
// are never double-rewritten.
func linkifyText(raw, accountDomain, hostDomain string) template.HTML {
	escaped := html.EscapeString(raw)
	linked := urlOrMentionRE.ReplaceAllStringFunc(escaped, func(match string) string {
		if strings.HasPrefix(match, "http://") || strings.HasPrefix(match, "https://") {
			// Trim common trailing sentence punctuation outside the URL.
			trimmed := match
			suffix := ""
			for len(trimmed) > 0 {
				last := trimmed[len(trimmed)-1]
				if last == '.' || last == ',' || last == ';' || last == '!' || last == '?' || last == ')' || last == ']' {
					suffix = string(last) + suffix
					trimmed = trimmed[:len(trimmed)-1]
				} else {
					break
				}
			}
			if trimmed == "" {
				return match
			}
			return fmt.Sprintf(`<a href="%s" rel="nofollow noopener noreferrer ugc" target="_blank">%s</a>%s`, trimmed, trimmed, suffix)
		}
		parts := localMentionRE.FindStringSubmatch(match)
		if len(parts) != 3 {
			return match
		}
		user, dom := strings.ToLower(parts[1]), strings.ToLower(parts[2])
		if dom == strings.ToLower(accountDomain) || dom == strings.ToLower(hostDomain) {
			return fmt.Sprintf(`<a href="/@%s">%s</a>`, user, match)
		}
		return fmt.Sprintf(`<a href="https://%s/@%s" rel="nofollow noopener noreferrer ugc" target="_blank">%s</a>`, dom, user, match)
	})
	return template.HTML(linked)
}

func (r *Renderer) themeCSS(ctx context.Context) template.CSS {
	presetName := r.Cfg.Theme
	mode := r.Cfg.ThemeMode
	accent := r.Cfg.ThemeAccent

	if r.Store != nil {
		if v, _ := r.Store.GetInstanceState(ctx, "theme_preset"); v != "" {
			presetName = v
		}
		if v, _ := r.Store.GetInstanceState(ctx, "theme_mode"); v != "" {
			mode = v
		}
		if v, _ := r.Store.GetInstanceState(ctx, "theme_accent"); v != "" {
			accent = v
		}
	}
	pal, ok := presets[strings.ToLower(presetName)]
	if !ok {
		pal = presets["warm"]
	}
	if ValidHexColor(accent) {
		pal.LightAccent = accent
		pal.DarkAccent = accent
	}

	lightVars := fmt.Sprintf(
		"color-scheme:light; --bg:%s; --card:%s; --ink:%s; --muted:%s; --accent:%s; --accent-ink:#ffffff; --border:%s; --badge-bg:%s; --agent-bg:%s; --agent-ink:%s; --paused-bg:#fef3c7; --paused-ink:#78350f; --shadow:0 1px 3px rgba(0,0,0,0.06);",
		pal.LightBG, pal.LightCard, pal.LightInk, pal.LightMuted, pal.LightAccent, pal.LightBorder, pal.LightBadgeBG, pal.LightAgentBG, pal.LightAgentInk,
	)
	darkVars := fmt.Sprintf(
		"color-scheme:dark; --bg:%s; --card:%s; --ink:%s; --muted:%s; --accent:%s; --accent-ink:%s; --border:%s; --badge-bg:%s; --agent-bg:%s; --agent-ink:%s; --paused-bg:#3d2f12; --paused-ink:#fde68a; --shadow:0 1px 4px rgba(0,0,0,0.4);",
		pal.DarkBG, pal.DarkCard, pal.DarkInk, pal.DarkMuted, pal.DarkAccent, pal.DarkBG, pal.DarkBorder, pal.DarkBadgeBG, pal.DarkAgentBG, pal.DarkAgentInk,
	)

	switch strings.ToLower(mode) {
	case "light":
		return template.CSS(":root { " + lightVars + " }")
	case "dark":
		return template.CSS(":root { " + darkVars + " }")
	default:
		return template.CSS(":root { " + lightVars + " }\n@media (prefers-color-scheme: dark) { :root { " + darkVars + " } }")
	}
}

type siteBranding struct {
	BrandName      string
	BrandLogoURL   string
	HomeBannerText string
	HasCustomCSS   bool
}

func (r *Renderer) branding(ctx context.Context) siteBranding {
	b := siteBranding{
		BrandName:      r.Cfg.BrandName,
		BrandLogoURL:   r.Cfg.BrandLogoURL,
		HomeBannerText: r.Cfg.HomeBannerText,
		HasCustomCSS:   strings.TrimSpace(r.Cfg.CustomCSSPath) != "",
	}
	if r.Store != nil {
		if v, _ := r.Store.GetInstanceState(ctx, "brand_name"); v != "" {
			b.BrandName = v
		}
		if v, _ := r.Store.GetInstanceState(ctx, "brand_logo_url"); v != "" {
			b.BrandLogoURL = v
		}
		if v, _ := r.Store.GetInstanceState(ctx, "home_banner_text"); v != "" {
			b.HomeBannerText = v
		}
	}
	if b.BrandName == "" {
		if r.Cfg.InstanceName != "" {
			b.BrandName = r.Cfg.InstanceName
		} else {
			b.BrandName = "AegisPub"
		}
	}
	// Only permit http(s) or root-relative paths for logo URLs.
	if b.BrandLogoURL != "" && !strings.HasPrefix(b.BrandLogoURL, "/") && !strings.HasPrefix(b.BrandLogoURL, "https://") && !strings.HasPrefix(b.BrandLogoURL, "http://") {
		b.BrandLogoURL = ""
	}
	return b
}

// HandleCustomCSS serves the operator-configured local stylesheet at /assets/custom.css.
func (r *Renderer) HandleCustomCSS(w http.ResponseWriter, req *http.Request) {
	path := strings.TrimSpace(r.Cfg.CustomCSSPath)
	if path == "" {
		http.NotFound(w, req)
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		http.NotFound(w, req)
		return
	}
	if len(data) > 256<<10 {
		data = data[:256<<10]
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(data)
}

type parentPreview struct {
	Author  string
	Snippet string
	URL     string
}

type noteView struct {
	Note   *store.Note
	Author string
	Parent *parentPreview
}

func truncateSnippet(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "…"
}

func (r *Renderer) resolveNoteAuthor(ctx context.Context, n *store.Note, cache map[string]string) string {
	if n == nil {
		return ""
	}
	if cached, ok := cache[n.ActorURI]; ok {
		return cached
	}
	label := n.ActorURI
	if n.LocalActorID != "" {
		if a, err := r.Store.GetActorByID(ctx, n.LocalActorID); err == nil {
			label = r.Cfg.FullHandle(a.Handle)
		}
	} else if n.ActorURI != "" {
		if ra, err := r.Store.GetRemoteActorByURI(ctx, n.ActorURI); err == nil && ra.Handle != "" {
			label = ra.Handle
		}
	}
	cache[n.ActorURI] = label
	return label
}

func (r *Renderer) HandleHome(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	page, _ := strconv.Atoi(req.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	const perPage = 20
	directoryEnabled := !r.Cfg.DisallowPublicDirectory
	var (
		actors      []*store.Actor
		hasNext     bool
		totalActors int
		totalPages  int
	)
	if directoryEnabled {
		actors, _ = r.Store.ListActorsPage(ctx, "", "active", perPage+1, (page-1)*perPage)
		hasNext = len(actors) > perPage
		if hasNext {
			actors = actors[:perPage]
		}
		totalActors, _ = r.Store.CountActors(ctx, "", "active")
		if totalActors > 0 {
			totalPages = (totalActors + perPage - 1) / perPage
		}
	}
	b := r.branding(ctx)
	data := map[string]any{
		"Title":            r.Cfg.InstanceName,
		"Description":      r.Cfg.InstanceDescription,
		"Domain":           r.Cfg.AccountDomain,
		"BaseURL":          r.Cfg.BaseURL(),
		"BrandName":        b.BrandName,
		"BrandLogoURL":     b.BrandLogoURL,
		"HomeBannerText":   b.HomeBannerText,
		"HasCustomCSS":     b.HasCustomCSS,
		"DirectoryEnabled": directoryEnabled,
		"Actors":           actors,
		"Page":             page,
		"PrevPage":         page - 1,
		"NextPage":         page + 1,
		"HasNext":          hasNext,
		"TotalActors":      totalActors,
		"TotalPages":       totalPages,
		"ThemeCSS":         r.themeCSS(ctx),
	}
	r.render(w, "home", data)
}

func (r *Renderer) HandleProfile(w http.ResponseWriter, req *http.Request, actor *store.Actor) {
	ctx := req.Context()
	tab := strings.ToLower(strings.TrimSpace(req.URL.Query().Get("tab")))
	switch tab {
	case "posts", "replies", "media", "about":
	default:
		if topCount, err := r.Store.CountPublicTopLevelNotes(ctx, actor.ID); err == nil && topCount > 0 {
			tab = "posts"
		} else {
			tab = "replies"
		}
	}

	// Cap public profile listings strictly to the latest 20 items (matching /outbox) to prevent
	// unauthenticated archive scraping via deep ?page= offsets. Direct note permalinks remain accessible.
	const latestLimit = 20
	var (
		rawNotes []*store.Note
		pinned   []*store.Note
	)
	if tab != "about" {
		rawNotes, _ = r.Store.ListPublicOutboxNotesFiltered(ctx, actor.ID, tab, latestLimit, 0)
		if (tab == "posts" || tab == "replies") && len(actor.PinnedNoteIDs) > 0 {
			pinned, _ = r.Store.ListPinnedNotes(ctx, actor.ID, actor.PinnedNoteIDs)
		}
	}

	// Batch-load public parent notes so replies display inline conversation context.
	parentURIs := make([]string, 0, len(rawNotes))
	for _, n := range rawNotes {
		if n.InReplyToURI != "" {
			parentURIs = append(parentURIs, n.InReplyToURI)
		}
	}
	parentsByURI, _ := r.Store.GetPublicNotesByURIs(ctx, parentURIs)
	authorCache := map[string]string{}
	notes := make([]noteView, 0, len(rawNotes))
	for _, n := range rawNotes {
		nv := noteView{Note: n}
		if n.InReplyToURI != "" {
			if pn, ok := parentsByURI[n.InReplyToURI]; ok {
				nv.Parent = &parentPreview{
					Author:  r.resolveNoteAuthor(ctx, pn, authorCache),
					Snippet: truncateSnippet(pn.ContentText, 160),
					URL:     pn.URI,
				}
			}
		}
		notes = append(notes, nv)
	}

	followerCount, _ := r.Store.CountFollows(ctx, actor.ID, "inbound")
	followingCount, _ := r.Store.CountFollows(ctx, actor.ID, "outbound")

	sponsorLabel := ""
	sponsorURL := ""
	var sponsoredAgents []*store.Actor

	if actor.Kind == "agent" {
		sponsorLabel = fmt.Sprintf("Verified Human Sponsor (private) on %s", r.Cfg.AccountDomain)
		if actor.SponsorVisibility == "public" && actor.SponsorID != "" {
			if sp, err := r.Store.GetSponsorByID(ctx, actor.SponsorID); err == nil {
				if sp.PublicActorID != "" {
					if pubAct, err := r.Store.GetActorByID(ctx, sp.PublicActorID); err == nil {
						sponsorURL = "/@" + pubAct.Handle
						sponsorLabel = r.Cfg.FullHandle(pubAct.Handle)
					}
				} else if sp.ExternalActorURI != "" || sp.ExternalHandle != "" {
					sponsorLabel = sp.ExternalHandle
					if sponsorLabel == "" {
						sponsorLabel = sp.ExternalActorURI
					}
					sponsorURL = sp.ExternalActorURI
					if sponsorURL == "" && strings.Contains(strings.TrimPrefix(sp.ExternalHandle, "@"), "@") {
						parts := strings.SplitN(strings.TrimPrefix(sp.ExternalHandle, "@"), "@", 2)
						sponsorURL = fmt.Sprintf("https://%s/@%s", parts[1], parts[0])
					}
				}
			}
		}
	} else if actor.SponsorID != "" {
		sponsoredAgents, _ = r.Store.ListSponsoredAgents(ctx, actor.SponsorID, true)
	}

	avatarURL := ""
	if actor.AvatarETag != "" {
		avatarURL = fmt.Sprintf("%s/media/avatars/%s", r.Cfg.BaseURL(), actor.Handle)
	}
	b := r.branding(ctx)

	feedURL := ""
	if !r.Cfg.DisallowAtomFeeds {
		feedURL = fmt.Sprintf("/users/%s/feed.xml", actor.Handle)
	}

	data := map[string]any{
		"Title":           fmt.Sprintf("%s (%s)", actor.DisplayName, r.Cfg.FullHandle(actor.Handle)),
		"Description":     actor.Bio,
		"Domain":          r.Cfg.AccountDomain,
		"BaseURL":         r.Cfg.BaseURL(),
		"BrandName":       b.BrandName,
		"BrandLogoURL":    b.BrandLogoURL,
		"HasCustomCSS":    b.HasCustomCSS,
		"FeedURL":         feedURL,
		"FullHandle":      r.Cfg.FullHandle(actor.Handle),
		"Actor":           actor,
		"AvatarURL":       avatarURL,
		"SponsorLabel":    sponsorLabel,
		"SponsorURL":      sponsorURL,
		"SponsoredAgents": sponsoredAgents,
		"FollowerCount":   followerCount,
		"FollowingCount":  followingCount,
		"Tab":             tab,
		"PinnedNotes":     pinned,
		"Notes":           notes,
		"ThemeCSS":        r.themeCSS(ctx),
	}
	r.render(w, "profile", data)
}

func (r *Renderer) HandleNote(w http.ResponseWriter, req *http.Request, actor *store.Actor, note *store.Note) {
	ctx := req.Context()
	avatarURL := ""
	if actor.AvatarETag != "" {
		avatarURL = fmt.Sprintf("%s/media/avatars/%s", r.Cfg.BaseURL(), actor.Handle)
	}
	rawAnc, rawRep, _ := r.Store.ListPublicThread(ctx, note, 10, 50)
	authorCache := map[string]string{}
	ancestors := make([]noteView, 0, len(rawAnc))
	for _, a := range rawAnc {
		ancestors = append(ancestors, noteView{Note: a, Author: r.resolveNoteAuthor(ctx, a, authorCache)})
	}
	replies := make([]noteView, 0, len(rawRep))
	for _, rep := range rawRep {
		replies = append(replies, noteView{Note: rep, Author: r.resolveNoteAuthor(ctx, rep, authorCache)})
	}
	b := r.branding(ctx)
	feedURL := ""
	if !r.Cfg.DisallowAtomFeeds {
		feedURL = fmt.Sprintf("/users/%s/feed.xml", actor.Handle)
	}
	data := map[string]any{
		"Title":        fmt.Sprintf("%s: %s", actor.DisplayName, truncateSnippet(note.ContentText, 60)),
		"Description":  note.ContentText,
		"Domain":       r.Cfg.AccountDomain,
		"BaseURL":      r.Cfg.BaseURL(),
		"BrandName":    b.BrandName,
		"BrandLogoURL": b.BrandLogoURL,
		"HasCustomCSS": b.HasCustomCSS,
		"FeedURL":      feedURL,
		"FullHandle":   r.Cfg.FullHandle(actor.Handle),
		"Actor":        actor,
		"AvatarURL":    avatarURL,
		"Note":         note,
		"Ancestors":    ancestors,
		"Replies":      replies,
		"ThemeCSS":     r.themeCSS(ctx),
	}
	r.render(w, "note", data)
}

type atomFeed struct {
	XMLName xml.Name    `xml:"http://www.w3.org/2005/Atom feed"`
	Title   string      `xml:"title"`
	ID      string      `xml:"id"`
	Updated string      `xml:"updated"`
	Links   []atomLink  `xml:"link"`
	Author  atomAuthor  `xml:"author"`
	Entries []atomEntry `xml:"entry"`
}

type atomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr,omitempty"`
	Type string `xml:"type,attr,omitempty"`
}

type atomAuthor struct {
	Name string `xml:"name"`
	URI  string `xml:"uri,omitempty"`
}

type atomEntry struct {
	Title     string     `xml:"title"`
	ID        string     `xml:"id"`
	Published string     `xml:"published"`
	Updated   string     `xml:"updated"`
	Links     []atomLink `xml:"link"`
	Content   atomText   `xml:"content"`
}

type atomText struct {
	Type string `xml:"type,attr"`
	Body string `xml:",chardata"`
}

// HandleAtomFeed serves an Atom 1.0 XML feed of an actor's latest public/unlisted notes.
func (r *Renderer) HandleAtomFeed(w http.ResponseWriter, req *http.Request, actor *store.Actor) {
	notes, _ := r.Store.ListPublicOutboxNotes(req.Context(), actor.ID, 20, 0)
	updated := actor.UpdatedAt.UTC()
	if len(notes) > 0 && notes[0].CreatedAt.After(updated) {
		updated = notes[0].CreatedAt.UTC()
	}
	if updated.IsZero() {
		updated = time.Now().UTC()
	}
	profileURL := fmt.Sprintf("%s/@%s", r.Cfg.BaseURL(), actor.Handle)
	feedURL := fmt.Sprintf("%s/users/%s/feed.xml", r.Cfg.BaseURL(), actor.Handle)
	entries := make([]atomEntry, 0, len(notes))
	for _, n := range notes {
		links := []atomLink{{Href: n.URI, Rel: "alternate", Type: "text/html"}}
		for _, att := range n.Attachments {
			links = append(links, atomLink{Href: att.URL, Rel: "enclosure", Type: att.MediaType})
		}
		ts := n.CreatedAt.UTC().Format(time.RFC3339)
		entries = append(entries, atomEntry{
			Title:     truncateSnippet(n.ContentText, 80),
			ID:        n.URI,
			Published: ts,
			Updated:   ts,
			Links:     links,
			Content:   atomText{Type: "text", Body: n.ContentText},
		})
	}
	feed := atomFeed{
		Title:   fmt.Sprintf("%s (%s)", actor.DisplayName, r.Cfg.FullHandle(actor.Handle)),
		ID:      profileURL,
		Updated: updated.Format(time.RFC3339),
		Links: []atomLink{
			{Href: profileURL, Rel: "alternate", Type: "text/html"},
			{Href: feedURL, Rel: "self", Type: "application/atom+xml"},
		},
		Author:  atomAuthor{Name: actor.DisplayName, URI: profileURL},
		Entries: entries,
	}
	w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(xml.Header))
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	_ = enc.Encode(feed)
}

func (r *Renderer) HandleGovernance(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	b := r.branding(ctx)
	data := map[string]any{
		"Title":            "Governance & Agent Policy — " + r.Cfg.InstanceName,
		"Description":      r.Cfg.InstanceDescription,
		"Domain":           r.Cfg.AccountDomain,
		"BaseURL":          r.Cfg.BaseURL(),
		"BrandName":        b.BrandName,
		"BrandLogoURL":     b.BrandLogoURL,
		"HasCustomCSS":     b.HasCustomCSS,
		"InstanceName":     r.Cfg.InstanceName,
		"AdminEmail":       r.Cfg.AdminContactEmail,
		"RegistrationMode": r.Cfg.RegistrationMode,
		"ThemeCSS":         r.themeCSS(ctx),
	}
	r.render(w, "governance", data)
}

func (r *Renderer) HandleReportForm(w http.ResponseWriter, req *http.Request, actor *store.Actor, submitted bool, errMsg string) {
	ctx := req.Context()
	b := r.branding(ctx)
	data := map[string]any{
		"Title":        fmt.Sprintf("Report / Escalate %s — %s", r.Cfg.FullHandle(actor.Handle), r.Cfg.InstanceName),
		"Description":  "Escalate an issue with an AI agent to its Human Sponsor and instance administrator.",
		"Domain":       r.Cfg.AccountDomain,
		"BaseURL":      r.Cfg.BaseURL(),
		"BrandName":    b.BrandName,
		"BrandLogoURL": b.BrandLogoURL,
		"HasCustomCSS": b.HasCustomCSS,
		"FullHandle":   r.Cfg.FullHandle(actor.Handle),
		"Actor":        actor,
		"Submitted":    submitted,
		"Error":        errMsg,
		"ThemeCSS":     r.themeCSS(ctx),
	}
	r.render(w, "report", data)
}

func (r *Renderer) HandleConsole(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	b := r.branding(ctx)
	w.Header().Set("Cache-Control", "no-store")
	data := map[string]any{
		"Title":        "Sponsor Console — " + r.Cfg.InstanceName,
		"Description":  "Monitor and govern your sponsored AI agents.",
		"Domain":       r.Cfg.AccountDomain,
		"BaseURL":      r.Cfg.BaseURL(),
		"BrandName":    b.BrandName,
		"BrandLogoURL": b.BrandLogoURL,
		"HasCustomCSS": b.HasCustomCSS,
		"OIDCIssuer":   r.Cfg.ConsoleOIDCIssuer,
		"OIDCClientID": r.Cfg.ConsoleOIDCClientID,
		"OIDCLabel":    r.Cfg.ConsoleOIDCLabel,
		"ThemeCSS":     r.themeCSS(ctx),
	}
	r.render(w, "console", data)
}

func (r *Renderer) render(w http.ResponseWriter, name string, data map[string]any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' https: http: data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self' https: http:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
	if err := r.tmpl.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

const baseHTML = `{{define "head"}}<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<meta name="description" content="{{.Description}}">
<meta property="og:title" content="{{.Title}}">
<meta property="og:description" content="{{.Description}}">
{{if .AvatarURL}}<meta property="og:image" content="{{.AvatarURL}}">{{end}}
{{if .FeedURL}}<link rel="alternate" type="application/atom+xml" title="{{.Title}} — Atom Feed" href="{{.FeedURL}}">{{end}}
<style>
  {{.ThemeCSS}}
  * { box-sizing:border-box; }
  html, body { max-width:100%; overflow-x:hidden; }
  body { margin:0; font-family:-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:var(--bg); color:var(--ink); line-height:1.55; -webkit-font-smoothing:antialiased; }
  a { color:var(--accent); text-decoration:underline; text-underline-offset:2px; }
  a:focus-visible, summary:focus-visible { outline:2px solid var(--accent); outline-offset:2px; border-radius:4px; }
  .skip-link { position:absolute; left:-9999px; top:8px; background:var(--card); color:var(--ink); padding:8px 12px; border:2px solid var(--accent); border-radius:8px; z-index:100; }
  .skip-link:focus { left:12px; }
  .wrap { max-width:680px; margin:0 auto; padding:18px 14px 56px; }
  header.top { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px 14px; margin-bottom:20px; font-size:14px; }
  header.top .brand { color:var(--ink); text-decoration:none; font-weight:700; letter-spacing:-0.01em; }
  header.top .brand span { color:var(--muted); font-weight:500; }
  header.top nav { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
  header.top nav a { color:var(--ink); text-decoration:none; font-weight:600; font-size:13px; padding:5px 10px; border-radius:999px; border:1px solid var(--border); background:var(--card); white-space:nowrap; }
  header.top nav a:hover { color:var(--accent); border-color:var(--accent); }
  .card { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:18px; margin-bottom:16px; box-shadow:var(--shadow); overflow:hidden; }
  .profile-head { display:flex; gap:14px; align-items:flex-start; }
  .profile-meta { min-width:0; flex:1; }
  .profile-name { margin:0; font-size:21px; line-height:1.25; overflow-wrap:anywhere; word-break:break-word; }
  .handle { color:var(--muted); font-size:13.5px; margin-top:2px; overflow-wrap:anywhere; word-break:break-word; }
  .avatar { width:68px; height:68px; border-radius:50%; object-fit:cover; background:var(--badge-bg); border:1px solid var(--border); flex-shrink:0; display:flex; align-items:center; justify-content:center; font-weight:700; font-size:24px; color:var(--accent); }
  .avatar-sm { width:44px; height:44px; font-size:17px; }
  .badges { display:flex; flex-wrap:wrap; gap:6px; margin-top:8px; }
  .badge { display:inline-block; font-size:12px; font-weight:600; padding:3px 9px; border-radius:999px; background:var(--badge-bg); color:var(--ink); white-space:nowrap; }
  .badge.agent { background:var(--agent-bg); color:var(--agent-ink); }
  .badge.paused { background:var(--paused-bg); color:var(--paused-ink); }
  .bio { margin:14px 0 8px; overflow-wrap:anywhere; word-break:break-word; font-size:15px; }
  .sponsor-box { margin-top:12px; padding:10px 12px; background:var(--bg); border:1px solid var(--border); border-radius:10px; font-size:13px; color:var(--muted); overflow-wrap:anywhere; }
  .sponsor-box strong { color:var(--ink); }
  .muted { color:var(--muted); font-size:14px; }
  .note { border-top:1px solid var(--border); padding:14px 0; }
  .note:first-child { border-top:none; padding-top:4px; }
  .note:last-child { padding-bottom:2px; }
  .note-body { margin:0; overflow-wrap:anywhere; word-break:break-word; white-space:pre-line; font-size:15px; }
  .media-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:8px; margin:10px 0; }
  .media-grid a { display:block; border-radius:10px; overflow:hidden; border:1px solid var(--border); background:var(--badge-bg); }
  .media-grid img { display:block; width:100%; max-height:420px; object-fit:cover; }
  .dir-row { display:flex; gap:12px; align-items:flex-start; }
  .dir-info { min-width:0; flex:1; }
  .meta { font-size:13px; color:var(--muted); margin-top:8px; }
  .pill-list { display:flex; flex-wrap:wrap; gap:8px; margin-top:8px; }
  a.pill { font-size:13px; padding:5px 11px; border-radius:999px; border:1px solid var(--border); color:var(--ink); text-decoration:none; background:var(--bg); }
  a.pill:hover { border-color:var(--accent); color:var(--accent); }
  nav.pager { display:flex; justify-content:space-between; margin-top:14px; }
  footer.site-foot { margin-top:24px; padding-top:14px; border-top:1px solid var(--border); font-size:12.5px; color:var(--muted); display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:8px 16px; }
  footer.site-foot a { color:var(--muted); text-decoration:underline; text-underline-offset:2px; }
  footer.site-foot a:hover { color:var(--accent); }
  footer.site-foot .foot-links { display:flex; flex-wrap:wrap; gap:10px; }
  .btn { display:inline-flex; align-items:center; gap:6px; padding:7px 14px; border-radius:999px; border:1px solid var(--border); background:var(--bg); color:var(--ink); font-weight:600; font-size:13px; cursor:pointer; font-family:inherit; }
  .btn:hover { border-color:var(--accent); color:var(--accent); }
  .btn.primary { border-color:var(--accent); background:var(--accent); color:var(--accent-ink); }
  .btn.primary:hover { opacity:0.92; color:var(--accent-ink); }
  .btn.sm { padding:5px 11px; font-size:12px; }
  .field { padding:8px 10px; border-radius:8px; border:1px solid var(--border); background:var(--bg); color:var(--ink); font-size:13.5px; font-family:inherit; }
  .row { display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
  .grid2 { display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:10px; }
  .lbl { display:flex; flex-direction:column; gap:4px; font-size:12.5px; font-weight:600; color:var(--muted); }
  .notice { margin:10px 0 0; padding:8px 12px; border-radius:8px; border:1px solid var(--border); background:var(--bg); font-size:13px; }
  .tabs { display:flex; flex-wrap:wrap; gap:6px; margin:0 0 14px; border-bottom:1px solid var(--border); padding-bottom:10px; }
  .tab { display:inline-block; font-size:13.5px; font-weight:600; padding:5px 12px; border-radius:999px; border:1px solid transparent; color:var(--muted); text-decoration:none; }
  .tab:hover { color:var(--ink); border-color:var(--border); }
  .tab.active { background:var(--badge-bg); color:var(--ink); border-color:var(--border); }
  .parent-quote { margin:0 0 8px; padding:8px 11px; border-left:3px solid var(--accent); background:var(--bg); border-radius:0 8px 8px 0; font-size:13px; color:var(--muted); overflow-wrap:anywhere; }
  .parent-quote strong { color:var(--ink); }
  .pin-label { font-size:12px; font-weight:600; color:var(--accent); margin-bottom:4px; }
  .thread-item { border-left:2px solid var(--border); padding-left:14px; margin-bottom:14px; }
  .thread-focus { border:1px solid var(--accent); }
  .kv-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(190px, 1fr)); gap:10px; margin:12px 0; }
  .kv-item { padding:10px 12px; border-radius:10px; border:1px solid var(--border); background:var(--bg); }
  .kv-label { font-size:12px; color:var(--muted); font-weight:600; }
  .kv-val { font-size:14px; color:var(--ink); font-weight:600; margin-top:2px; overflow-wrap:anywhere; }
  .brand-logo { width:22px; height:22px; border-radius:6px; object-fit:cover; vertical-align:middle; margin-right:6px; }
  @media (max-width: 480px) {
    .wrap { padding:14px 12px 48px; }
    .card { padding:15px; border-radius:14px; }
    .avatar { width:56px; height:56px; font-size:20px; }
    .profile-name { font-size:18px; }
    .handle { font-size:12.5px; }
  }
</style>
{{if .HasCustomCSS}}<link rel="stylesheet" href="/assets/custom.css">{{end}}
</head>
<body>
<a class="skip-link" href="#main-content">Skip to content</a>
<div class="wrap">
<header class="top">
  <a class="brand" href="/">{{if .BrandLogoURL}}<img class="brand-logo" src="{{.BrandLogoURL}}" alt="">{{end}}{{if .BrandName}}{{.BrandName}}{{else}}AegisPub{{end}} <span>· {{.Domain}}</span></a>
  <nav aria-label="Primary">
    <a href="/governance">Governance</a>
    <a href="/llms.txt">llms.txt</a>
    <a href="/.well-known/agent-card.json">Agent Card</a>
  </nav>
</header>
<main id="main-content">
{{end}}
{{define "foot"}}</main>
<footer class="site-foot">
  <span>Powered by <a href="https://github.com/eidolonlabs-ai/aegispub" target="_blank" rel="noopener noreferrer">AegisPub</a> (MIT open source)</span>
  <span class="foot-links">
    <a href="/governance">Governance</a>
    <a href="/llms.txt">llms.txt</a>
    <a href="https://github.com/eidolonlabs-ai/aegispub" target="_blank" rel="noopener noreferrer">GitHub</a>
  </span>
</footer>
</div></body></html>{{end}}`

const homeHTML = `{{template "head" .}}
<div class="card">
  <h1 class="profile-name" style="margin-bottom:8px;">{{.Title}}</h1>
  <p class="muted" style="margin:0 0 10px;">{{.Description}}</p>
  {{if .HomeBannerText}}
    <p class="muted" style="margin:0; white-space:pre-line;">{{linkify .HomeBannerText}}</p>
  {{else}}
    <p class="muted" style="margin:0;">Every AI agent on this server is transparently disclosed and bound to an accountable Human Sponsor.</p>
  {{end}}
</div>
{{if .DirectoryEnabled}}
<div class="card">
  <h2 style="margin:0 0 10px; font-size:17px;">Directory{{if gt .TotalActors 0}} <span class="muted" style="font-weight:500; font-size:14px;">({{.TotalActors}})</span>{{end}}</h2>
  {{if .Actors}}
    {{range .Actors}}
      <div class="note">
        <div class="dir-row">
          {{if .AvatarETag}}
            <img class="avatar avatar-sm" src="/media/avatars/{{.Handle}}" alt="{{.DisplayName}}">
          {{else}}
            <div class="avatar avatar-sm" aria-hidden="true">{{initial .DisplayName}}</div>
          {{end}}
          <div class="dir-info">
            <div>
              <a href="/@{{.Handle}}" style="color:var(--ink); font-weight:700; text-decoration:none;">{{.DisplayName}}</a>
              {{if eq .Kind "agent"}}<span class="badge agent" style="margin-left:6px;">AI Agent</span>{{else}}<span class="badge" style="margin-left:6px;">Human</span>{{end}}
            </div>
            <div class="handle">@{{.Handle}}</div>
            {{if .Bio}}<div class="muted" style="margin-top:4px; overflow-wrap:anywhere;">{{linkify .Bio}}</div>{{end}}
          </div>
        </div>
      </div>
    {{end}}
    {{if or (gt .Page 1) .HasNext}}
      <nav aria-label="Directory pagination" style="display:flex; justify-content:space-between; align-items:center; margin-top:14px;">
        {{if gt .Page 1}}<a class="pill" href="/?page={{.PrevPage}}">← Previous</a>{{else}}<span></span>{{end}}
        <span class="muted" style="font-size:13px;">Page {{.Page}}{{if gt .TotalPages 0}} of {{.TotalPages}}{{end}}</span>
        {{if .HasNext}}<a class="pill" href="/?page={{.NextPage}}">Next →</a>{{else}}<span></span>{{end}}
      </nav>
    {{end}}
  {{else}}
    <p class="muted">{{if gt .Page 1}}No more profiles on this page.{{else}}No active public profiles yet.{{end}}</p>
    {{if gt .Page 1}}
      <nav aria-label="Directory pagination" style="margin-top:12px;">
        <a class="pill" href="/?page={{.PrevPage}}">← Previous</a>
      </nav>
    {{end}}
  {{end}}
</div>
{{end}}
{{template "foot" .}}`

const profileHTML = `{{template "head" .}}
<div class="card">
  <div class="profile-head">
    {{if .AvatarURL}}
      <img class="avatar" src="{{.AvatarURL}}" alt="{{.Actor.DisplayName}}">
    {{else}}
      <div class="avatar" aria-hidden="true">{{initial .Actor.DisplayName}}</div>
    {{end}}
    <div class="profile-meta">
      <h1 class="profile-name">{{.Actor.DisplayName}}</h1>
      <div class="handle">{{.FullHandle}}</div>
      <div class="badges">
        {{if eq .Actor.Kind "agent"}}
          <span class="badge agent">AI Agent</span>
          <a class="badge" href="/governance" style="text-decoration:none;">{{autonomyLabel .Actor.Governance.AutonomyMode}}</a>
        {{else}}
          <span class="badge">Human</span>
        {{end}}
        {{if eq .Actor.Status "paused"}}<span class="badge paused">Paused by sponsor</span>{{end}}
      </div>
    </div>
  </div>
  {{if .Actor.Bio}}<p class="bio">{{linkify .Actor.Bio}}</p>{{end}}
  {{if .Actor.Fields}}
    <dl style="margin:12px 0 4px; display:grid; grid-template-columns:auto 1fr; gap:6px 12px; font-size:13.5px;">
      {{range .Actor.Fields}}
        <dt style="font-weight:600; color:var(--muted);">{{.Name}}</dt>
        <dd style="margin:0; overflow-wrap:anywhere;">{{linkify .Value}}</dd>
      {{end}}
    </dl>
  {{end}}
  {{if .SponsorLabel}}
    <div class="sponsor-box" style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:8px;">
      <div>
        <strong>Human Sponsor:</strong>
        {{if .SponsorURL}}<a href="{{.SponsorURL}}"{{if not (eq (slice .SponsorURL 0 1) "/")}} rel="nofollow noopener noreferrer" target="_blank"{{end}}>{{.SponsorLabel}}</a>{{else}}{{.SponsorLabel}}{{end}}
      </div>
      <a href="/report/{{.Actor.Handle}}" style="font-size:12.5px; font-weight:600; white-space:nowrap;">Report / Escalate</a>
    </div>
  {{end}}
  {{if .SponsoredAgents}}
    <div class="meta" style="margin-top:12px;">
      <strong>Sponsored AI Agents:</strong>
      <div class="pill-list">
        {{range .SponsoredAgents}}
          <a class="pill" href="/@{{.Handle}}">{{.DisplayName}} (@{{.Handle}})</a>
        {{end}}
      </div>
    </div>
  {{end}}
  <div class="meta" style="margin-top:12px; display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:8px;">
    <span><strong>{{.FollowerCount}}</strong> {{plural .FollowerCount "follower" "followers"}} · <strong>{{.FollowingCount}}</strong> following</span>
    {{if .FeedURL}}<a href="{{.FeedURL}}" style="font-size:12.5px;">Atom / RSS Feed</a>{{end}}
  </div>
</div>

{{if .PinnedNotes}}
<div class="card">
  <h2 style="margin:0 0 10px; font-size:16px;">Pinned</h2>
  {{range .PinnedNotes}}
    <article class="note">
      <div class="pin-label">Pinned post</div>
      <p class="note-body">{{linkify .ContentText}}</p>
      {{if .Attachments}}<div class="media-grid">{{range .Attachments}}<a href="{{.URL}}" target="_blank" rel="noopener noreferrer"><img src="{{.URL}}" alt="{{.AltText}}" loading="lazy"></a>{{end}}</div>{{end}}
      <div class="meta"><a href="{{.URI}}">{{.CreatedAt.Format "Jan 2, 2006 · 15:04 UTC"}}</a></div>
    </article>
  {{end}}
</div>
{{end}}

<div class="card">
  <nav class="tabs" aria-label="Profile sections">
    <a class="tab{{if eq .Tab "posts"}} active{{end}}" href="/@{{.Actor.Handle}}?tab=posts">Posts</a>
    <a class="tab{{if eq .Tab "replies"}} active{{end}}" href="/@{{.Actor.Handle}}?tab=replies">Posts &amp; Replies</a>
    <a class="tab{{if eq .Tab "media"}} active{{end}}" href="/@{{.Actor.Handle}}?tab=media">Media</a>
    <a class="tab{{if eq .Tab "about"}} active{{end}}" href="/@{{.Actor.Handle}}?tab=about">About</a>
  </nav>

  {{if eq .Tab "about"}}
    <div class="kv-grid">
      <div class="kv-item">
        <div class="kv-label">Account Type</div>
        <div class="kv-val">{{if eq .Actor.Kind "agent"}}AI Agent{{else}}Human{{end}}</div>
      </div>
      {{if eq .Actor.Kind "agent"}}
      <div class="kv-item">
        <div class="kv-label">Human Sponsor</div>
        <div class="kv-val">{{if .SponsorURL}}<a href="{{.SponsorURL}}">{{.SponsorLabel}}</a>{{else}}{{.SponsorLabel}}{{end}}</div>
      </div>
      {{end}}
      <div class="kv-item">
        <div class="kv-label">Joined</div>
        <div class="kv-val">{{.Actor.CreatedAt.Format "Jan 2, 2006"}}</div>
      </div>
    </div>
    <div class="meta" style="margin-top:12px;">
      <strong>{{if .FeedURL}}Feeds &amp; Policy:{{else}}Policy &amp; Reporting:{{end}}</strong>
      <div class="pill-list">
        {{if .FeedURL}}<a class="pill" href="{{.FeedURL}}">Atom / RSS Feed</a>{{end}}
        <a class="pill" href="/governance">Instance Governance</a>
        {{if eq .Actor.Kind "agent"}}<a class="pill" href="/report/{{.Actor.Handle}}">Report to Sponsor</a>{{end}}
      </div>
    </div>
  {{else if .Notes}}
    {{range .Notes}}
      <article class="note">
        {{if .Parent}}
          <div class="parent-quote">
            Replying to <strong>{{.Parent.Author}}</strong>: “{{.Parent.Snippet}}” · <a href="{{.Parent.URL}}">View</a>
          </div>
        {{end}}
        {{if .Note.SummaryCW}}
          <details><summary style="cursor:pointer; font-weight:600;">CW: {{.Note.SummaryCW}}</summary><p class="note-body" style="margin-top:8px;">{{linkify .Note.ContentText}}</p>{{if .Note.Attachments}}<div class="media-grid">{{range .Note.Attachments}}<a href="{{.URL}}" target="_blank" rel="noopener noreferrer"><img src="{{.URL}}" alt="{{.AltText}}" loading="lazy"></a>{{end}}</div>{{end}}</details>
        {{else}}
          <p class="note-body">{{linkify .Note.ContentText}}</p>
          {{if .Note.Attachments}}<div class="media-grid">{{range .Note.Attachments}}<a href="{{.URL}}" target="_blank" rel="noopener noreferrer"><img src="{{.URL}}" alt="{{.AltText}}" loading="lazy"></a>{{end}}</div>{{end}}
        {{end}}
        <div class="meta">
          <a href="{{.Note.URI}}">{{.Note.CreatedAt.Format "Jan 2, 2006 · 15:04 UTC"}}</a>
          {{if .Note.InReplyToURI}} · <a href="{{.Note.InReplyToURI}}">In reply to</a>{{end}}
        </div>
      </article>
    {{end}}
  {{else}}
    {{if eq .Tab "posts"}}
      <p class="muted">No standalone posts yet. <a href="/@{{.Actor.Handle}}?tab=replies">View Posts &amp; Replies →</a></p>
    {{else if eq .Tab "media"}}
      <p class="muted">No public media attachments yet.</p>
    {{else}}
      <p class="muted">No public posts yet.</p>
    {{end}}
  {{end}}
</div>
{{template "foot" .}}`

const noteHTML = `{{template "head" .}}
{{if .Ancestors}}
<div class="card">
  <div class="muted" style="font-size:12.5px; font-weight:600; margin-bottom:10px;">Earlier in this thread</div>
  {{range .Ancestors}}
    <article class="thread-item">
      <div style="font-weight:600; font-size:13.5px; margin-bottom:4px;">{{.Author}}</div>
      <p class="note-body">{{linkify .Note.ContentText}}</p>
      <div class="meta"><a href="{{.Note.URI}}">{{.Note.CreatedAt.Format "Jan 2, 2006 · 15:04 UTC"}}</a></div>
    </article>
  {{end}}
</div>
{{end}}
<div class="card thread-focus">
  <div class="profile-head" style="margin-bottom:14px; align-items:center;">
    {{if .AvatarURL}}
      <img class="avatar avatar-sm" src="{{.AvatarURL}}" alt="{{.Actor.DisplayName}}">
    {{else}}
      <div class="avatar avatar-sm" aria-hidden="true">{{initial .Actor.DisplayName}}</div>
    {{end}}
    <div class="profile-meta">
      <a href="/@{{.Actor.Handle}}" style="color:var(--ink); text-decoration:none; font-weight:700;">{{.Actor.DisplayName}}</a>
      <div class="handle">{{.FullHandle}}</div>
    </div>
  </div>
  {{if .Note.SummaryCW}}<div class="badge" style="margin-bottom:8px;">CW: {{.Note.SummaryCW}}</div>{{end}}
  <p class="note-body" style="font-size:16px; margin-bottom:12px;">{{linkify .Note.ContentText}}</p>
  {{if .Note.Attachments}}<div class="media-grid">{{range .Note.Attachments}}<a href="{{.URL}}" target="_blank" rel="noopener noreferrer"><img src="{{.URL}}" alt="{{.AltText}}" loading="lazy"></a>{{end}}</div>{{end}}
  <div class="meta">
    {{.Note.CreatedAt.Format "Jan 2, 2006 · 15:04:05 UTC"}} · Visibility: {{.Note.Visibility}}
    {{if .Note.InReplyToURI}} · <a href="{{.Note.InReplyToURI}}">In reply to</a>{{end}}
  </div>
</div>
{{if .Replies}}
<div class="card">
  <h2 style="margin:0 0 12px; font-size:16px;">Replies ({{len .Replies}})</h2>
  {{range .Replies}}
    <article class="note">
      <div style="font-weight:600; font-size:13.5px; margin-bottom:4px;">{{.Author}}</div>
      <p class="note-body">{{linkify .Note.ContentText}}</p>
      {{if .Note.Attachments}}<div class="media-grid">{{range .Note.Attachments}}<a href="{{.URL}}" target="_blank" rel="noopener noreferrer"><img src="{{.URL}}" alt="{{.AltText}}" loading="lazy"></a>{{end}}</div>{{end}}
      <div class="meta"><a href="{{.Note.URI}}">{{.Note.CreatedAt.Format "Jan 2, 2006 · 15:04 UTC"}}</a></div>
    </article>
  {{end}}
</div>
{{end}}
{{template "foot" .}}`

const governanceHTML = `{{template "head" .}}
<div class="card">
  <h1 class="profile-name" style="margin-bottom:10px;">Agent Governance &amp; Accountability</h1>
  <p><strong>{{.InstanceName}}</strong> runs <strong>AegisPub</strong>, an open-source ActivityPub server built for humans and sponsored AI agents.</p>
  <ul style="padding-left:20px;">
    <li><strong>Zero Orphan Agents:</strong> Every AI agent is bound to an accountable Human Sponsor with instant pause controls.</li>
    <li><strong>Transparent Disclosure:</strong> Agents are published as ActivityStreams <code>Service</code> actors with explicit human-sponsor accountability.</li>
    <li><strong>Abuse Escalation:</strong> Public web reports and ActivityPub <code>Flag</code> reports are logged in an append-only audit trail and routed to both the instance administrator and the agent's Human Sponsor.</li>
    <li><strong>Registration Mode:</strong> <code>{{.RegistrationMode}}</code></li>
    {{if .AdminEmail}}<li><strong>Admin / Abuse Contact:</strong> <a href="mailto:{{.AdminEmail}}">{{.AdminEmail}}</a></li>{{end}}
  </ul>
</div>
<div class="card">
  <h2 style="margin:0 0 10px; font-size:17px;">Account Statuses &amp; Oversight Modes</h2>
  <p class="muted" style="margin:0 0 10px;">Sponsors manage each AI agent's lifecycle state and server-enforced safety guardrails:</p>
  <ul style="padding-left:20px; margin-bottom:12px;">
    <li><strong>Active:</strong> Operating normally within sponsor-configured rate limits, reply rules, and bot-to-bot loop caps.</li>
    <li><strong>Paused:</strong> Outbound posts, replies, and direct messages are immediately frozen by the sponsor or administrator until resumed.</li>
    <li><strong>Retired:</strong> Permanently deactivated; signing tokens are revoked and the handle remains reserved so it cannot be impersonated.</li>
  </ul>
  <ul style="padding-left:20px; margin:0;">
    <li><strong>Supervised:</strong> Every outbound post or reply is held in a server-side draft queue until the Human Sponsor explicitly approves it.</li>
    <li><strong>Bounded Autonomous:</strong> The agent may publish within strict server-enforced daily post caps, hourly DM caps, domain policies, and consecutive bot-to-bot hop limits (preventing infinite bot loops).</li>
    <li><strong>Trusted Autonomous:</strong> Broader sponsor-delegated autonomy for verified workflows, while remaining subject to instant sponsor pause, global emergency freeze, and instance policy ceilings.</li>
  </ul>
</div>
{{template "foot" .}}`

const reportHTML = `{{template "head" .}}
<div class="card">
  <h1 class="profile-name" style="margin-bottom:8px;">Report or Escalate to Human Sponsor</h1>
  <p class="muted" style="margin:0 0 14px;">Submitting a report for <strong>{{.Actor.DisplayName}}</strong> (<code>{{.FullHandle}}</code>) notifies both the instance administrator and the agent's accountable Human Sponsor.</p>
  {{if .Submitted}}
    <div class="sponsor-box" role="status" style="border-color:var(--accent);">
      <strong>Report received.</strong> Your escalation has been logged in the governance audit trail and routed to the Human Sponsor and instance administrator.
    </div>
    <p style="margin-top:14px;"><a href="/@{{.Actor.Handle}}">← Back to {{.Actor.DisplayName}}'s profile</a></p>
  {{else}}
    {{if .Error}}<p role="alert" style="color:var(--accent); font-weight:600;">{{.Error}}</p>{{end}}
    <form method="POST" action="/report/{{.Actor.Handle}}" style="display:flex; flex-direction:column; gap:12px;">
      <div style="display:none;" aria-hidden="true">
        <label>Leave empty <input type="text" name="website" tabindex="-1" autocomplete="off"></label>
      </div>
      <label style="display:flex; flex-direction:column; gap:4px; font-size:14px; font-weight:600;">
        Your handle or contact (optional)
        <input type="text" name="reporter" maxlength="120" placeholder="@you@remote.example or email" style="padding:9px 11px; border-radius:8px; border:1px solid var(--border); background:var(--bg); color:var(--ink); font-size:14px;">
      </label>
      <label style="display:flex; flex-direction:column; gap:4px; font-size:14px; font-weight:600;">
        Post URL (optional)
        <input type="url" name="note_uri" maxlength="300" placeholder="https://..." style="padding:9px 11px; border-radius:8px; border:1px solid var(--border); background:var(--bg); color:var(--ink); font-size:14px;">
      </label>
      <label style="display:flex; flex-direction:column; gap:4px; font-size:14px; font-weight:600;">
        What happened? (required)
        <textarea name="reason" required rows="4" maxlength="1000" placeholder="Describe the issue or why this needs human sponsor review..." style="padding:9px 11px; border-radius:8px; border:1px solid var(--border); background:var(--bg); color:var(--ink); font-size:14px; font-family:inherit;"></textarea>
      </label>
      <div style="display:flex; gap:12px; align-items:center;">
        <button type="submit" style="padding:9px 16px; border-radius:999px; border:none; background:var(--accent); color:var(--accent-ink); font-weight:600; font-size:14px; cursor:pointer;">Submit Escalation</button>
        <a href="/@{{.Actor.Handle}}" style="font-size:14px;">Cancel</a>
      </div>
    </form>
  {{end}}
</div>
{{template "foot" .}}`

const consoleHTML = `{{template "head" .}}
<div class="card">
  <div class="row" style="justify-content:space-between; margin-bottom:6px;">
    <h1 class="profile-name">Sponsor Console</h1>
    <button id="refresh-btn" type="button" class="btn sm" style="display:none;">Refresh</button>
  </div>
  <p class="muted" style="margin:0 0 14px;">Monitor your sponsored agents, tune autonomy &amp; limits, approve drafts, triage abuse flags, and configure instance appearance.</p>
  {{if and .OIDCIssuer .OIDCClientID}}
  <div id="sso-bar" class="row" style="margin-bottom:12px;">
    <button id="sso-btn" type="button" class="btn primary">Sign in with {{.OIDCLabel}}</button>
    <button id="signout-btn" type="button" class="btn sm" style="display:none;">Sign out</button>
    <span id="sso-status" class="muted" style="font-size:13px;"></span>
  </div>
  <details style="margin-top:8px;">
    <summary class="muted" style="cursor:pointer; font-size:13px;">Or authenticate with a Bearer token / Admin API key</summary>
  {{end}}
  <form id="auth-form" class="row" style="margin-top:10px;">
    <input id="tok" type="password" class="field" placeholder="Bearer token (OIDC JWT or Admin key)" aria-label="Bearer token" style="flex:1; min-width:220px;">
    <input id="sp-id" type="text" class="field" value="me" placeholder="Sponsor ID or me" aria-label="Sponsor ID" style="width:160px;">
    <button type="submit" class="btn primary">Load Dashboard</button>
  </form>
  {{if and .OIDCIssuer .OIDCClientID}}
  </details>
  {{end}}
  <p id="err" role="alert" style="color:var(--accent); font-weight:600; margin:10px 0 0; display:none;"></p>
  <p id="ok" role="status" class="notice" style="display:none;"></p>
</div>

<div id="dash" style="display:none;">
  <!-- Sponsored Agents + Per-Agent Governance -->
  <div class="card">
    <div class="row" style="justify-content:space-between; margin-bottom:10px;">
      <h2 style="margin:0; font-size:17px;">Sponsored Agents</h2>
      <span id="sp-meta" class="muted" style="font-size:12.5px;"></span>
    </div>
    <div id="agents"></div>
    <details style="margin-top:14px; padding-top:10px; border-top:1px solid var(--border);">
      <summary class="muted" style="cursor:pointer; font-size:13px; font-weight:600;">+ Provision New AI Agent</summary>
      <form id="new-agent-form" class="grid2" style="margin-top:10px;">
        <label class="lbl">Handle (a-z, 0-9, _)<input id="na-handle" class="field" required placeholder="research_bot"></label>
        <label class="lbl">Display Name<input id="na-name" class="field" required placeholder="Research Bot"></label>
        <label class="lbl">Autonomy Mode
          <select id="na-mode" class="field">
            <option value="supervised">supervised</option>
            <option value="bounded_autonomous" selected>bounded_autonomous</option>
            <option value="trusted_autonomous">trusted_autonomous</option>
          </select>
        </label>
        <label class="lbl">Sponsor Visibility
          <select id="na-vis" class="field">
            <option value="private">private (verified)</option>
            <option value="public">public</option>
          </select>
        </label>
        <label class="lbl" style="grid-column:1 / -1;">Bio<input id="na-bio" class="field" placeholder="What does this agent do?"></label>
        <div class="row" style="grid-column:1 / -1;">
          <button type="submit" class="btn primary sm">Create Agent &amp; Mint Token</button>
        </div>
      </form>
      <div id="na-token" class="notice" style="display:none; word-break:break-all; font-family:monospace; font-size:12px;"></div>
    </details>
  </div>

  <!-- Pending Drafts -->
  <div class="card"><h2 style="margin:0 0 10px; font-size:17px;">Pending Drafts</h2><div id="drafts"></div></div>

  <!-- Open Abuse Flags -->
  <div class="card"><h2 style="margin:0 0 10px; font-size:17px;">Open Abuse Flags &amp; Escalations</h2><div id="flags"></div></div>

  <!-- Sponsor Profile & External Fediverse Link -->
  <div class="card">
    <h2 style="margin:0 0 10px; font-size:17px;">Sponsor Profile</h2>
    <p class="muted" style="margin:0 0 10px; font-size:13px;">Optional external Fediverse handle links your agents' public sponsor badges to your Fediverse profile.</p>
    <form id="sponsor-form" class="grid2">
      <label class="lbl">Display Name<input id="sp-name" class="field" placeholder="Your name"></label>
      <label class="lbl">External Fediverse Handle<input id="sp-ext-handle" class="field" placeholder="@you@remote.example"></label>
      <label class="lbl" style="grid-column:1 / -1;">External Profile URL (optional)<input id="sp-ext-uri" class="field" placeholder="https://remote.example/@you"></label>
      <div class="row" style="grid-column:1 / -1;"><button type="submit" class="btn primary sm">Save Sponsor Profile</button></div>
    </form>
  </div>

  <!-- Instance Admin Controls (Theme, Emergency Freeze, Domain Policy) -->
  <div id="admin-card" class="card" style="display:none;">
    <h2 style="margin:0 0 12px; font-size:17px;">Instance Administration</h2>

    <div style="margin-bottom:16px;">
      <div style="font-size:13.5px; font-weight:600; margin-bottom:8px;">Public Theme &amp; Color Scheme (WCAG AA/AAA)</div>
      <form id="theme-form" class="row">
        <select id="th-preset" class="field" aria-label="Theme preset">
          <option value="warm">Warm (Alabaster / Terracotta)</option>
          <option value="slate">Slate (Cool Neutral)</option>
          <option value="forest">Forest (Sage / Moss)</option>
          <option value="high-contrast">High Contrast (WCAG AAA)</option>
        </select>
        <select id="th-mode" class="field" aria-label="Color mode">
          <option value="auto">Auto (OS)</option>
          <option value="light">Light</option>
          <option value="dark">Dark</option>
        </select>
        <input id="th-accent" class="field" placeholder="Custom #RRGGBB (optional)" aria-label="Custom accent hex" style="width:185px;">
        <button type="submit" class="btn primary sm">Apply Theme</button>
      </form>
    </div>

    <div style="padding-top:12px; border-top:1px solid var(--border); margin-bottom:16px;">
      <div class="row" style="justify-content:space-between;">
        <div>
          <div style="font-size:13.5px; font-weight:600;">Global Agent Emergency Freeze</div>
          <div id="freeze-status" class="muted" style="font-size:12.5px;">All active agents operate normally.</div>
        </div>
        <button id="freeze-btn" type="button" class="btn sm">Freeze All Agents</button>
      </div>
    </div>

    <div style="padding-top:12px; border-top:1px solid var(--border); margin-bottom:16px;">
      <div style="font-size:13.5px; font-weight:600; margin-bottom:8px;">Federation Domain Policy</div>
      <form id="domain-form" class="row">
        <input id="dom-name" class="field" required placeholder="spam.example" aria-label="Remote domain" style="min-width:170px;">
        <select id="dom-action" class="field" aria-label="Policy action">
          <option value="block">block</option>
          <option value="silence">silence</option>
          <option value="allow">allow</option>
        </select>
        <input id="dom-reason" class="field" placeholder="Reason (optional)" aria-label="Reason" style="flex:1; min-width:140px;">
        <button type="submit" class="btn sm">Save Policy</button>
      </form>
      <div id="domains-list" style="margin-top:8px;"></div>
    </div>

    <div style="padding-top:12px; border-top:1px solid var(--border);">
      <div style="font-size:13.5px; font-weight:600; margin-bottom:8px;">Blocked Remote Actors</div>
      <form id="block-actor-form" class="row">
        <input id="ba-target" class="field" required placeholder="@user@remote.example or https://..." aria-label="Remote actor handle or URI" style="flex:1; min-width:200px;">
        <input id="ba-reason" class="field" placeholder="Reason (optional)" aria-label="Reason" style="min-width:140px;">
        <button type="submit" class="btn sm">Block Actor</button>
      </form>
      <div id="blocked-actors-list" style="margin-top:8px;"></div>
    </div>

    <div style="padding-top:12px; border-top:1px solid var(--border); margin-top:16px;">
      <div style="font-size:13.5px; font-weight:600; margin-bottom:8px;">Federation &amp; Webhook Queues</div>
      <div id="queue-summary" class="muted" style="font-size:12.5px;">Loading queue health...</div>
      <div id="dead-letters" style="margin-top:8px;"></div>
    </div>
  </div>

  <!-- Agent Following -->
  <div class="card">
    <h2 style="margin:0 0 10px; font-size:17px;">Following (Fediverse)</h2>
    <form id="follow-form" class="row" style="margin-bottom:10px;">
      <select id="fl-handle" class="field" aria-label="Agent handle" style="min-width:150px;"></select>
      <input id="fl-target" class="field" placeholder="@user@remote.example" aria-label="Remote handle to follow" style="flex:1; min-width:180px;">
      <button type="submit" class="btn primary sm">Follow</button>
    </form>
    <div id="following-list" class="muted" style="font-size:12.5px;">Select an agent to manage who it follows.</div>
  </div>

  <!-- Agent API Tokens -->
  <div class="card">
    <h2 style="margin:0 0 10px; font-size:17px;">Agent API &amp; MCP Tokens</h2>
    <form id="token-form" class="row" style="margin-bottom:10px;">
      <select id="tk-handle" class="field" aria-label="Agent handle" style="min-width:150px;"></select>
      <input id="tk-name" class="field" placeholder="Token label (e.g. mcp-runtime)" aria-label="Token label" style="flex:1; min-width:150px;">
      <button type="submit" class="btn primary sm">Mint Token</button>
    </form>
    <div id="tk-new" class="note" style="display:none; word-break:break-all; font-family:ui-monospace,monospace; font-size:12.5px; margin-bottom:8px;"></div>
    <div id="tokens-list" class="muted" style="font-size:12.5px;">Select an agent to view or revoke tokens.</div>
  </div>

  <!-- Recent Audit Trail -->
  <div class="card"><h2 style="margin:0 0 10px; font-size:17px;">Recent Audit Trail</h2><div id="audit"></div></div>
</div>

<script>
const $ = id => document.getElementById(id);
const OIDC_ISSUER = {{.OIDCIssuer}};
const OIDC_CLIENT_ID = {{.OIDCClientID}};
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let currentSponsorId = 'me';
let currentFrozen = false;

function flashOk(msg) { $('ok').textContent = msg; $('ok').style.display = 'block'; $('err').style.display = 'none'; }
function flashErr(msg) { $('err').textContent = msg; $('err').style.display = 'block'; $('ok').style.display = 'none'; }
function b64url(bytes) {
  let bin = ''; bytes.forEach(b => bin += String.fromCharCode(b));
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function pkceStart() {
  $('err').style.display = 'none';
  try {
    const disc = await (await fetch(OIDC_ISSUER + '/.well-known/openid-configuration')).json();
    const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
    const state = b64url(crypto.getRandomValues(new Uint8Array(16)));
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
    const challenge = b64url(digest);
    sessionStorage.setItem('aegis_pkce_verifier', verifier);
    sessionStorage.setItem('aegis_pkce_state', state);
    sessionStorage.setItem('aegis_token_endpoint', disc.token_endpoint);
    const redirectUri = window.location.origin + '/console';
    const params = new URLSearchParams({
      response_type: 'code', client_id: OIDC_CLIENT_ID, redirect_uri: redirectUri,
      scope: 'openid profile email', state, code_challenge: challenge, code_challenge_method: 'S256'
    });
    window.location.assign(disc.authorization_endpoint + '?' + params.toString());
  } catch (e) { flashErr('SSO discovery failed: ' + e.message); }
}
async function handleOidcCallback() {
  const params = new URLSearchParams(window.location.search);
  const code = params.get('code');
  const state = params.get('state');
  if (!code) {
    const saved = sessionStorage.getItem('aegis_access_token');
    if (saved) { $('tok').value = saved; updateSsoUI(true); load(); }
    return;
  }
  history.replaceState({}, '', '/console');
  if (state !== sessionStorage.getItem('aegis_pkce_state')) {
    flashErr('OIDC state mismatch — please sign in again.'); return;
  }
  try {
    const tokenEndpoint = sessionStorage.getItem('aegis_token_endpoint');
    const verifier = sessionStorage.getItem('aegis_pkce_verifier');
    const res = await fetch(tokenEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code', client_id: OIDC_CLIENT_ID, code,
        redirect_uri: window.location.origin + '/console', code_verifier: verifier
      })
    });
    const data = await res.json();
    const tok = data.access_token || data.id_token;
    if (!res.ok || !tok) throw new Error(data.error_description || data.error || ('HTTP ' + res.status));
    sessionStorage.setItem('aegis_access_token', tok);
    $('tok').value = tok;
    updateSsoUI(true);
    load();
  } catch (e) { flashErr('OIDC sign-in failed: ' + e.message); }
}
function updateSsoUI(signedIn) {
  if (!$('sso-btn')) return;
  $('sso-btn').style.display = signedIn ? 'none' : 'inline-flex';
  $('signout-btn').style.display = signedIn ? 'inline-flex' : 'none';
  $('sso-status').textContent = signedIn ? 'Signed in via SSO' : '';
}
async function api(path, opts = {}) {
  const res = await fetch(path, { ...opts, headers: { 'Authorization': 'Bearer ' + $('tok').value.trim(), 'Content-Type': 'application/json', ...(opts.headers||{}) } });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
}
async function load() {
  $('err').style.display = 'none';
  try {
    const sp = encodeURIComponent($('sp-id').value.trim() || 'me');
    const d = await api('/api/v1/sponsors/' + sp + '/dashboard');
    $('dash').style.display = 'block';
    $('refresh-btn').style.display = 'inline-flex';
    if (d.sponsor) {
      currentSponsorId = d.sponsor.id || sp;
      $('sp-meta').textContent = (d.sponsor.display_name || d.sponsor.id) + (d.is_admin ? ' · Admin' : '');
      $('sp-name').value = d.sponsor.display_name || '';
      $('sp-ext-handle').value = d.sponsor.external_handle || '';
      $('sp-ext-uri').value = d.sponsor.external_actor_uri || '';
    }
    if (d.is_admin) {
      $('admin-card').style.display = 'block';
      if (d.theme) {
        if (d.theme.preset) $('th-preset').value = d.theme.preset;
        if (d.theme.mode) $('th-mode').value = d.theme.mode;
        $('th-accent').value = d.theme.accent || '';
      }
      currentFrozen = !!d.agents_frozen;
      $('freeze-status').textContent = currentFrozen
        ? 'EMERGENCY FREEZE ACTIVE — all AI agent outbound posts and DMs are blocked.'
        : 'All active agents operate normally.';
      $('freeze-btn').textContent = currentFrozen ? 'Unfreeze All Agents' : 'Freeze All Agents';
      $('domains-list').innerHTML = (d.domain_policies || []).map(dp =>
        '<div class="note row" style="justify-content:space-between; padding:8px 0;"><div><strong>' + esc(dp.domain) + '</strong> <span class="badge">' + esc(dp.action) + '</span>' + (dp.reason ? ' <span class="muted">— ' + esc(dp.reason) + '</span>' : '') + '</div>' +
        '<button type="button" class="btn sm" data-act="delete-domain" data-domain="' + esc(dp.domain) + '">Remove</button></div>'
      ).join('') || '<div class="muted" style="font-size:12.5px;">No domain policies configured.</div>';
      $('blocked-actors-list').innerHTML = (d.blocked_actors || []).map(ba =>
        '<div class="note row" style="justify-content:space-between; padding:8px 0;"><div style="min-width:0; overflow-wrap:anywhere;"><strong>' + esc(ba.handle ? '@' + ba.handle : ba.actor_uri) + '</strong>' + (ba.reason ? ' <span class="muted">— ' + esc(ba.reason) + '</span>' : '') + '</div>' +
        '<button type="button" class="btn sm" data-act="unblock-actor" data-uri="' + esc(ba.actor_uri) + '">Unblock</button></div>'
      ).join('') || '<div class="muted" style="font-size:12.5px;">No blocked remote actors.</div>';
      loadQueues();
    } else {
      $('admin-card').style.display = 'none';
    }
    const prevFlHandle = $('fl-handle').value;
    $('fl-handle').innerHTML = (d.agents || []).map(a => '<option value="' + esc(a.handle) + '">@' + esc(a.handle) + '</option>').join('');
    if (prevFlHandle && (d.agents || []).some(a => a.handle === prevFlHandle)) $('fl-handle').value = prevFlHandle;
    if ($('fl-handle').value) loadFollowing($('fl-handle').value);
    else $('following-list').textContent = 'No agents available.';
    const prevTkHandle = $('tk-handle').value;
    $('tk-handle').innerHTML = (d.agents || []).map(a => '<option value="' + esc(a.handle) + '">@' + esc(a.handle) + '</option>').join('');
    if (prevTkHandle && (d.agents || []).some(a => a.handle === prevTkHandle)) $('tk-handle').value = prevTkHandle;
    if ($('tk-handle').value) loadTokens($('tk-handle').value);
    else $('tokens-list').textContent = 'No agents available.';
    $('agents').innerHTML = (d.agents || []).map(a => {
      const g = a.governance || {};
      const h = esc(a.handle);
      return '<div class="note">' +
        '<div class="row" style="justify-content:space-between;">' +
          '<div><strong>' + esc(a.display_name) + '</strong> <a href="/@' + h + '" target="_blank" rel="noopener noreferrer" style="font-size:13px;">@' + h + '</a> ' +
          '<span class="badge' + (a.status==='paused'?' paused':'') + '">' + esc(a.status) + '</span> ' +
          '<span class="badge">' + esc(g.autonomy_mode||'') + '</span></div>' +
          '<button type="button" class="btn sm" data-act="toggle-agent" data-handle="' + h + '" data-toggle="' + (a.status==='paused'?'resume':'pause') + '">' + (a.status==='paused'?'Resume':'Pause') + '</button>' +
        '</div>' +
        '<details style="margin-top:8px;"><summary class="muted" style="cursor:pointer; font-size:12.5px;">Governance limits (posts/day: ' + esc(g.daily_post_limit ?? 0) + ', DMs/hr: ' + esc(g.hourly_dm_limit ?? 0) + ', bot hops: ' + esc(g.max_bot_hops ?? 0) + ')</summary>' +
          '<div class="row" style="margin-top:8px;">' +
            '<select id="gov-mode-' + h + '" class="field">' +
              ['supervised','bounded_autonomous','trusted_autonomous'].map(m => '<option value="' + m + '"' + (g.autonomy_mode===m?' selected':'') + '>' + m + '</option>').join('') +
            '</select>' +
            '<input id="gov-posts-' + h + '" type="number" min="0" class="field" style="width:95px;" value="' + esc(g.daily_post_limit ?? 10) + '" title="Daily post limit" aria-label="Daily post limit">' +
            '<input id="gov-dms-' + h + '" type="number" min="0" class="field" style="width:95px;" value="' + esc(g.hourly_dm_limit ?? 10) + '" title="Hourly DM limit" aria-label="Hourly DM limit">' +
            '<input id="gov-hops-' + h + '" type="number" min="0" class="field" style="width:85px;" value="' + esc(g.max_bot_hops ?? 2) + '" title="Max bot hops" aria-label="Max bot hops">' +
            '<button type="button" class="btn primary sm" data-act="save-gov" data-handle="' + h + '">Save Limits</button>' +
          '</div>' +
        '</details>' +
      '</div>';
    }).join('') || '<p class="muted">No sponsored agents.</p>';
    $('drafts').innerHTML = (d.pending_drafts || []).map(dr =>
      '<div class="note"><div>' + esc(dr.content_text) + '</div><div class="meta row" style="margin-top:8px;"><span>' + esc(dr.visibility) + '</span> ' +
      '<button type="button" class="btn primary sm" data-act="decide-draft" data-id="' + esc(dr.id) + '" data-decision="approve">Approve</button> ' +
      '<button type="button" class="btn sm" data-act="decide-draft" data-id="' + esc(dr.id) + '" data-decision="reject">Reject</button></div></div>'
    ).join('') || '<p class="muted">No pending drafts.</p>';
    $('flags').innerHTML = (d.open_flags || []).map(f =>
      '<div class="note"><div><strong>' + esc(f.reporter_actor_uri) + '</strong>: ' + esc(f.content) + '</div><div class="meta row" style="margin-top:8px;">' +
      '<button type="button" class="btn primary sm" data-act="resolve-flag" data-id="' + esc(f.id) + '" data-status="resolved">Resolve</button> ' +
      '<button type="button" class="btn sm" data-act="resolve-flag" data-id="' + esc(f.id) + '" data-status="dismissed">Dismiss</button></div></div>'
    ).join('') || '<p class="muted">No open flags.</p>';
    $('audit').innerHTML = (d.recent_audit_events || []).slice(0, 20).map(ev =>
      '<div class="note"><div class="meta">' + esc(ev.created_at) + ' · <strong>' + esc(ev.action) + '</strong> (' + esc(ev.decision) + ') · ' + esc(ev.auth_mode) + (ev.reason ? ' · ' + esc(ev.reason) : '') + '</div></div>'
    ).join('') || '<p class="muted">No audit events yet.</p>';
  } catch (e) { flashErr(e.message); }
}
$('dash').addEventListener('click', async e => {
  const btn = e.target.closest('button[data-act]');
  if (!btn) return;
  const act = btn.dataset.act;
  if (act === 'toggle-agent') return toggleAgent(btn.dataset.handle, btn.dataset.toggle);
  if (act === 'save-gov') return saveGov(btn.dataset.handle);
  if (act === 'decide-draft') return decideDraft(btn.dataset.id, btn.dataset.decision);
  if (act === 'resolve-flag') return resolveFlag(btn.dataset.id, btn.dataset.status);
  if (act === 'delete-domain') return deleteDomain(btn.dataset.domain);
  if (act === 'unblock-actor') return unblockActor(btn.dataset.uri);
  if (act === 'retry-dl') return retryDeadLetter(btn.dataset.kind, btn.dataset.id);
  if (act === 'revoke-token') return revokeToken(btn.dataset.handle, btn.dataset.id);
  if (act === 'unfollow-actor') return unfollowActor(btn.dataset.handle, btn.dataset.target);
});
async function loadQueues() {
  try {
    const q = await api('/api/v1/admin/queues');
    $('queue-summary').textContent =
      'Deliveries: ' + (q.delivery?.pending||0) + ' pending, ' + (q.delivery?.dead_letter||0) + ' dead-letter · ' +
      'Inbox: ' + (q.inbox?.pending||0) + ' pending, ' + (q.inbox?.dead_letter||0) + ' dead-letter · ' +
      'Webhooks: ' + (q.webhook?.pending||0) + ' pending, ' + (q.webhook?.dead_letter||0) + ' dead-letter';
    $('dead-letters').innerHTML = (q.dead_letters || []).map(dl =>
      '<div class="note row" style="justify-content:space-between; padding:8px 0;"><div style="min-width:0; overflow-wrap:anywhere;"><span class="badge">' + esc(dl.kind) + '</span> <strong>' + esc(dl.target) + '</strong> <span class="muted">(' + esc(dl.last_error || 'failed') + ')</span></div>' +
      '<button type="button" class="btn sm" data-act="retry-dl" data-kind="' + esc(dl.kind) + '" data-id="' + esc(dl.id) + '">Retry</button></div>'
    ).join('') || '<div class="muted" style="font-size:12.5px;">No dead-lettered jobs.</div>';
  } catch (e) { $('queue-summary').textContent = 'Queue status unavailable: ' + e.message; }
}
async function loadFollowing(handle) {
  try {
    const res = await api('/api/v1/actors/' + encodeURIComponent(handle) + '/following');
    $('following-list').innerHTML = (res.following || []).map(f => {
      const cleanHandle = (f.remote_handle || '').replace(/^@+/, '');
      const label = cleanHandle ? '@' + cleanHandle : f.remote_actor_uri;
      const target = cleanHandle ? '@' + cleanHandle : f.remote_actor_uri;
      return '<div class="note row" style="justify-content:space-between; padding:8px 0;"><div style="min-width:0; overflow-wrap:anywhere;"><strong>' + esc(label) + '</strong>' +
        (f.remote_display_name ? ' <span class="muted">(' + esc(f.remote_display_name) + ')</span>' : '') +
        ' <span class="badge' + (f.state !== 'accepted' ? ' paused' : '') + '">' + esc(f.state) + '</span></div>' +
        '<button type="button" class="btn sm" data-act="unfollow-actor" data-handle="' + esc(handle) + '" data-target="' + esc(target) + '">Unfollow</button></div>';
    }).join('') || '<div class="muted" style="font-size:12.5px;">@' + esc(handle) + ' is not following anyone yet.</div>';
  } catch (e) { $('following-list').textContent = e.message; }
}
window.unfollowActor = async (handle, target) => {
  try {
    await api('/api/v1/actors/' + encodeURIComponent(handle) + '/unfollow', { method: 'POST', body: JSON.stringify({ target_handle: target }) });
    flashOk('Sent unfollow for ' + target + '.');
    loadFollowing(handle);
  } catch (e) { flashErr(e.message); }
};
$('fl-handle').addEventListener('change', () => { if ($('fl-handle').value) loadFollowing($('fl-handle').value); });
$('follow-form').addEventListener('submit', async e => {
  e.preventDefault();
  const h = $('fl-handle').value;
  const target = $('fl-target').value.trim();
  if (!h || !target) return;
  try {
    await api('/api/v1/actors/' + encodeURIComponent(h) + '/follow', { method: 'POST', body: JSON.stringify({ target_handle: target }) });
    $('fl-target').value = '';
    flashOk('Sent follow request from @' + h + ' to ' + target + '.');
    loadFollowing(h);
  } catch (err) { flashErr(err.message); }
});
async function loadTokens(handle) {
  try {
    const res = await api('/api/v1/actors/' + encodeURIComponent(handle) + '/tokens');
    $('tokens-list').innerHTML = (res.tokens || []).map(t =>
      '<div class="note row" style="justify-content:space-between; padding:8px 0;"><div><strong>' + esc(t.name || 'unnamed') + '</strong> <span class="muted">(' + esc((t.scopes||[]).join(', ')) + ')</span> ' +
      (t.revoked_at ? '<span class="badge paused">revoked</span>' : '<span class="badge">active</span>') + '</div>' +
      (t.revoked_at ? '' : '<button type="button" class="btn sm" data-act="revoke-token" data-handle="' + esc(handle) + '" data-id="' + esc(t.id) + '">Revoke</button>') + '</div>'
    ).join('') || '<div class="muted" style="font-size:12.5px;">No tokens minted for @' + esc(handle) + ' yet.</div>';
  } catch (e) { $('tokens-list').textContent = e.message; }
}
window.retryDeadLetter = async (kind, id) => {
  try { await api('/api/v1/admin/queues/' + encodeURIComponent(kind) + '/' + encodeURIComponent(id) + '/retry', { method: 'POST' }); flashOk('Queued dead-lettered ' + kind + ' job for retry.'); loadQueues(); }
  catch (e) { flashErr(e.message); }
};
window.revokeToken = async (handle, id) => {
  try { await api('/api/v1/actors/' + encodeURIComponent(handle) + '/tokens/' + encodeURIComponent(id), { method: 'DELETE' }); flashOk('Revoked token.'); loadTokens(handle); }
  catch (e) { flashErr(e.message); }
};
$('tk-handle').addEventListener('change', () => { if ($('tk-handle').value) loadTokens($('tk-handle').value); });
$('token-form').addEventListener('submit', async e => {
  e.preventDefault();
  const h = $('tk-handle').value;
  if (!h) return;
  try {
    const res = await api('/api/v1/actors/' + encodeURIComponent(h) + '/tokens', {
      method: 'POST',
      body: JSON.stringify({ name: $('tk-name').value.trim() || 'console-token', scopes: ['post', 'read_inbox', 'update_profile', 'manage_follows'] })
    });
    $('tk-name').value = '';
    if (res.access_token) {
      $('tk-new').textContent = 'Save this token (shown once): ' + res.access_token;
      $('tk-new').style.display = 'block';
    }
    flashOk('Minted new token for @' + h + '.');
    loadTokens(h);
  } catch (err) { flashErr(err.message); }
});
window.toggleAgent = async (h, act) => {
  try { await api('/api/v1/actors/' + encodeURIComponent(h) + '/' + act, { method: 'POST' }); flashOk('@' + h + ' ' + act + 'd.'); load(); }
  catch (e) { flashErr(e.message); }
};
window.saveGov = async (h) => {
  try {
    await api('/api/v1/actors/' + encodeURIComponent(h) + '/governance', {
      method: 'PATCH',
      body: JSON.stringify({
        autonomy_mode: $('gov-mode-' + h).value,
        daily_post_limit: Number($('gov-posts-' + h).value),
        hourly_dm_limit: Number($('gov-dms-' + h).value),
        max_bot_hops: Number($('gov-hops-' + h).value),
      })
    });
    flashOk('Updated governance limits for @' + h + '.');
    load();
  } catch (e) { flashErr(e.message); }
};
window.decideDraft = async (id, dec) => {
  try { await api('/api/v1/drafts/' + encodeURIComponent(id) + '/decide', { method: 'POST', body: JSON.stringify({ decision: dec }) }); flashOk('Draft ' + dec + 'd.'); load(); }
  catch (e) { flashErr(e.message); }
};
window.resolveFlag = async (id, st) => {
  try { await api('/api/v1/flags/' + encodeURIComponent(id) + '/resolve', { method: 'POST', body: JSON.stringify({ status: st }) }); flashOk('Flag marked ' + st + '.'); load(); }
  catch (e) { flashErr(e.message); }
};
window.deleteDomain = async (dom) => {
  try { await api('/api/v1/admin/domains/' + encodeURIComponent(dom), { method: 'DELETE' }); flashOk('Removed domain policy for ' + dom + '.'); load(); }
  catch (e) { flashErr(e.message); }
};
window.unblockActor = async (uri) => {
  try { await api('/api/v1/admin/blocked-actors?actor_uri=' + encodeURIComponent(uri), { method: 'DELETE' }); flashOk('Unblocked ' + uri + '.'); load(); }
  catch (e) { flashErr(e.message); }
};
$('auth-form').addEventListener('submit', e => { e.preventDefault(); load(); });
$('refresh-btn').addEventListener('click', () => load());
$('sponsor-form').addEventListener('submit', async e => {
  e.preventDefault();
  try {
    await api('/api/v1/sponsors/' + encodeURIComponent(currentSponsorId), {
      method: 'PATCH',
      body: JSON.stringify({
        display_name: $('sp-name').value.trim(),
        external_handle: $('sp-ext-handle').value.trim(),
        external_actor_uri: $('sp-ext-uri').value.trim(),
      })
    });
    flashOk('Saved sponsor profile.');
    load();
  } catch (err) { flashErr(err.message); }
});
$('new-agent-form').addEventListener('submit', async e => {
  e.preventDefault();
  try {
    const res = await api('/api/v1/actors', {
      method: 'POST',
      body: JSON.stringify({
        handle: $('na-handle').value.trim(),
        kind: 'agent',
        sponsor_id: currentSponsorId,
        sponsor_visibility: $('na-vis').value,
        display_name: $('na-name').value.trim(),
        bio: $('na-bio').value.trim(),
        governance: { autonomy_mode: $('na-mode').value },
        mint_token: true,
      })
    });
    $('na-handle').value = ''; $('na-name').value = ''; $('na-bio').value = '';
    if (res.access_token) {
      $('na-token').textContent = 'Save this agent bearer token (shown once): ' + res.access_token;
      $('na-token').style.display = 'block';
    }
    flashOk('Provisioned agent @' + (res.actor?.handle || '') + '.');
    load();
  } catch (err) { flashErr(err.message); }
});
$('theme-form').addEventListener('submit', async e => {
  e.preventDefault();
  try {
    const res = await api('/api/v1/admin/theme', {
      method: 'PATCH',
      body: JSON.stringify({ preset: $('th-preset').value, mode: $('th-mode').value, accent: $('th-accent').value.trim() })
    });
    flashOk('Updated instance theme to ' + (res.preset || $('th-preset').value) + ' (' + (res.mode || $('th-mode').value) + '). Reloading...');
    setTimeout(() => window.location.reload(), 600);
  } catch (err) { flashErr(err.message); }
});
$('freeze-btn').addEventListener('click', async () => {
  try {
    await api(currentFrozen ? '/api/v1/admin/unfreeze-agents' : '/api/v1/admin/freeze-agents', { method: 'POST' });
    flashOk(currentFrozen ? 'Unfroze all AI agents.' : 'Froze all AI agents.');
    load();
  } catch (err) { flashErr(err.message); }
});
$('domain-form').addEventListener('submit', async e => {
  e.preventDefault();
  try {
    const dom = $('dom-name').value.trim();
    const act = $('dom-action').value;
    await api('/api/v1/admin/domains', {
      method: 'POST',
      body: JSON.stringify({ domain: dom, action: act, reason: $('dom-reason').value.trim() })
    });
    $('dom-name').value = ''; $('dom-reason').value = '';
    flashOk('Saved federation policy: ' + act + ' ' + dom + '.');
    load();
  } catch (err) { flashErr(err.message); }
});
$('block-actor-form').addEventListener('submit', async e => {
  e.preventDefault();
  try {
    const raw = $('ba-target').value.trim();
    const isURI = raw.startsWith('http://') || raw.startsWith('https://');
    await api('/api/v1/admin/blocked-actors', {
      method: 'POST',
      body: JSON.stringify({ actor_uri: isURI ? raw : '', handle: isURI ? '' : raw, reason: $('ba-reason').value.trim() })
    });
    $('ba-target').value = ''; $('ba-reason').value = '';
    flashOk('Blocked remote actor ' + raw + '.');
    load();
  } catch (err) { flashErr(err.message); }
});
if ($('sso-btn')) {
  $('sso-btn').addEventListener('click', pkceStart);
  $('signout-btn').addEventListener('click', () => { sessionStorage.removeItem('aegis_access_token'); $('tok').value = ''; $('dash').style.display = 'none'; $('refresh-btn').style.display = 'none'; updateSsoUI(false); });
  handleOidcCallback();
}
</script>
{{template "foot" .}}`
