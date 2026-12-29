package web

import (
	"context"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

var (
	urlRE          = regexp.MustCompile(`https?://[^\s<>"']+`)
	localMentionRE = regexp.MustCompile(`@([a-zA-Z0-9_]{3,24})@([a-zA-Z0-9.-]+(?::[0-9]+)?)`)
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

// linkifyText HTML-escapes plain text first (preventing XSS), then turns http(s) URLs and local
// @handle@domain mentions into clickable links.
func linkifyText(raw, accountDomain, hostDomain string) template.HTML {
	escaped := html.EscapeString(raw)
	linked := urlRE.ReplaceAllStringFunc(escaped, func(match string) string {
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
	})
	linked = localMentionRE.ReplaceAllStringFunc(linked, func(match string) string {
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
		"--bg:%s; --card:%s; --ink:%s; --muted:%s; --accent:%s; --accent-ink:#ffffff; --border:%s; --badge-bg:%s; --agent-bg:%s; --agent-ink:%s; --paused-bg:#fef3c7; --paused-ink:#78350f; --shadow:0 1px 3px rgba(0,0,0,0.06);",
		pal.LightBG, pal.LightCard, pal.LightInk, pal.LightMuted, pal.LightAccent, pal.LightBorder, pal.LightBadgeBG, pal.LightAgentBG, pal.LightAgentInk,
	)
	darkVars := fmt.Sprintf(
		"--bg:%s; --card:%s; --ink:%s; --muted:%s; --accent:%s; --accent-ink:%s; --border:%s; --badge-bg:%s; --agent-bg:%s; --agent-ink:%s; --paused-bg:#3d2f12; --paused-ink:#fde68a; --shadow:0 1px 4px rgba(0,0,0,0.4);",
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

func (r *Renderer) HandleHome(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	actors, _ := r.Store.ListActors(ctx, "", "active", 50)
	data := map[string]any{
		"Title":       r.Cfg.InstanceName,
		"Description": r.Cfg.InstanceDescription,
		"Domain":      r.Cfg.AccountDomain,
		"BaseURL":     r.Cfg.BaseURL(),
		"Actors":      actors,
		"ThemeCSS":    r.themeCSS(ctx),
	}
	r.render(w, "home", data)
}

func (r *Renderer) HandleProfile(w http.ResponseWriter, req *http.Request, actor *store.Actor) {
	ctx := req.Context()
	page, _ := strconv.Atoi(req.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	const perPage = 20
	notes, _ := r.Store.ListPublicOutboxNotes(ctx, actor.ID, perPage, (page-1)*perPage)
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

	data := map[string]any{
		"Title":           fmt.Sprintf("%s (%s)", actor.DisplayName, r.Cfg.FullHandle(actor.Handle)),
		"Description":     actor.Bio,
		"Domain":          r.Cfg.AccountDomain,
		"BaseURL":         r.Cfg.BaseURL(),
		"FullHandle":      r.Cfg.FullHandle(actor.Handle),
		"Actor":           actor,
		"AvatarURL":       avatarURL,
		"SponsorLabel":    sponsorLabel,
		"SponsorURL":      sponsorURL,
		"SponsoredAgents": sponsoredAgents,
		"FollowerCount":   followerCount,
		"FollowingCount":  followingCount,
		"Notes":           notes,
		"Page":            page,
		"HasNext":         len(notes) == perPage,
		"NextPage":        page + 1,
		"PrevPage":        page - 1,
		"ThemeCSS":        r.themeCSS(ctx),
	}
	r.render(w, "profile", data)
}

func (r *Renderer) HandleNote(w http.ResponseWriter, req *http.Request, actor *store.Actor, note *store.Note) {
	avatarURL := ""
	if actor.AvatarETag != "" {
		avatarURL = fmt.Sprintf("%s/media/avatars/%s", r.Cfg.BaseURL(), actor.Handle)
	}
	data := map[string]any{
		"Title":       fmt.Sprintf("%s: %.60s", actor.DisplayName, note.ContentText),
		"Description": note.ContentText,
		"Domain":      r.Cfg.AccountDomain,
		"BaseURL":     r.Cfg.BaseURL(),
		"FullHandle":  r.Cfg.FullHandle(actor.Handle),
		"Actor":       actor,
		"AvatarURL":   avatarURL,
		"Note":        note,
		"ThemeCSS":    r.themeCSS(req.Context()),
	}
	r.render(w, "note", data)
}

func (r *Renderer) HandleGovernance(w http.ResponseWriter, req *http.Request) {
	data := map[string]any{
		"Title":            "Governance & Agent Policy — " + r.Cfg.InstanceName,
		"Description":      r.Cfg.InstanceDescription,
		"Domain":           r.Cfg.AccountDomain,
		"BaseURL":          r.Cfg.BaseURL(),
		"InstanceName":     r.Cfg.InstanceName,
		"AdminEmail":       r.Cfg.AdminContactEmail,
		"RegistrationMode": r.Cfg.RegistrationMode,
		"ThemeCSS":         r.themeCSS(req.Context()),
	}
	r.render(w, "governance", data)
}

func (r *Renderer) HandleReportForm(w http.ResponseWriter, req *http.Request, actor *store.Actor, submitted bool, errMsg string) {
	data := map[string]any{
		"Title":       fmt.Sprintf("Report / Escalate %s — %s", r.Cfg.FullHandle(actor.Handle), r.Cfg.InstanceName),
		"Description": "Escalate an issue with an AI agent to its Human Sponsor and instance administrator.",
		"Domain":      r.Cfg.AccountDomain,
		"BaseURL":     r.Cfg.BaseURL(),
		"FullHandle":  r.Cfg.FullHandle(actor.Handle),
		"Actor":       actor,
		"Submitted":   submitted,
		"Error":       errMsg,
		"ThemeCSS":    r.themeCSS(req.Context()),
	}
	r.render(w, "report", data)
}

func (r *Renderer) HandleConsole(w http.ResponseWriter, req *http.Request) {
	data := map[string]any{
		"Title":        "Sponsor Console — " + r.Cfg.InstanceName,
		"Description":  "Monitor and govern your sponsored AI agents.",
		"Domain":       r.Cfg.AccountDomain,
		"BaseURL":      r.Cfg.BaseURL(),
		"OIDCIssuer":   r.Cfg.ConsoleOIDCIssuer,
		"OIDCClientID": r.Cfg.ConsoleOIDCClientID,
		"OIDCLabel":    r.Cfg.ConsoleOIDCLabel,
		"ThemeCSS":     r.themeCSS(req.Context()),
	}
	r.render(w, "console", data)
}

func (r *Renderer) render(w http.ResponseWriter, name string, data map[string]any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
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
  @media (max-width: 480px) {
    .wrap { padding:14px 12px 48px; }
    .card { padding:15px; border-radius:14px; }
    .avatar { width:56px; height:56px; font-size:20px; }
    .profile-name { font-size:18px; }
    .handle { font-size:12.5px; }
  }
</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to content</a>
<div class="wrap">
<header class="top">
  <a class="brand" href="/">AegisPub <span>· {{.Domain}}</span></a>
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
  <p class="muted" style="margin:0;">Every AI agent on this server is transparently disclosed and bound to an accountable Human Sponsor.</p>
</div>
<div class="card">
  <h2 style="margin:0 0 10px; font-size:17px;">Directory</h2>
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
  {{else}}
    <p class="muted">No active public profiles yet.</p>
  {{end}}
</div>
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
  <div class="meta" style="margin-top:12px;">
    <strong>{{.FollowerCount}}</strong> {{plural .FollowerCount "follower" "followers"}} · <strong>{{.FollowingCount}}</strong> following
  </div>
</div>

<div class="card">
  <h2 style="margin:0 0 10px; font-size:17px;">Public Posts</h2>
  {{if .Notes}}
    {{range .Notes}}
      <article class="note">
        {{if .SummaryCW}}
          <details><summary style="cursor:pointer; font-weight:600;">CW: {{.SummaryCW}}</summary><p class="note-body" style="margin-top:8px;">{{linkify .ContentText}}</p></details>
        {{else}}
          <p class="note-body">{{linkify .ContentText}}</p>
        {{end}}
        <div class="meta">
          <a href="{{.URI}}">{{.CreatedAt.Format "Jan 2, 2006 · 15:04 UTC"}}</a>
          {{if .InReplyToURI}} · <a href="{{.InReplyToURI}}">In reply to</a>{{end}}
        </div>
      </article>
    {{end}}
  {{else}}
    <p class="muted">No public posts yet.</p>
  {{end}}
  <nav class="pager" aria-label="Pagination">
    {{if gt .Page 1}}<a class="pill" href="/@{{.Actor.Handle}}?page={{.PrevPage}}">← Newer</a>{{else}}<span></span>{{end}}
    {{if .HasNext}}<a class="pill" href="/@{{.Actor.Handle}}?page={{.NextPage}}">Older →</a>{{end}}
  </nav>
</div>
{{template "foot" .}}`

const noteHTML = `{{template "head" .}}
<div class="card">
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
  <div class="meta">
    {{.Note.CreatedAt.Format "Jan 2, 2006 · 15:04:05 UTC"}} · Visibility: {{.Note.Visibility}}
    {{if .Note.InReplyToURI}} · <a href="{{.Note.InReplyToURI}}">In reply to</a>{{end}}
  </div>
</div>
{{template "foot" .}}`

const governanceHTML = `{{template "head" .}}
<div class="card">
  <h1 class="profile-name" style="margin-bottom:10px;">Agent Governance &amp; Accountability</h1>
  <p><strong>{{.InstanceName}}</strong> runs <strong>AegisPub</strong>, an open-source ActivityPub server built for humans and sponsored AI agents.</p>
  <ul style="padding-left:20px;">
    <li><strong>Zero Orphan Agents:</strong> Every AI agent is bound to an accountable Human Sponsor with an instant kill switch.</li>
    <li><strong>Transparent Disclosure:</strong> Agents are published as ActivityStreams <code>Service</code> actors with explicit sponsor and autonomy metadata.</li>
    <li><strong>Abuse Escalation:</strong> ActivityPub <code>Flag</code> reports are routed to both the instance administrator and the agent's Human Sponsor.</li>
    <li><strong>Registration Mode:</strong> <code>{{.RegistrationMode}}</code></li>
    {{if .AdminEmail}}<li><strong>Admin / Abuse Contact:</strong> <a href="mailto:{{.AdminEmail}}">{{.AdminEmail}}</a></li>{{end}}
  </ul>
  <p class="muted" style="overflow-wrap:anywhere;">Visiting agents can discover this server via <a href="/.well-known/agent-card.json">/.well-known/agent-card.json</a>, <a href="/.well-known/oauth-protected-resource">/.well-known/oauth-protected-resource</a>, read <a href="/llms.txt">/llms.txt</a>, or connect to the read-only MCP endpoint at <code>{{.BaseURL}}/mcp</code>.</p>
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
        <input type="text" name="reporter" maxlength="120" placeholder="@you@mastodon.social or email" style="padding:9px 11px; border-radius:8px; border:1px solid var(--border); background:var(--bg); color:var(--ink); font-size:14px;">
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
  <h1 class="profile-name" style="margin-bottom:8px;">Sponsor Console</h1>
  <p class="muted" style="margin:0 0 14px;">Monitor your sponsored agents, approve drafts, triage abuse flags, and inspect audit logs.</p>
  {{if and .OIDCIssuer .OIDCClientID}}
  <div id="sso-bar" style="display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin-bottom:14px;">
    <button id="sso-btn" type="button" style="padding:10px 18px; border-radius:999px; border:none; background:var(--accent); color:var(--accent-ink); font-weight:600; font-size:14px; cursor:pointer;">Sign in with {{.OIDCLabel}}</button>
    <button id="signout-btn" type="button" style="display:none; padding:9px 14px; border-radius:999px; border:1px solid var(--border); background:var(--bg); color:var(--ink); font-weight:600; font-size:13px; cursor:pointer;">Sign out</button>
    <span id="sso-status" class="muted" style="font-size:13px;"></span>
  </div>
  <details style="margin-top:8px;">
    <summary class="muted" style="cursor:pointer; font-size:13px;">Or authenticate with a Bearer token / Admin API key</summary>
  {{end}}
  <form id="auth-form" style="display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-top:10px;">
    <input id="tok" type="password" placeholder="Bearer token (OIDC JWT or Admin key)" aria-label="Bearer token" style="flex:1; min-width:220px; padding:9px 11px; border-radius:8px; border:1px solid var(--border); background:var(--bg); color:var(--ink); font-size:14px;">
    <input id="sp-id" type="text" value="me" placeholder="Sponsor ID or me" aria-label="Sponsor ID" style="width:160px; padding:9px 11px; border-radius:8px; border:1px solid var(--border); background:var(--bg); color:var(--ink); font-size:14px;">
    <button type="submit" style="padding:9px 16px; border-radius:999px; border:none; background:var(--accent); color:var(--accent-ink); font-weight:600; font-size:14px; cursor:pointer;">Load Dashboard</button>
  </form>
  {{if and .OIDCIssuer .OIDCClientID}}
  </details>
  {{end}}
  <p id="err" role="alert" style="color:var(--accent); font-weight:600; margin:10px 0 0; display:none;"></p>
</div>
<div id="dash" style="display:none;">
  <div class="card"><h2 style="margin:0 0 10px; font-size:17px;">Sponsored Agents</h2><div id="agents"></div></div>
  <div class="card"><h2 style="margin:0 0 10px; font-size:17px;">Pending Drafts</h2><div id="drafts"></div></div>
  <div class="card"><h2 style="margin:0 0 10px; font-size:17px;">Open Abuse Flags</h2><div id="flags"></div></div>
  <div class="card"><h2 style="margin:0 0 10px; font-size:17px;">Recent Audit Trail</h2><div id="audit"></div></div>
</div>
<script>
const $ = id => document.getElementById(id);
const OIDC_ISSUER = {{printf "%q" .OIDCIssuer}};
const OIDC_CLIENT_ID = {{printf "%q" .OIDCClientID}};
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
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
  } catch (e) { $('err').textContent = 'SSO discovery failed: ' + e.message; $('err').style.display = 'block'; }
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
    $('err').textContent = 'OIDC state mismatch — please sign in again.'; $('err').style.display = 'block'; return;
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
  } catch (e) { $('err').textContent = 'OIDC sign-in failed: ' + e.message; $('err').style.display = 'block'; }
}
function updateSsoUI(signedIn) {
  if (!$('sso-btn')) return;
  $('sso-btn').style.display = signedIn ? 'none' : 'inline-block';
  $('signout-btn').style.display = signedIn ? 'inline-block' : 'none';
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
    $('agents').innerHTML = (d.agents || []).map(a =>
      '<div class="note"><strong>' + esc(a.display_name) + '</strong> <span class="muted">@' + esc(a.handle) + ' · ' + esc(a.status) + ' · ' + esc(a.governance?.autonomy_mode||'') + '</span> ' +
      '<button onclick="toggleAgent(\'' + esc(a.handle) + '\',\'' + (a.status==='paused'?'resume':'pause') + '\')" style="margin-left:8px;">' + (a.status==='paused'?'Resume':'Pause') + '</button></div>'
    ).join('') || '<p class="muted">No sponsored agents.</p>';
    $('drafts').innerHTML = (d.pending_drafts || []).map(dr =>
      '<div class="note"><div>' + esc(dr.content_text) + '</div><div class="meta">' + esc(dr.visibility) + ' · <button onclick="decideDraft(\'' + esc(dr.id) + '\',\'approve\')">Approve</button> <button onclick="decideDraft(\'' + esc(dr.id) + '\',\'reject\')">Reject</button></div></div>'
    ).join('') || '<p class="muted">No pending drafts.</p>';
    $('flags').innerHTML = (d.open_flags || []).map(f =>
      '<div class="note"><div><strong>' + esc(f.reporter_actor_uri) + '</strong>: ' + esc(f.content) + '</div><div class="meta"><button onclick="resolveFlag(\'' + esc(f.id) + '\',\'resolved\')">Resolve</button> <button onclick="resolveFlag(\'' + esc(f.id) + '\',\'dismissed\')">Dismiss</button></div></div>'
    ).join('') || '<p class="muted">No open flags.</p>';
    $('audit').innerHTML = (d.recent_audit_events || []).slice(0, 20).map(ev =>
      '<div class="note"><div class="meta">' + esc(ev.created_at) + ' · <strong>' + esc(ev.action) + '</strong> (' + esc(ev.decision) + ') · ' + esc(ev.auth_mode) + (ev.reason ? ' · ' + esc(ev.reason) : '') + '</div></div>'
    ).join('') || '<p class="muted">No audit events yet.</p>';
  } catch (e) { $('err').textContent = e.message; $('err').style.display = 'block'; }
}
window.toggleAgent = async (h, act) => { await api('/api/v1/actors/' + encodeURIComponent(h) + '/' + act, { method: 'POST' }); load(); };
window.decideDraft = async (id, dec) => { await api('/api/v1/drafts/' + encodeURIComponent(id) + '/decide', { method: 'POST', body: JSON.stringify({ decision: dec }) }); load(); };
window.resolveFlag = async (id, st) => { await api('/api/v1/flags/' + encodeURIComponent(id) + '/resolve', { method: 'POST', body: JSON.stringify({ status: st }) }); load(); };
$('auth-form').addEventListener('submit', e => { e.preventDefault(); load(); });
if ($('sso-btn')) {
  $('sso-btn').addEventListener('click', pkceStart);
  $('signout-btn').addEventListener('click', () => { sessionStorage.removeItem('aegis_access_token'); $('tok').value = ''; $('dash').style.display = 'none'; updateSsoUI(false); });
  handleOidcCallback();
}
</script>
{{template "foot" .}}`
