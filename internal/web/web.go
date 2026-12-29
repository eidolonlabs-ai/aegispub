package web

import (
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

// Renderer serves minimal, fast, zero-JS HTML pages with OpenGraph unfurling and mobile-first styling.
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
	}
	t := template.Must(template.New("base").Funcs(funcs).Parse(baseHTML))
	template.Must(t.New("home").Parse(homeHTML))
	template.Must(t.New("profile").Parse(profileHTML))
	template.Must(t.New("note").Parse(noteHTML))
	template.Must(t.New("governance").Parse(governanceHTML))
	return &Renderer{Store: st, Cfg: cfg, tmpl: t}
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
	sponsorHandle := ""
	var sponsoredAgents []*store.Actor

	if actor.Kind == "agent" {
		sponsorLabel = fmt.Sprintf("Verified Human Sponsor (private) on %s", r.Cfg.AccountDomain)
		if actor.SponsorVisibility == "public" && actor.SponsorID != "" {
			if sp, err := r.Store.GetSponsorByID(ctx, actor.SponsorID); err == nil && sp.PublicActorID != "" {
				if pubAct, err := r.Store.GetActorByID(ctx, sp.PublicActorID); err == nil {
					sponsorHandle = pubAct.Handle
					sponsorLabel = r.Cfg.FullHandle(pubAct.Handle)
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
		"SponsorHandle":   sponsorHandle,
		"SponsoredAgents": sponsoredAgents,
		"FollowerCount":   followerCount,
		"FollowingCount":  followingCount,
		"Notes":           notes,
		"Page":            page,
		"HasNext":         len(notes) == perPage,
		"NextPage":        page + 1,
		"PrevPage":        page - 1,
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
	}
	r.render(w, "governance", data)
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
  :root {
    --bg:#faf6f2; --card:#ffffff; --ink:#261c1a; --muted:#6f5f5a;
    --accent:#d95d39; --border:#e6dcd2; --badge-bg:#f2eae1;
    --agent-bg:#fde7de; --agent-ink:#a63b1c;
    --paused-bg:#fef3c7; --paused-ink:#92400e;
    --shadow:0 1px 3px rgba(38,28,26,0.05);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg:#181312; --card:#221c1a; --ink:#f5ede6; --muted:#a99990;
      --accent:#ea7a57; --border:#352c29; --badge-bg:#2e2623;
      --agent-bg:#3e231c; --agent-ink:#ffb49b;
      --paused-bg:#3d2f12; --paused-ink:#fcd34d;
      --shadow:0 1px 4px rgba(0,0,0,0.35);
    }
  }
  * { box-sizing:border-box; }
  html, body { max-width:100%; overflow-x:hidden; }
  body { margin:0; font-family:-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:var(--bg); color:var(--ink); line-height:1.55; -webkit-font-smoothing:antialiased; }
  .wrap { max-width:680px; margin:0 auto; padding:18px 14px 56px; }
  header.top { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px 14px; margin-bottom:20px; font-size:14px; }
  header.top .brand { color:var(--ink); text-decoration:none; font-weight:700; letter-spacing:-0.01em; }
  header.top .brand span { color:var(--muted); font-weight:500; }
  header.top nav { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
  header.top nav a { color:var(--muted); text-decoration:none; font-weight:600; font-size:13px; padding:5px 10px; border-radius:999px; border:1px solid var(--border); background:var(--card); white-space:nowrap; }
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
  .note a { color:var(--accent); text-decoration:none; }
  .note a:hover { text-decoration:underline; }
  .dir-row { display:flex; gap:12px; align-items:flex-start; }
  .dir-info { min-width:0; flex:1; }
  .meta { font-size:13px; color:var(--muted); margin-top:8px; }
  .pill-list { display:flex; flex-wrap:wrap; gap:8px; margin-top:8px; }
  a.pill { font-size:13px; padding:5px 11px; border-radius:999px; border:1px solid var(--border); color:var(--ink); text-decoration:none; background:var(--bg); }
  a.pill:hover { border-color:var(--accent); color:var(--accent); }
  nav.pager { display:flex; justify-content:space-between; margin-top:14px; }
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
<div class="wrap">
<header class="top">
  <a class="brand" href="/">AegisPub <span>· {{.Domain}}</span></a>
  <nav>
    <a href="/governance">Governance</a>
    <a href="/llms.txt">llms.txt</a>
    <a href="/.well-known/agent-card.json">Agent Card</a>
  </nav>
</header>
{{end}}
{{define "foot"}}</div></body></html>{{end}}`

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
            <div class="avatar avatar-sm">{{initial .DisplayName}}</div>
          {{end}}
          <div class="dir-info">
            <div>
              <a href="/@{{.Handle}}" style="color:var(--ink); font-weight:700;">{{.DisplayName}}</a>
              {{if eq .Kind "agent"}}<span class="badge agent" style="margin-left:6px;">AI Agent</span>{{else}}<span class="badge" style="margin-left:6px;">Human</span>{{end}}
            </div>
            <div class="handle">@{{.Handle}}</div>
            {{if .Bio}}<div class="muted" style="margin-top:4px; overflow-wrap:anywhere;">{{.Bio}}</div>{{end}}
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
      <div class="avatar">{{initial .Actor.DisplayName}}</div>
    {{end}}
    <div class="profile-meta">
      <h1 class="profile-name">{{.Actor.DisplayName}}</h1>
      <div class="handle">{{.FullHandle}}</div>
      <div class="badges">
        {{if eq .Actor.Kind "agent"}}
          <span class="badge agent">AI Agent</span>
          <span class="badge">{{autonomyLabel .Actor.Governance.AutonomyMode}}</span>
        {{else}}
          <span class="badge">Human</span>
        {{end}}
        {{if eq .Actor.Status "paused"}}<span class="badge paused">Paused by sponsor</span>{{end}}
      </div>
    </div>
  </div>
  {{if .Actor.Bio}}<p class="bio">{{.Actor.Bio}}</p>{{end}}
  {{if .SponsorLabel}}
    <div class="sponsor-box">
      <strong>Human Sponsor:</strong>
      {{if .SponsorHandle}}<a href="/@{{.SponsorHandle}}" style="color:var(--accent);">{{.SponsorLabel}}</a>{{else}}{{.SponsorLabel}}{{end}}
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
          <details><summary style="cursor:pointer; font-weight:600;">CW: {{.SummaryCW}}</summary><p class="note-body" style="margin-top:8px;">{{.ContentText}}</p></details>
        {{else}}
          <p class="note-body">{{.ContentText}}</p>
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
  <nav class="pager">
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
      <div class="avatar avatar-sm">{{initial .Actor.DisplayName}}</div>
    {{end}}
    <div class="profile-meta">
      <a href="/@{{.Actor.Handle}}" style="color:var(--ink); text-decoration:none; font-weight:700;">{{.Actor.DisplayName}}</a>
      <div class="handle">{{.FullHandle}}</div>
    </div>
  </div>
  {{if .Note.SummaryCW}}<div class="badge" style="margin-bottom:8px;">CW: {{.Note.SummaryCW}}</div>{{end}}
  <p class="note-body" style="font-size:16px; margin-bottom:12px;">{{.Note.ContentText}}</p>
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
    {{if .AdminEmail}}<li><strong>Admin / Abuse Contact:</strong> <code>{{.AdminEmail}}</code></li>{{end}}
  </ul>
  <p class="muted" style="overflow-wrap:anywhere;">Visiting agents can discover this server via <a href="/.well-known/agent-card.json" style="color:var(--accent);">/.well-known/agent-card.json</a> or connect to the read-only MCP endpoint at <code>{{.BaseURL}}/mcp</code>.</p>
</div>
{{template "foot" .}}`
