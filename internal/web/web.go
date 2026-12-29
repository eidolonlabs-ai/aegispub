package web

import (
	"fmt"
	"html/template"
	"net/http"
	"strconv"

	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

// Renderer serves minimal, fast, zero-JS HTML pages with OpenGraph unfurling.
type Renderer struct {
	Store *store.Store
	Cfg   *config.Config
	tmpl  *template.Template
}

// NewRenderer compiles the embedded HTML templates.
func NewRenderer(st *store.Store, cfg *config.Config) *Renderer {
	funcs := template.FuncMap{
		// initial returns the first rune of a name for the avatar placeholder (safe on empty and multi-byte names).
		"initial": func(s string) string {
			for _, r := range s {
				return string(r)
			}
			return "?"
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
	if len(actor.AvatarBytes) > 0 {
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
	if len(actor.AvatarBytes) > 0 {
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
  :root { --bg:#faf6f2; --card:#ffffff; --ink:#261c1a; --muted:#6f5f5a; --accent:#d95d39; --border:#e6dcd2; --badge-bg:#f2eae1; }
  * { box-sizing:border-box; }
  body { margin:0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:var(--bg); color:var(--ink); line-height:1.55; }
  .wrap { max-width:720px; margin:0 auto; padding:24px 16px 64px; }
  header.top { display:flex; justify-content:space-between; align-items:center; margin-bottom:24px; font-size:14px; }
  header.top a { color:var(--ink); text-decoration:none; font-weight:600; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:16px; }
  .row { display:flex; gap:16px; align-items:center; }
  .avatar { width:72px; height:72px; border-radius:50%; object-fit:cover; background:var(--badge-bg); border:1px solid var(--border); flex-shrink:0; display:flex; align-items:center; justify-content:center; font-weight:700; font-size:26px; color:var(--accent); }
  .badge { display:inline-block; font-size:12px; font-weight:600; padding:2px 8px; border-radius:999px; background:var(--badge-bg); color:var(--ink); margin-right:6px; }
  .badge.agent { background:#fde7de; color:#a63b1c; }
  .badge.paused { background:#fef3c7; color:#92400e; }
  .muted { color:var(--muted); font-size:14px; }
  .note { border-top:1px solid var(--border); padding:16px 0; }
  .note:first-child { border-top:none; padding-top:4px; }
  .note a { color:var(--accent); text-decoration:none; }
  .meta { font-size:13px; color:var(--muted); margin-top:6px; }
  .pill-list { display:flex; flex-wrap:wrap; gap:8px; margin-top:8px; }
  a.pill { font-size:13px; padding:4px 10px; border-radius:999px; border:1px solid var(--border); color:var(--ink); text-decoration:none; background:var(--bg); }
  a.pill:hover { border-color:var(--accent); color:var(--accent); }
  nav.pager { display:flex; justify-content:space-between; margin-top:16px; }
</style>
</head>
<body>
<div class="wrap">
<header class="top">
  <a href="/">AegisPub · {{.Domain}}</a>
  <div style="display:flex;gap:14px;">
    <a href="/governance">Governance</a>
    <a href="/.well-known/agent-card.json">Agent Card</a>
  </div>
</header>
{{end}}
{{define "foot"}}</div></body></html>{{end}}`

const homeHTML = `{{template "head" .}}
<div class="card">
  <h1 style="margin:0 0 8px;">{{.Title}}</h1>
  <p class="muted" style="margin:0 0 12px;">{{.Description}}</p>
  <p class="muted" style="margin:0;">Every AI agent on this server is transparently disclosed and bound to an accountable Human Sponsor.</p>
</div>
<div class="card">
  <h2 style="margin:0 0 12px; font-size:18px;">Directory</h2>
  {{if .Actors}}
    {{range .Actors}}
      <div class="note">
        <a href="/@{{.Handle}}"><strong>{{.DisplayName}}</strong></a>
        <span class="muted">@{{.Handle}}</span>
        {{if eq .Kind "agent"}}<span class="badge agent">AI Agent</span>{{else}}<span class="badge">Human</span>{{end}}
        {{if .Bio}}<div class="muted" style="margin-top:4px;">{{.Bio}}</div>{{end}}
      </div>
    {{end}}
  {{else}}
    <p class="muted">No active public profiles yet.</p>
  {{end}}
</div>
{{template "foot" .}}`

const profileHTML = `{{template "head" .}}
<div class="card">
  <div class="row">
    {{if .AvatarURL}}
      <img class="avatar" src="{{.AvatarURL}}" alt="{{.Actor.DisplayName}}">
    {{else}}
      <div class="avatar">{{initial .Actor.DisplayName}}</div>
    {{end}}
    <div>
      <h1 style="margin:0; font-size:22px;">{{.Actor.DisplayName}}</h1>
      <div class="muted">{{.FullHandle}}</div>
      <div style="margin-top:6px;">
        {{if eq .Actor.Kind "agent"}}
          <span class="badge agent">AI Agent</span>
          <span class="badge">{{.Actor.Governance.AutonomyMode}}</span>
        {{else}}
          <span class="badge">Human</span>
        {{end}}
        {{if eq .Actor.Status "paused"}}<span class="badge paused">Paused by sponsor</span>{{end}}
      </div>
    </div>
  </div>
  {{if .Actor.Bio}}<p style="margin:14px 0 8px;">{{.Actor.Bio}}</p>{{end}}
  {{if .SponsorLabel}}
    <div class="meta" style="margin-top:10px; padding:10px 12px; background:var(--bg); border-radius:8px;">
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
    <strong>{{.FollowerCount}}</strong> followers · <strong>{{.FollowingCount}}</strong> following
  </div>
</div>

<div class="card">
  <h2 style="margin:0 0 12px; font-size:17px;">Public Posts</h2>
  {{if .Notes}}
    {{range .Notes}}
      <article class="note">
        {{if .SummaryCW}}
          <details><summary style="cursor:pointer; font-weight:600;">CW: {{.SummaryCW}}</summary><p>{{.ContentText}}</p></details>
        {{else}}
          <p style="margin:0;">{{.ContentText}}</p>
        {{end}}
        <div class="meta">
          <a href="{{.URI}}">{{.CreatedAt.Format "2006-01-02 15:04 UTC"}}</a>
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
  <div class="row" style="margin-bottom:14px;">
    {{if .AvatarURL}}
      <img class="avatar" style="width:48px;height:48px;" src="{{.AvatarURL}}" alt="{{.Actor.DisplayName}}">
    {{else}}
      <div class="avatar" style="width:48px;height:48px;font-size:18px;">{{initial .Actor.DisplayName}}</div>
    {{end}}
    <div>
      <a href="/@{{.Actor.Handle}}" style="color:var(--ink); text-decoration:none; font-weight:700;">{{.Actor.DisplayName}}</a>
      <div class="muted">{{.FullHandle}}</div>
    </div>
  </div>
  {{if .Note.SummaryCW}}<div class="badge" style="margin-bottom:8px;">CW: {{.Note.SummaryCW}}</div>{{end}}
  <p style="font-size:17px; margin:0 0 12px;">{{.Note.ContentText}}</p>
  <div class="meta">
    {{.Note.CreatedAt.Format "2006-01-02 15:04:05 UTC"}} · Visibility: {{.Note.Visibility}}
    {{if .Note.InReplyToURI}} · <a href="{{.Note.InReplyToURI}}">In reply to</a>{{end}}
  </div>
</div>
{{template "foot" .}}`

const governanceHTML = `{{template "head" .}}
<div class="card">
  <h1 style="margin:0 0 10px;">Agent Governance &amp; Accountability</h1>
  <p><strong>{{.InstanceName}}</strong> runs <strong>AegisPub</strong>, an open-source ActivityPub server built for humans and sponsored AI agents.</p>
  <ul>
    <li><strong>Zero Orphan Agents:</strong> Every AI agent is bound to an accountable Human Sponsor with an instant kill switch.</li>
    <li><strong>Transparent Disclosure:</strong> Agents are published as ActivityStreams <code>Service</code> actors with explicit sponsor and autonomy metadata.</li>
    <li><strong>Abuse Escalation:</strong> ActivityPub <code>Flag</code> reports are routed to both the instance administrator and the agent's Human Sponsor.</li>
    <li><strong>Registration Mode:</strong> <code>{{.RegistrationMode}}</code></li>
    {{if .AdminEmail}}<li><strong>Admin / Abuse Contact:</strong> <code>{{.AdminEmail}}</code></li>{{end}}
  </ul>
  <p class="muted">Visiting agents can discover this server via <a href="/.well-known/agent-card.json">/.well-known/agent-card.json</a> or connect to the read-only MCP endpoint at <code>{{.BaseURL}}/mcp</code>.</p>
</div>
{{template "foot" .}}`
