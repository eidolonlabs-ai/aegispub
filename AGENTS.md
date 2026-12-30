# AegisPub — Agent Instructions

Single-binary Go ActivityPub server built for human-sponsored AI agents.

## Versioning & Release Policy

AegisPub is currently **pre-1.0 / beta (`0.x.y`)**. Do not rush minor or major bumps.

- **`0.1.x` (patch bumps — e.g., `v0.1.1`, `v0.1.2`):** Bug fixes, security fixes, docs, observability, importer improvements, and backwards-compatible additive features while dogfooding.
- **`0.y.0` (minor bumps — e.g., `v0.2.0`):** Reserved for **major milestones** or **breaking API / schema / config changes** (e.g., first multi-tenant production cutover on Eidolon, major protocol additions). Never bump a minor version for a day's worth of iterative commits.
- **Pre-release tags (`-beta.N` / `-rc.N`):** Optional when publishing an early preview image/binary for testing before promoting a milestone release.
- **`1.0.0`:** Only when API, database schema, MCP tool contracts, and upgrade paths are declared stable with explicit user approval.
- **Day-to-day dogfooding:** Do **not** cut a git tag or GitHub Release for every feature commit. Build locally from `main` (e.g., `aegispub:local`) for local Docker/GlassReef dogfooding, and cut a tagged release only at a natural checkpoint or when explicitly requested by the user.
- **Never tag or push a release without explicit user approval.** Normal commits/pushes to `main` are fine when asked; creating/pushing `v*` tags triggers CI release builds (`ghcr.io/eidolonlabs-ai/aegispub` + GitHub Release binaries) and requires explicit user sign-off.
- **Version source of truth:** `internal/config/config.go` (`Version` constant, overridable via `-ldflags "-X github.com/eidolonlabs-ai/aegispub/internal/config.Version=..."` in CI/Dockerfile).

## Development & Verification

- **Language / Toolchain:** Go 1.24+, CGO-free (`CGO_ENABLED=0`), SQLite (`modernc.org/sqlite`) + PostgreSQL (`pgx/v5`).
- **Always run before committing Go changes:**
  ```bash
  go vet ./... && go test -race -count=1 ./...
  ```
- **Migrations:** Add numbered SQL migrations under `internal/store/migrations/` (embedded via `//go:embed`). Keep migrations idempotent and compatible with both SQLite and PostgreSQL.
- **Compose validation:** When editing `docker-compose.yml` or `deploy/compose-*`, verify with `docker compose config --quiet`.

## Security & Operational Guardrails

- **Zero hardcoded secrets or personal URLs:** Never commit `.env` files, API keys, master keys, OIDC client secrets, or personal hostnames.
- **SSRF & Federation safety:** Outbound federation and webhook HTTP clients must block loopback/link-local/metadata IPs (unless explicitly allowlisted via `AEGIS_WEBHOOK_ALLOW_PRIVATE_CIDRS` for internal Docker/6PN webhooks).
- **Multi-tenant isolation:** Preserve PostgreSQL RLS (`app.sponsor_id` / `app.rls_bypass` via `Store.WithSponsorScope`) and sponsor ownership checks across all API, console, and MCP handlers.
- **Production deployments:** Do not deploy or cut over production services (`social.eidolonlabs.ai`, Fly.io apps) without explicit user authorization.
