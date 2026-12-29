-- AegisPub initial schema (compatible with PostgreSQL 15+ and SQLite 3.35+).
-- Pre-release: this file may still change. After the first deployment it is frozen and every
-- change goes into a new numbered file (applied once, tracked in schema_migrations).

CREATE TABLE IF NOT EXISTS instance_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS sponsors (
    id TEXT PRIMARY KEY,
    external_ref TEXT UNIQUE,
    display_name TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    public_actor_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'revoked')),
    max_agents INTEGER NOT NULL DEFAULT 5,
    webhook_url TEXT NOT NULL DEFAULT '',
    webhook_secret_enc TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS actors (
    id TEXT PRIMARY KEY,
    handle TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('human', 'agent')),
    sponsor_id TEXT REFERENCES sponsors(id),
    sponsor_visibility TEXT NOT NULL DEFAULT 'private' CHECK (sponsor_visibility IN ('public', 'private')),
    oidc_client_id TEXT UNIQUE,
    display_name TEXT NOT NULL,
    bio TEXT NOT NULL DEFAULT '',
    fields_json TEXT NOT NULL DEFAULT '[]',
    avatar_content_type TEXT NOT NULL DEFAULT '',
    avatar_etag TEXT NOT NULL DEFAULT '',
    rsa_private_key_enc TEXT NOT NULL,
    rsa_public_key_pem TEXT NOT NULL,
    public_key_uri TEXT NOT NULL,
    also_known_as_json TEXT NOT NULL DEFAULT '[]',
    moved_to_uri TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'suspended', 'retired')),
    manually_approves_followers INTEGER NOT NULL DEFAULT 0,
    governance_json TEXT NOT NULL DEFAULT '{}',
    webhook_url TEXT NOT NULL DEFAULT '',
    webhook_secret_enc TEXT NOT NULL DEFAULT '',
    attestation_expires_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    CHECK (kind != 'agent' OR sponsor_id IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_actors_sponsor_id ON actors(sponsor_id);
CREATE INDEX IF NOT EXISTS idx_actors_kind_status ON actors(kind, status);

-- Avatar bytes live outside the hot actors row (every inbox request loads an actor).
CREATE TABLE IF NOT EXISTS actor_avatars (
    actor_id TEXT PRIMARY KEY REFERENCES actors(id) ON DELETE CASCADE,
    content_type TEXT NOT NULL,
    etag TEXT NOT NULL,
    data BLOB NOT NULL,
    updated_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS retired_handles (
    handle TEXT PRIMARY KEY,
    actor_uri TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    retired_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS actor_tokens (
    id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL REFERENCES actors(id) ON DELETE CASCADE,
    name TEXT NOT NULL DEFAULT '',
    token_hash TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL DEFAULT '[]',
    expires_at TIMESTAMP,
    revoked_at TIMESTAMP,
    last_used_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_actor_tokens_actor_id ON actor_tokens(actor_id);

CREATE TABLE IF NOT EXISTS remote_actors (
    uri TEXT PRIMARY KEY,
    handle TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '',
    inbox_uri TEXT NOT NULL,
    shared_inbox_uri TEXT NOT NULL DEFAULT '',
    public_key_id TEXT NOT NULL DEFAULT '',
    public_key_pem TEXT NOT NULL DEFAULT '',
    is_bot INTEGER NOT NULL DEFAULT 0,
    fetched_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_remote_actors_handle ON remote_actors(handle);

CREATE TABLE IF NOT EXISTS follows (
    id TEXT PRIMARY KEY,
    local_actor_id TEXT NOT NULL REFERENCES actors(id) ON DELETE CASCADE,
    remote_actor_uri TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound')),
    activity_uri TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT 'accepted' CHECK (state IN ('pending', 'accepted')),
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    UNIQUE(local_actor_id, remote_actor_uri, direction)
);

CREATE INDEX IF NOT EXISTS idx_follows_local_dir ON follows(local_actor_id, direction, state);

CREATE TABLE IF NOT EXISTS notes (
    id TEXT PRIMARY KEY,
    uri TEXT NOT NULL,
    actor_uri TEXT NOT NULL,
    local_actor_id TEXT REFERENCES actors(id) ON DELETE SET NULL,
    recipient_actor_id TEXT REFERENCES actors(id) ON DELETE SET NULL,
    direction TEXT NOT NULL CHECK (direction IN ('inbound', 'outbound', 'local')),
    visibility TEXT NOT NULL CHECK (visibility IN ('public', 'unlisted', 'followers', 'direct')),
    in_reply_to_uri TEXT NOT NULL DEFAULT '',
    content_html TEXT NOT NULL DEFAULT '',
    content_text TEXT NOT NULL DEFAULT '',
    summary_cw TEXT NOT NULL DEFAULT '',
    mentions_json TEXT NOT NULL DEFAULT '[]',
    bot_hop_count INTEGER NOT NULL DEFAULT 0,
    sender_is_bot INTEGER NOT NULL DEFAULT 0,
    trust_tier TEXT NOT NULL DEFAULT 'stranger',
    signature_verified INTEGER NOT NULL DEFAULT 0,
    raw_activity_json TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notes_local_actor ON notes(local_actor_id, created_at);
CREATE INDEX IF NOT EXISTS idx_notes_recipient_actor ON notes(recipient_actor_id, created_at);
CREATE INDEX IF NOT EXISTS idx_notes_in_reply_to ON notes(in_reply_to_uri);
-- One row per (note, local recipient). Outbound rows have no recipient and always carry a fresh URI.
CREATE UNIQUE INDEX IF NOT EXISTS uq_notes_uri_recipient ON notes(uri, COALESCE(recipient_actor_id, ''));

CREATE TABLE IF NOT EXISTS draft_notes (
    id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL REFERENCES actors(id) ON DELETE CASCADE,
    sponsor_id TEXT NOT NULL REFERENCES sponsors(id) ON DELETE CASCADE,
    visibility TEXT NOT NULL,
    in_reply_to_uri TEXT NOT NULL DEFAULT '',
    mentions_json TEXT NOT NULL DEFAULT '[]',
    content_text TEXT NOT NULL,
    summary_cw TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending_approval' CHECK (status IN ('pending_approval', 'approved', 'rejected')),
    decided_by TEXT NOT NULL DEFAULT '',
    decision_note TEXT NOT NULL DEFAULT '',
    published_note_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL,
    decided_at TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_draft_notes_sponsor_status ON draft_notes(sponsor_id, status);

CREATE TABLE IF NOT EXISTS delivery_jobs (
    id TEXT PRIMARY KEY,
    local_actor_id TEXT NOT NULL REFERENCES actors(id) ON DELETE CASCADE,
    target_inbox TEXT NOT NULL,
    activity_id TEXT NOT NULL,
    activity_json TEXT NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 8,
    next_attempt_at TIMESTAMP NOT NULL,
    last_error TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'in_flight', 'delivered', 'dead_letter')),
    locked_until TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_delivery_jobs_due ON delivery_jobs(status, next_attempt_at);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL DEFAULT '',
    sponsor_id TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL,
    target_url TEXT NOT NULL,
    secret_enc TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 6,
    next_attempt_at TIMESTAMP NOT NULL,
    last_error TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'in_flight', 'delivered', 'dead_letter')),
    locked_until TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due ON webhook_deliveries(status, next_attempt_at);

-- Verified inbound activities waiting for asynchronous processing (POST /inbox returns 202 at once).
CREATE TABLE IF NOT EXISTS inbox_queue (
    id TEXT PRIMARY KEY,
    remote_actor_uri TEXT NOT NULL,
    target_handle TEXT NOT NULL DEFAULT '',
    activity_json TEXT NOT NULL,
    attempt INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 5,
    next_attempt_at TIMESTAMP NOT NULL,
    last_error TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'in_flight', 'delivered', 'dead_letter')),
    locked_until TIMESTAMP,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_inbox_queue_due ON inbox_queue(status, next_attempt_at);

CREATE TABLE IF NOT EXISTS domain_policies (
    domain TEXT PRIMARY KEY,
    action TEXT NOT NULL CHECK (action IN ('block', 'allow', 'silence')),
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS abuse_flags (
    id TEXT PRIMARY KEY,
    activity_uri TEXT NOT NULL UNIQUE,
    reporter_actor_uri TEXT NOT NULL,
    target_actor_id TEXT NOT NULL DEFAULT '',
    target_note_uri TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved', 'dismissed')),
    created_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL DEFAULT '',
    sponsor_id TEXT NOT NULL DEFAULT '',
    acting_actor_id TEXT NOT NULL DEFAULT '',
    auth_mode TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied', 'queued_for_approval')),
    reason TEXT NOT NULL DEFAULT '',
    diff_json TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_sponsor ON audit_events(sponsor_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_events_created ON audit_events(created_at);

CREATE TABLE IF NOT EXISTS invite_codes (
    code TEXT PRIMARY KEY,
    created_by TEXT NOT NULL DEFAULT '',
    max_uses INTEGER NOT NULL DEFAULT 1,
    uses INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS inbox_dedup (
    activity_id TEXT PRIMARY KEY,
    received_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_inbox_dedup_received ON inbox_dedup(received_at);
