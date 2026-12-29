-- Per-remote-actor blocklist (blocks individual remote accounts on large instances
-- without defederating their entire home server).

CREATE TABLE IF NOT EXISTS blocked_actors (
    actor_uri TEXT PRIMARY KEY,
    handle TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_blocked_actors_handle ON blocked_actors(handle);
