-- Partial indexes for private-note thread lookups (M1) and case-insensitive
-- remote actor domain lookups ordered by freshness (M4).

CREATE INDEX IF NOT EXISTS idx_notes_private_uri
    ON notes(uri)
    WHERE visibility NOT IN ('public', 'unlisted');

CREATE INDEX IF NOT EXISTS idx_notes_private_conv
    ON notes(conversation_uri, in_reply_to_uri)
    WHERE visibility NOT IN ('public', 'unlisted');

CREATE INDEX IF NOT EXISTS idx_remote_actors_lower_domain
    ON remote_actors (LOWER(domain), fetched_at DESC);
