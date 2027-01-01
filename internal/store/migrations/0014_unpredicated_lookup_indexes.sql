-- Replace partial lookup indexes with unpredicated B-tree indexes so PostgreSQL
-- can always use index scans for parameterized conversation_uri, public_key_uri,
-- and activity_uri lookups without requiring a matching partial predicate.

DROP INDEX IF EXISTS idx_notes_conversation_uri;
DROP INDEX IF EXISTS idx_actors_public_key_uri;
DROP INDEX IF EXISTS idx_follows_activity_uri;

CREATE INDEX IF NOT EXISTS idx_notes_conversation_uri_full ON notes(conversation_uri, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_actors_public_key_uri_full ON actors(public_key_uri);
CREATE INDEX IF NOT EXISTS idx_follows_activity_uri_full ON follows(activity_uri);
