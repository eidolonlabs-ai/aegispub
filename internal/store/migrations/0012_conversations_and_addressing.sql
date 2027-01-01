-- Add conversation threading and direct-addressing columns to notes, backfill conversation_uri,
-- and add indexes for conversation and inbox lookups.

ALTER TABLE notes ADD COLUMN IF NOT EXISTS conversation_uri TEXT NOT NULL DEFAULT '';
ALTER TABLE notes ADD COLUMN IF NOT EXISTS directly_addressed BOOLEAN NOT NULL DEFAULT TRUE;

-- Backfill top-level notes first.
UPDATE notes
SET conversation_uri = uri
WHERE conversation_uri = '' AND in_reply_to_uri = '';

-- Backfill replies by walking up stored ancestors (cycle-safe, depth-capped) to the conversation root URI.
WITH RECURSIVE walk(note_id, cur_uri, parent_uri, conv_uri, depth, visited) AS (
    SELECT id, uri, in_reply_to_uri, conversation_uri, 0, ARRAY[uri]
    FROM notes
    WHERE conversation_uri = ''
    UNION ALL
    SELECT w.note_id, p.uri, p.in_reply_to_uri, p.conversation_uri, w.depth + 1, w.visited || p.uri
    FROM walk w
    CROSS JOIN LATERAL (
        SELECT uri, in_reply_to_uri, conversation_uri
        FROM notes
        WHERE uri = w.parent_uri
        ORDER BY CASE direction WHEN 'outbound' THEN 0 WHEN 'local' THEN 1 ELSE 2 END, created_at ASC
        LIMIT 1
    ) p
    WHERE w.parent_uri <> ''
      AND w.conv_uri = ''
      AND w.depth < 50
      AND NOT (p.uri = ANY(w.visited))
),
resolved AS (
    SELECT DISTINCT ON (note_id)
        note_id,
        COALESCE(NULLIF(conv_uri, ''), NULLIF(parent_uri, ''), cur_uri) AS root_uri
    FROM walk
    ORDER BY note_id, depth DESC
)
UPDATE notes n
SET conversation_uri = r.root_uri
FROM resolved r
WHERE n.id = r.note_id AND n.conversation_uri = '';

CREATE INDEX IF NOT EXISTS idx_notes_recipient_conversation ON notes(recipient_actor_id, conversation_uri, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notes_local_conversation ON notes(local_actor_id, conversation_uri, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notes_recipient_addressed ON notes(recipient_actor_id, directly_addressed, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_follows_remote_dir ON follows(remote_actor_uri, direction, state);
