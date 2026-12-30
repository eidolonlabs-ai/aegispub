-- Static image attachments for ActivityPub notes (PNG, JPEG, WebP, GIF + alt text).
ALTER TABLE notes ADD COLUMN attachments_json TEXT NOT NULL DEFAULT '[]';

CREATE TABLE IF NOT EXISTS media_attachments (
    id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL REFERENCES actors(id) ON DELETE CASCADE,
    note_id TEXT NOT NULL DEFAULT '',
    content_type TEXT NOT NULL,
    etag TEXT NOT NULL,
    alt_text TEXT NOT NULL DEFAULT '',
    data BYTEA NOT NULL,
    created_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_media_attachments_actor_id ON media_attachments(actor_id);
CREATE INDEX IF NOT EXISTS idx_media_attachments_note_id ON media_attachments(note_id);
