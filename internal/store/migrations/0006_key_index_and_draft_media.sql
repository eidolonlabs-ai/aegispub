-- Index remote_actors(public_key_id) for inbound HTTP Signature verification,
-- index media_attachments(note_id, created_at) for orphan upload pruning,
-- and persist media_ids_json on supervised draft_notes.

CREATE INDEX IF NOT EXISTS idx_remote_actors_public_key_id ON remote_actors(public_key_id);
CREATE INDEX IF NOT EXISTS idx_media_attachments_orphan ON media_attachments(note_id, created_at);

ALTER TABLE draft_notes ADD COLUMN media_ids_json TEXT NOT NULL DEFAULT '[]';
