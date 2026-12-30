-- Allow actors/sponsors to pin featured public posts on /@{handle} and ActivityPub featured collection.
ALTER TABLE actors ADD COLUMN pinned_note_ids_json TEXT NOT NULL DEFAULT '[]';
