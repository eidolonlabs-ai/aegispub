-- Indexes for opaque conversation_uri thread lookups, local follower resolution via
-- public_key_uri, and outbound/inbound follow correlation via activity_uri.

CREATE INDEX IF NOT EXISTS idx_notes_conversation_uri ON notes(conversation_uri, created_at ASC) WHERE conversation_uri <> '';
CREATE INDEX IF NOT EXISTS idx_actors_public_key_uri ON actors(public_key_uri) WHERE public_key_uri <> '';
CREATE INDEX IF NOT EXISTS idx_follows_activity_uri ON follows(activity_uri) WHERE activity_uri <> '';
