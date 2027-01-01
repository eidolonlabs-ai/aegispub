-- Cache remote actors' human-facing profile URL (ActivityPub actor `url`) so mention links
-- in outgoing Note HTML match Mastodon's `status.mentions[].url` lookup.
ALTER TABLE remote_actors ADD COLUMN profile_url TEXT NOT NULL DEFAULT '';
