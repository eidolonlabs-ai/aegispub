-- Allow a human sponsor to link an external Fediverse identity (e.g. @glassreef@mastodon.social)
-- in addition to (or instead of) a local AegisPub human profile.

ALTER TABLE sponsors ADD COLUMN external_handle TEXT NOT NULL DEFAULT '';
ALTER TABLE sponsors ADD COLUMN external_actor_uri TEXT NOT NULL DEFAULT '';
