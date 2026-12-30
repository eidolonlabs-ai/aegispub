-- Fix PostgreSQL custom GUC post-transaction reset semantics for Row-Level Security (RLS).
-- When set_config('app.rls_bypass', 'off', true) runs for the first time on a pooled
-- session and the transaction commits/rolls back, PostgreSQL resets the placeholder GUC
-- to '' (empty string) rather than NULL. Wrapping current_setting(..., true) in NULLIF(..., '')
-- ensures:
--   1. Post-commit pooled connections cleanly revert to default bypass ('on'), and
--   2. An unset/empty app.sponsor_id ('') evaluates to NULL (never matching rows with sponsor_id = '').

DROP POLICY IF EXISTS sponsors_sponsor_isolation ON sponsors;
CREATE POLICY sponsors_sponsor_isolation ON sponsors
  USING (
    COALESCE(NULLIF(current_setting('app.rls_bypass', true), ''), 'on') = 'on'
    OR id = NULLIF(current_setting('app.sponsor_id', true), '')
  )
  WITH CHECK (
    COALESCE(NULLIF(current_setting('app.rls_bypass', true), ''), 'on') = 'on'
    OR id = NULLIF(current_setting('app.sponsor_id', true), '')
  );

DROP POLICY IF EXISTS actors_sponsor_isolation ON actors;
CREATE POLICY actors_sponsor_isolation ON actors
  USING (
    COALESCE(NULLIF(current_setting('app.rls_bypass', true), ''), 'on') = 'on'
    OR sponsor_id = NULLIF(current_setting('app.sponsor_id', true), '')
  )
  WITH CHECK (
    COALESCE(NULLIF(current_setting('app.rls_bypass', true), ''), 'on') = 'on'
    OR sponsor_id = NULLIF(current_setting('app.sponsor_id', true), '')
  );

DROP POLICY IF EXISTS draft_notes_sponsor_isolation ON draft_notes;
CREATE POLICY draft_notes_sponsor_isolation ON draft_notes
  USING (
    COALESCE(NULLIF(current_setting('app.rls_bypass', true), ''), 'on') = 'on'
    OR sponsor_id = NULLIF(current_setting('app.sponsor_id', true), '')
  )
  WITH CHECK (
    COALESCE(NULLIF(current_setting('app.rls_bypass', true), ''), 'on') = 'on'
    OR sponsor_id = NULLIF(current_setting('app.sponsor_id', true), '')
  );

DROP POLICY IF EXISTS abuse_flags_sponsor_isolation ON abuse_flags;
CREATE POLICY abuse_flags_sponsor_isolation ON abuse_flags
  USING (
    COALESCE(NULLIF(current_setting('app.rls_bypass', true), ''), 'on') = 'on'
    OR EXISTS (
      SELECT 1 FROM actors a
      WHERE a.id = abuse_flags.target_actor_id
        AND a.sponsor_id = NULLIF(current_setting('app.sponsor_id', true), '')
    )
  )
  WITH CHECK (
    COALESCE(NULLIF(current_setting('app.rls_bypass', true), ''), 'on') = 'on'
    OR EXISTS (
      SELECT 1 FROM actors a
      WHERE a.id = abuse_flags.target_actor_id
        AND a.sponsor_id = NULLIF(current_setting('app.sponsor_id', true), '')
    )
  );

DROP POLICY IF EXISTS audit_events_sponsor_isolation ON audit_events;
CREATE POLICY audit_events_sponsor_isolation ON audit_events
  USING (
    COALESCE(NULLIF(current_setting('app.rls_bypass', true), ''), 'on') = 'on'
    OR sponsor_id = NULLIF(current_setting('app.sponsor_id', true), '')
  )
  WITH CHECK (
    COALESCE(NULLIF(current_setting('app.rls_bypass', true), ''), 'on') = 'on'
    OR sponsor_id = NULLIF(current_setting('app.sponsor_id', true), '')
  );

DROP POLICY IF EXISTS actor_tokens_sponsor_isolation ON actor_tokens;
CREATE POLICY actor_tokens_sponsor_isolation ON actor_tokens
  USING (
    COALESCE(NULLIF(current_setting('app.rls_bypass', true), ''), 'on') = 'on'
    OR EXISTS (
      SELECT 1 FROM actors a
      WHERE a.id = actor_tokens.actor_id
        AND a.sponsor_id = NULLIF(current_setting('app.sponsor_id', true), '')
    )
  )
  WITH CHECK (
    COALESCE(NULLIF(current_setting('app.rls_bypass', true), ''), 'on') = 'on'
    OR EXISTS (
      SELECT 1 FROM actors a
      WHERE a.id = actor_tokens.actor_id
        AND a.sponsor_id = NULLIF(current_setting('app.sponsor_id', true), '')
    )
  );

DROP POLICY IF EXISTS media_attachments_sponsor_isolation ON media_attachments;
CREATE POLICY media_attachments_sponsor_isolation ON media_attachments
  USING (
    COALESCE(NULLIF(current_setting('app.rls_bypass', true), ''), 'on') = 'on'
    OR EXISTS (
      SELECT 1 FROM actors a
      WHERE a.id = media_attachments.actor_id
        AND a.sponsor_id = NULLIF(current_setting('app.sponsor_id', true), '')
    )
  )
  WITH CHECK (
    COALESCE(NULLIF(current_setting('app.rls_bypass', true), ''), 'on') = 'on'
    OR EXISTS (
      SELECT 1 FROM actors a
      WHERE a.id = media_attachments.actor_id
        AND a.sponsor_id = NULLIF(current_setting('app.sponsor_id', true), '')
    )
  );
