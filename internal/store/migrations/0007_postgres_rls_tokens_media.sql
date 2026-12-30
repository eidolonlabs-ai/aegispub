-- Extend PostgreSQL Row-Level Security (RLS) to actor_tokens and media_attachments
-- so sponsor-scoped transactions enforce tenant isolation across agent credentials and media.

ALTER TABLE actor_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE actor_tokens FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS actor_tokens_sponsor_isolation ON actor_tokens;
CREATE POLICY actor_tokens_sponsor_isolation ON actor_tokens
  USING (
    COALESCE(current_setting('app.rls_bypass', true), 'on') = 'on'
    OR EXISTS (
      SELECT 1 FROM actors a
      WHERE a.id = actor_tokens.actor_id
        AND a.sponsor_id = current_setting('app.sponsor_id', true)
    )
  )
  WITH CHECK (
    COALESCE(current_setting('app.rls_bypass', true), 'on') = 'on'
    OR EXISTS (
      SELECT 1 FROM actors a
      WHERE a.id = actor_tokens.actor_id
        AND a.sponsor_id = current_setting('app.sponsor_id', true)
    )
  );

ALTER TABLE media_attachments ENABLE ROW LEVEL SECURITY;
ALTER TABLE media_attachments FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS media_attachments_sponsor_isolation ON media_attachments;
CREATE POLICY media_attachments_sponsor_isolation ON media_attachments
  USING (
    COALESCE(current_setting('app.rls_bypass', true), 'on') = 'on'
    OR EXISTS (
      SELECT 1 FROM actors a
      WHERE a.id = media_attachments.actor_id
        AND a.sponsor_id = current_setting('app.sponsor_id', true)
    )
  )
  WITH CHECK (
    COALESCE(current_setting('app.rls_bypass', true), 'on') = 'on'
    OR EXISTS (
      SELECT 1 FROM actors a
      WHERE a.id = media_attachments.actor_id
        AND a.sponsor_id = current_setting('app.sponsor_id', true)
    )
  );
