-- PostgreSQL Row-Level Security (RLS) defense-in-depth for multi-sponsor isolation.
-- Enforced automatically inside Store.WithSponsorScope(ctx, sponsorID, fn) via
-- SET LOCAL app.rls_bypass = 'off' and SET LOCAL app.sponsor_id = '<id>'.
-- Public federation, delivery workers, and admin routes operate with default bypass.

ALTER TABLE sponsors ENABLE ROW LEVEL SECURITY;
ALTER TABLE sponsors FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS sponsors_sponsor_isolation ON sponsors;
CREATE POLICY sponsors_sponsor_isolation ON sponsors
  USING (
    COALESCE(current_setting('app.rls_bypass', true), 'on') = 'on'
    OR id = current_setting('app.sponsor_id', true)
  )
  WITH CHECK (
    COALESCE(current_setting('app.rls_bypass', true), 'on') = 'on'
    OR id = current_setting('app.sponsor_id', true)
  );

ALTER TABLE actors ENABLE ROW LEVEL SECURITY;
ALTER TABLE actors FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS actors_sponsor_isolation ON actors;
CREATE POLICY actors_sponsor_isolation ON actors
  USING (
    COALESCE(current_setting('app.rls_bypass', true), 'on') = 'on'
    OR sponsor_id = current_setting('app.sponsor_id', true)
  )
  WITH CHECK (
    COALESCE(current_setting('app.rls_bypass', true), 'on') = 'on'
    OR sponsor_id = current_setting('app.sponsor_id', true)
  );

ALTER TABLE draft_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE draft_notes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS draft_notes_sponsor_isolation ON draft_notes;
CREATE POLICY draft_notes_sponsor_isolation ON draft_notes
  USING (
    COALESCE(current_setting('app.rls_bypass', true), 'on') = 'on'
    OR sponsor_id = current_setting('app.sponsor_id', true)
  )
  WITH CHECK (
    COALESCE(current_setting('app.rls_bypass', true), 'on') = 'on'
    OR sponsor_id = current_setting('app.sponsor_id', true)
  );

ALTER TABLE abuse_flags ENABLE ROW LEVEL SECURITY;
ALTER TABLE abuse_flags FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS abuse_flags_sponsor_isolation ON abuse_flags;
CREATE POLICY abuse_flags_sponsor_isolation ON abuse_flags
  USING (
    COALESCE(current_setting('app.rls_bypass', true), 'on') = 'on'
    OR EXISTS (
      SELECT 1 FROM actors a
      WHERE a.id = abuse_flags.target_actor_id
        AND a.sponsor_id = current_setting('app.sponsor_id', true)
    )
  )
  WITH CHECK (
    COALESCE(current_setting('app.rls_bypass', true), 'on') = 'on'
    OR EXISTS (
      SELECT 1 FROM actors a
      WHERE a.id = abuse_flags.target_actor_id
        AND a.sponsor_id = current_setting('app.sponsor_id', true)
    )
  );

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_events_sponsor_isolation ON audit_events;
CREATE POLICY audit_events_sponsor_isolation ON audit_events
  USING (
    COALESCE(current_setting('app.rls_bypass', true), 'on') = 'on'
    OR sponsor_id = current_setting('app.sponsor_id', true)
  )
  WITH CHECK (
    COALESCE(current_setting('app.rls_bypass', true), 'on') = 'on'
    OR sponsor_id = current_setting('app.sponsor_id', true)
  );
