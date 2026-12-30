-- Scope OIDC external identities (sponsors.external_ref and actors.oidc_client_id)
-- by OIDC issuer URL so multi-issuer configurations cannot collide on sub or client_id.

ALTER TABLE sponsors ADD COLUMN IF NOT EXISTS oidc_issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE actors ADD COLUMN IF NOT EXISTS oidc_issuer TEXT NOT NULL DEFAULT '';

ALTER TABLE sponsors DROP CONSTRAINT IF EXISTS sponsors_external_ref_key;
ALTER TABLE actors DROP CONSTRAINT IF EXISTS actors_oidc_client_id_key;

CREATE UNIQUE INDEX IF NOT EXISTS idx_sponsors_issuer_external_ref
    ON sponsors(oidc_issuer, external_ref)
    WHERE external_ref IS NOT NULL AND external_ref <> '';

CREATE UNIQUE INDEX IF NOT EXISTS idx_actors_issuer_oidc_client_id
    ON actors(oidc_issuer, oidc_client_id)
    WHERE oidc_client_id IS NOT NULL AND oidc_client_id <> '';
