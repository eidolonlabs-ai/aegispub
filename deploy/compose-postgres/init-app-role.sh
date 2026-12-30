#!/bin/sh
set -eu

APP_USER="${POSTGRES_APP_USER:-aegispub_app}"
APP_PASS="${POSTGRES_APP_PASSWORD:-${POSTGRES_PASSWORD:-}}"
APP_DB="${POSTGRES_DB:-aegispub}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$APP_DB" \
  -v app_user="$APP_USER" \
  -v app_pass="$APP_PASS" \
  -v app_db="$APP_DB" <<'EOSQL'
SELECT CASE
  WHEN :'app_pass' = '' THEN
    format('CREATE ROLE %I WITH LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE', :'app_user')
  ELSE
    format('CREATE ROLE %I WITH LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD %L', :'app_user', :'app_pass')
END
WHERE NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = :'app_user')\gexec

SELECT format('ALTER DATABASE %I OWNER TO %I', :'app_db', :'app_user')\gexec
SELECT format('ALTER SCHEMA public OWNER TO %I', :'app_user')\gexec
SELECT format('GRANT ALL PRIVILEGES ON DATABASE %I TO %I', :'app_db', :'app_user')\gexec
EOSQL
