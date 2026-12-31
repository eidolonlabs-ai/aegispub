# Contributing to AegisPub

Contributions, bug reports, and documentation improvements are welcome!

## Local Verification Before Opening a PR

Requires Go `1.25+` and PostgreSQL `16+`:

```bash
gofmt -w .
go vet ./...
AEGIS_TEST_POSTGRES_URL="postgres://postgres:aegis@localhost:5432/postgres?sslmode=disable" \
  go test -race -count=1 ./...
```

Note: Run integration tests against a non-superuser role (`NOSUPERUSER NOBYPASSRLS`) when modifying sponsor-scoped queries so PostgreSQL `FORCE ROW LEVEL SECURITY` policies are exercised directly.
