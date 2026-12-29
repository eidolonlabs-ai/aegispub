// Package storetest opens an isolated store for tests: a fresh Postgres database per test when
// AEGIS_TEST_POSTGRES_URL is set (e.g. postgres://postgres:pw@localhost:55432/postgres?sslmode=disable),
// otherwise an in-memory SQLite database.
package storetest

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/eidolonlabs-ai/aegispub/internal/store"
)

// Open returns a migrated, isolated store that is dropped when the test ends.
func Open(ctx context.Context, t testing.TB) (*store.Store, error) {
	t.Helper()
	admin := os.Getenv("AEGIS_TEST_POSTGRES_URL")
	if admin == "" {
		return store.Open(ctx, ":memory:")
	}
	name := "aegis_test_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	adminDB, err := sql.Open("pgx", admin)
	if err != nil {
		return nil, err
	}
	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		adminDB.Close()
		return nil, fmt.Errorf("create test database: %w", err)
	}
	u, err := url.Parse(admin)
	if err != nil {
		adminDB.Close()
		return nil, err
	}
	u.Path = "/" + name
	st, err := store.Open(ctx, u.String())
	if err != nil {
		adminDB.Close()
		return nil, err
	}
	t.Cleanup(func() {
		_ = st.Close()
		_, _ = adminDB.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		_ = adminDB.Close()
	})
	return st, nil
}
