package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
)

// TestFailJobSanitizesNULInvalidUTF8AndMidRuneTruncation reproduces Blocker 5:
// Remote error responses containing NUL bytes, invalid UTF-8 bytes, or >1000 multi-byte runes
// must update the queue row cleanly without PostgreSQL 22021 UTF-8 rejections.
func TestFailJobSanitizesNULInvalidUTF8AndMidRuneTruncation(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	seedActor(t, s, "actor_utf8")
	if err := s.EnqueueDeliveryJob(ctx, &DeliveryJob{
		ID:           "job-bad-utf8",
		LocalActorID: "actor_utf8",
		TargetInbox:  "https://remote.example/inbox",
		ActivityID:   "https://local/act/utf8",
		ActivityJSON: `{"type":"Create"}`,
	}); err != nil {
		t.Fatal(err)
	}

	claimed, err := s.ClaimDueDeliveryJobs(ctx, 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim failed: %v len=%d", err, len(claimed))
	}

	// Build a toxic remote response body with NUL, invalid UTF-8 sequences, and 450 4-byte emoji/CJK runes (>1200 bytes).
	toxicErr := "HTTP 404: bad\x00nul and invalid\xff\xfeutf8 " + strings.Repeat("日本語🚀", 300)
	if err := s.FailDeliveryJob(ctx, "job-bad-utf8", 1, time.Now().UTC(), "dead_letter", toxicErr); err != nil {
		t.Fatalf("FailDeliveryJob rejected toxic remote error text: %v", err)
	}

	summary, err := s.GetQueueSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Delivery.DeadLetter != 1 || len(summary.DeadLetters) != 1 {
		t.Fatalf("expected job in dead_letter, got %+v", summary)
	}
	storedErr := summary.DeadLetters[0].LastError
	if !utf8.ValidString(storedErr) {
		t.Fatalf("stored last_error is not valid UTF-8")
	}
	if strings.ContainsRune(storedErr, '\x00') {
		t.Fatalf("stored last_error still contains NUL byte")
	}
	if len([]rune(storedErr)) != 1000 {
		t.Fatalf("expected rune length 1000, got %d", len([]rune(storedErr)))
	}
}

// TestConcurrentMigrationsOnEmptyDatabase reproduces the concurrent startup collision:
// Multiple instances starting simultaneously on a fresh empty database must all succeed.
func TestConcurrentMigrationsOnEmptyDatabase(t *testing.T) {
	ctx := context.Background()
	admin := strings.TrimSpace(os.Getenv("AEGIS_TEST_POSTGRES_URL"))
	if admin == "" {
		admin = "postgres://postgres:aegis@127.0.0.1:55432/postgres?sslmode=disable"
	}
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	dbName := "aegis_race_mig_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	adminDB, err := sql.Open("pgx", admin)
	if err != nil {
		t.Fatal(err)
	}
	defer adminDB.Close()

	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE "+dbName); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = adminDB.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
	}()

	u.Path = "/" + dbName
	dsn := u.String()

	const replicas = 6
	errs := make(chan error, replicas)
	stores := make(chan *Store, replicas)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < replicas; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			st, err := Open(ctx, dsn)
			if err != nil {
				errs <- err
				return
			}
			stores <- st
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	close(stores)

	for st := range stores {
		_ = st.Close()
	}
	for err := range errs {
		t.Fatalf("concurrent startup migration failed: %v", err)
	}
}

// TestRestrictedOwnerRoleMigrationsAndRLSEnforcement verifies Blocker 6:
// A NOSUPERUSER NOBYPASSRLS database-owner role (as created by deploy/compose-postgres/init-app-role.sh)
// can run all startup migrations AND enforces FORCE ROW LEVEL SECURITY.
func TestRestrictedOwnerRoleMigrationsAndRLSEnforcement(t *testing.T) {
	ctx := context.Background()
	admin := strings.TrimSpace(os.Getenv("AEGIS_TEST_POSTGRES_URL"))
	if admin == "" {
		admin = "postgres://postgres:aegis@127.0.0.1:55432/postgres?sslmode=disable"
	}
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:10]
	roleName := "aegis_app_" + suffix
	dbName := "aegis_rls_" + suffix

	adminDB, err := sql.Open("pgx", admin)
	if err != nil {
		t.Fatal(err)
	}
	defer adminDB.Close()

	if _, err := adminDB.ExecContext(ctx, fmt.Sprintf("CREATE ROLE %s WITH LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE PASSWORD 'apppass'", roleName)); err != nil {
		t.Fatal(err)
	}
	if _, err := adminDB.ExecContext(ctx, fmt.Sprintf("CREATE DATABASE %s OWNER %s", dbName, roleName)); err != nil {
		_, _ = adminDB.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+roleName)
		t.Fatal(err)
	}
	defer func() {
		_, _ = adminDB.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_, _ = adminDB.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+roleName)
	}()

	appURL := *u
	appURL.User = url.UserPassword(roleName, "apppass")
	appURL.Path = "/" + dbName

	st, err := Open(ctx, appURL.String())
	if err != nil {
		t.Fatalf("Open as NOSUPERUSER NOBYPASSRLS owner failed: %v", err)
	}
	defer st.Close()

	enforced, detail, err := st.CheckRLSEnforcement(ctx)
	if err != nil {
		t.Fatalf("CheckRLSEnforcement error: %v", err)
	}
	if !enforced {
		t.Fatalf("expected RLS enforced for restricted owner role, got detail=%s", detail)
	}
}
