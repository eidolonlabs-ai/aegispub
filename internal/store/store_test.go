package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func seedActor(t *testing.T, s *Store, id string) {
	t.Helper()
	if err := s.CreateActor(context.Background(), &Actor{
		ID: id, Handle: id, Kind: "human", DisplayName: id,
		RSAPrivateKeyEnc: "v1:x", RSAPublicKeyPEM: "x", PublicKeyURI: "x#main-key",
		Governance: DefaultAgentGovernance(),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestClaimIsExclusiveAndLeasesExpire(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	seedActor(t, s, "actor1")
	for i := 0; i < 50; i++ {
		if err := s.EnqueueDeliveryJob(ctx, &DeliveryJob{ID: "job" + string(rune('A'+i%26)) + string(rune('a'+i/26)), LocalActorID: "actor1", TargetInbox: "https://x.example/inbox", ActivityID: "a", ActivityJSON: "{}"}); err != nil {
			t.Fatal(err)
		}
	}

	// Concurrent claimers must never receive the same job.
	var mu sync.Mutex
	seen := map[string]int{}
	var wg sync.WaitGroup
	for w := 0; w < 5; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				jobs, err := s.ClaimDueDeliveryJobs(ctx, 7, time.Hour)
				if err != nil {
					t.Error(err)
					return
				}
				if len(jobs) == 0 {
					return
				}
				mu.Lock()
				for _, j := range jobs {
					seen[j.ID]++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(seen) != 50 {
		t.Fatalf("claimed %d distinct jobs, want 50", len(seen))
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("job %s claimed %d times", id, n)
		}
	}

	// All jobs are leased for an hour: nothing more to claim.
	if jobs, _ := s.ClaimDueDeliveryJobs(ctx, 100, time.Hour); len(jobs) != 0 {
		t.Fatalf("leased jobs were claimed again: %d", len(jobs))
	}

	// A job whose lease expired (worker crashed) is claimable again.
	if err := s.EnqueueDeliveryJob(ctx, &DeliveryJob{ID: "crashy", LocalActorID: "actor1", TargetInbox: "https://x.example/inbox", ActivityID: "a", ActivityJSON: "{}"}); err != nil {
		t.Fatal(err)
	}
	if jobs, _ := s.ClaimDueDeliveryJobs(ctx, 1, time.Millisecond); len(jobs) != 1 {
		t.Fatal("expected to claim crashy")
	}
	time.Sleep(20 * time.Millisecond)
	jobs, _ := s.ClaimDueDeliveryJobs(ctx, 10, time.Hour)
	if len(jobs) != 1 || jobs[0].ID != "crashy" {
		t.Fatalf("expected expired lease to be reclaimed, got %+v", jobs)
	}
}

func TestPruneAndMigrationsIdempotent(t *testing.T) {
	ctx := context.Background()
	s, err := openTestStore(ctx, t)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.migrate(ctx); err != nil {
		t.Fatalf("re-running migrations must be a no-op: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, s.rebind(`INSERT INTO inbox_dedup (activity_id, received_at) VALUES (?, ?)`), "old", time.Now().UTC().Add(-8*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MarkActivitySeen(ctx, "new"); err != nil {
		t.Fatal(err)
	}

	// Verify Prune deletes >24h unattached orphan media, while preserving >24h media referenced by a pending supervised draft.
	seedActor(t, s, "draft_actor")
	if err := s.CreateSponsor(ctx, &Sponsor{ID: "sp_prune", DisplayName: "Prune Sponsor", Status: "active", MaxAgents: 5}); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().UTC().Add(-36 * time.Hour)
	if err := s.CreateMediaAttachment(ctx, &MediaAttachment{ID: "med-orphan", ActorID: "draft_actor", ContentType: "image/png", ETag: `"o"`, Data: []byte{1}, CreatedAt: oldTime}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateMediaAttachment(ctx, &MediaAttachment{ID: "med-pending-draft", ActorID: "draft_actor", ContentType: "image/png", ETag: `"d"`, Data: []byte{2}, CreatedAt: oldTime}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateDraftNote(ctx, &DraftNote{
		ID: "draft-keep", ActorID: "draft_actor", SponsorID: "sp_prune",
		Visibility: "public", ContentText: "weekend draft", MediaIDs: []string{"med-pending-draft"},
		Status: "pending_approval", CreatedAt: oldTime,
	}); err != nil {
		t.Fatal(err)
	}

	n, err := s.Prune(ctx)
	if err != nil || n != 2 {
		t.Fatalf("prune removed %d rows (err %v), want 2 (1 old dedup + 1 orphan media)", n, err)
	}
	if _, err := s.GetMediaAttachment(ctx, "med-orphan"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected orphan media to be pruned, got err=%v", err)
	}
	if _, err := s.GetMediaAttachment(ctx, "med-pending-draft"); err != nil {
		t.Fatalf("expected pending-draft media to survive Prune, got err=%v", err)
	}
}

func openTestStore(ctx context.Context, t *testing.T) (*Store, error) {
	t.Helper()
	admin := strings.TrimSpace(os.Getenv("AEGIS_TEST_POSTGRES_URL"))
	if admin == "" {
		admin = "postgres://postgres:aegis@127.0.0.1:55432/postgres?sslmode=disable"
	}
	u, err := url.Parse(admin)
	if err != nil || u.Scheme == "" {
		return nil, fmt.Errorf("AEGIS_TEST_POSTGRES_URL must be a postgres:// URL: %v", err)
	}
	redacted := u.Redacted()
	name := fmt.Sprintf("aegis_store_test_%d", time.Now().UnixNano())
	adminDB, err := sql.Open("pgx", admin)
	if err != nil {
		return nil, err
	}
	if _, err := adminDB.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		_ = adminDB.Close()
		return nil, fmt.Errorf("create test postgres database via %s: %w (start a local test container with: docker run -d --name aegispub-test-pg -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD=aegis postgres:16-alpine, or set AEGIS_TEST_POSTGRES_URL)", redacted, err)
	}
	u.Path = "/" + name
	s, err := Open(ctx, u.String())
	if err != nil {
		_, _ = adminDB.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		_ = adminDB.Close()
		return nil, err
	}
	t.Cleanup(func() {
		_ = s.Close()
		_, _ = adminDB.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		_ = adminDB.Close()
	})
	return s, nil
}
