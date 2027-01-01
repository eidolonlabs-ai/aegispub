package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Job queues (delivery_jobs, webhook_deliveries, inbox_queue) share one claiming scheme:
// a row is claimed by moving it to in_flight with a lease (locked_until) using PostgreSQL
// FOR UPDATE SKIP LOCKED so any number of instances can claim concurrently without overlap.
// Rows whose lease expired (a worker crashed mid-job) are claimable again.

func (s *Store) claimSQL(table, cols string) string {
	inner := fmt.Sprintf(`SELECT id FROM %s
		WHERE (status = 'pending' AND next_attempt_at <= ?) OR (status = 'in_flight' AND locked_until < ?)
		ORDER BY next_attempt_at ASC LIMIT ? FOR UPDATE SKIP LOCKED`, table)
	return s.rebind(fmt.Sprintf(`UPDATE %s SET status = 'in_flight', locked_until = ?, updated_at = ?
		WHERE id IN (%s) RETURNING %s`, table, inner, cols))
}

func (s *Store) claimArgs(limit int, lease time.Duration) []any {
	now := time.Now().UTC()
	return []any{now.Add(lease), now, now, now, limit}
}

const deliveryCols = `id, local_actor_id, target_inbox, activity_id, activity_json, attempt, max_attempts, next_attempt_at, last_error, status, created_at, updated_at`

// ClaimDueDeliveryJobs atomically claims up to limit due (or lease-expired) outbound delivery jobs.
func (s *Store) ClaimDueDeliveryJobs(ctx context.Context, limit int, lease time.Duration) ([]*DeliveryJob, error) {
	rows, err := s.q(ctx).QueryContext(ctx, s.claimSQL("delivery_jobs", deliveryCols), s.claimArgs(limit, lease)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DeliveryJob
	for rows.Next() {
		var j DeliveryJob
		if err := rows.Scan(&j.ID, &j.LocalActorID, &j.TargetInbox, &j.ActivityID, &j.ActivityJSON,
			&j.Attempt, &j.MaxAttempts, &j.NextAttemptAt, &j.LastError, &j.Status, &j.CreatedAt, &j.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, &j)
	}
	return out, rows.Err()
}

const webhookCols = `id, actor_id, sponsor_id, event_type, target_url, secret_enc, payload_json, attempt, max_attempts, next_attempt_at, last_error, status, created_at, updated_at`

// ClaimDueWebhookDeliveries atomically claims up to limit due (or lease-expired) webhook deliveries.
func (s *Store) ClaimDueWebhookDeliveries(ctx context.Context, limit int, lease time.Duration) ([]*WebhookDelivery, error) {
	rows, err := s.q(ctx).QueryContext(ctx, s.claimSQL("webhook_deliveries", webhookCols), s.claimArgs(limit, lease)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*WebhookDelivery
	for rows.Next() {
		var w WebhookDelivery
		if err := rows.Scan(&w.ID, &w.ActorID, &w.SponsorID, &w.EventType, &w.TargetURL, &w.SecretEnc, &w.PayloadJSON,
			&w.Attempt, &w.MaxAttempts, &w.NextAttemptAt, &w.LastError, &w.Status, &w.CreatedAt, &w.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, &w)
	}
	return out, rows.Err()
}

const inboxCols = `id, remote_actor_uri, target_handle, activity_json, attempt, max_attempts, next_attempt_at, last_error, status, created_at, updated_at`

// EnqueueInboxItem stores a verified inbound activity for asynchronous processing.
func (s *Store) EnqueueInboxItem(ctx context.Context, it *InboxItem) error {
	now := time.Now().UTC()
	it.CreatedAt, it.UpdatedAt = now, now
	if it.NextAttemptAt.IsZero() {
		it.NextAttemptAt = now
	} else {
		it.NextAttemptAt = it.NextAttemptAt.UTC()
	}
	if it.MaxAttempts <= 0 {
		it.MaxAttempts = 5
	}
	it.Status = "pending"
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(`INSERT INTO inbox_queue (id, remote_actor_uri, target_handle, activity_json, attempt, max_attempts, next_attempt_at, last_error, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		it.ID, it.RemoteActorURI, it.TargetHandle, it.ActivityJSON, it.Attempt, it.MaxAttempts, it.NextAttemptAt, it.LastError, it.Status, it.CreatedAt, it.UpdatedAt)
	return err
}

// EnqueueVerifiedInboxActivity atomically deduplicates activityID and enqueues item (if non-nil)
// inside one transaction so a failed enqueue never permanently drops retries via inbox_dedup.
func (s *Store) EnqueueVerifiedInboxActivity(ctx context.Context, activityID string, item *InboxItem) (duplicate bool, err error) {
	err = s.WithTx(ctx, func(txCtx context.Context) error {
		if activityID != "" {
			first, err := s.MarkActivitySeen(txCtx, activityID)
			if err != nil {
				return err
			}
			if !first {
				duplicate = true
				return nil
			}
		}
		if item != nil {
			return s.EnqueueInboxItem(txCtx, item)
		}
		return nil
	})
	return duplicate, err
}

// ClaimDueInboxItems atomically claims up to limit due (or lease-expired) inbox items.
func (s *Store) ClaimDueInboxItems(ctx context.Context, limit int, lease time.Duration) ([]*InboxItem, error) {
	rows, err := s.q(ctx).QueryContext(ctx, s.claimSQL("inbox_queue", inboxCols), s.claimArgs(limit, lease)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*InboxItem
	for rows.Next() {
		var it InboxItem
		if err := rows.Scan(&it.ID, &it.RemoteActorURI, &it.TargetHandle, &it.ActivityJSON, &it.Attempt, &it.MaxAttempts,
			&it.NextAttemptAt, &it.LastError, &it.Status, &it.CreatedAt, &it.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, &it)
	}
	return out, rows.Err()
}

func (s *Store) completeJob(ctx context.Context, table, id string) error {
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(fmt.Sprintf(`UPDATE %s SET status = 'delivered', locked_until = NULL, updated_at = ? WHERE id = ?`, table)), time.Now().UTC(), id)
	return err
}

// SanitizeQueueError cleans remote error strings so PostgreSQL TEXT updates never fail on NUL bytes,
// invalid UTF-8 sequences, or mid-rune byte slicing.
func SanitizeQueueError(raw string, maxRunes int) string {
	if maxRunes <= 0 {
		maxRunes = 1000
	}
	clean := strings.ToValidUTF8(raw, "\uFFFD")
	clean = strings.ReplaceAll(clean, "\x00", "")
	if len(clean) <= maxRunes {
		return clean
	}
	runes := []rune(clean)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return clean
}

func (s *Store) failJob(ctx context.Context, table, id string, attempt int, next time.Time, status, lastErr string) error {
	next = next.UTC()
	lastErr = SanitizeQueueError(lastErr, 1000)
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(fmt.Sprintf(
		`UPDATE %s SET attempt = ?, next_attempt_at = ?, status = ?, last_error = ?, locked_until = NULL, updated_at = ? WHERE id = ?`, table)),
		attempt, next, status, lastErr, time.Now().UTC(), id)
	return err
}

// deferJob returns a claimed job to pending without counting an attempt (e.g. host circuit open).
func (s *Store) deferJob(ctx context.Context, table, id string, until time.Time) error {
	until = until.UTC()
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(fmt.Sprintf(
		`UPDATE %s SET status = 'pending', next_attempt_at = ?, locked_until = NULL, updated_at = ? WHERE id = ?`, table)),
		until, time.Now().UTC(), id)
	return err
}

func (s *Store) CompleteDeliveryJob(ctx context.Context, id string) error {
	return s.completeJob(ctx, "delivery_jobs", id)
}
func (s *Store) FailDeliveryJob(ctx context.Context, id string, attempt int, next time.Time, status, lastErr string) error {
	return s.failJob(ctx, "delivery_jobs", id, attempt, next, status, lastErr)
}
func (s *Store) DeferDeliveryJob(ctx context.Context, id string, until time.Time) error {
	return s.deferJob(ctx, "delivery_jobs", id, until)
}

// ReleaseDeferredDeliveries resets next_attempt_at to now for pending delivery jobs that were
// deferred while an actor was paused or agents were globally frozen. Jobs in long transport
// exponential backoff (next_attempt_at > now+6m with non-empty last_error) are preserved.
func (s *Store) ReleaseDeferredDeliveries(ctx context.Context, localActorID string) error {
	now := time.Now().UTC()
	deferWindow := now.Add(6 * time.Minute)
	if id := strings.TrimSpace(localActorID); id != "" {
		_, err := s.q(ctx).ExecContext(ctx, s.rebind(
			`UPDATE delivery_jobs SET next_attempt_at = ?, updated_at = ?
			 WHERE local_actor_id = ?
			   AND status = 'pending'
			   AND next_attempt_at > ?
			   AND (next_attempt_at <= ? OR last_error = '')`),
			now, now, id, now, deferWindow)
		return err
	}
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE delivery_jobs SET next_attempt_at = ?, updated_at = ?
		 WHERE status = 'pending'
		   AND next_attempt_at > ?
		   AND (next_attempt_at <= ? OR last_error = '')
		   AND local_actor_id IN (SELECT id FROM actors WHERE kind = 'agent' AND status = 'active')`),
		now, now, now, deferWindow)
	return err
}

// SupersedePendingActorUpdateDeliveries removes queued Update(Actor) deliveries for an actor
// before enqueuing the newest snapshot so rapid profile edits coalesce per follower inbox.
func (s *Store) SupersedePendingActorUpdateDeliveries(ctx context.Context, localActorID, activityPrefix string) error {
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`DELETE FROM delivery_jobs WHERE local_actor_id = ? AND status = 'pending' AND activity_id LIKE ?`),
		localActorID, activityPrefix+"%")
	return err
}
func (s *Store) CompleteWebhookDelivery(ctx context.Context, id string) error {
	return s.completeJob(ctx, "webhook_deliveries", id)
}
func (s *Store) FailWebhookDelivery(ctx context.Context, id string, attempt int, next time.Time, status, lastErr string) error {
	return s.failJob(ctx, "webhook_deliveries", id, attempt, next, status, lastErr)
}
func (s *Store) DeferWebhookDelivery(ctx context.Context, id string, until time.Time) error {
	return s.deferJob(ctx, "webhook_deliveries", id, until)
}
func (s *Store) CompleteInboxItem(ctx context.Context, id string) error {
	return s.completeJob(ctx, "inbox_queue", id)
}
func (s *Store) FailInboxItem(ctx context.Context, id string, attempt int, next time.Time, status, lastErr string) error {
	return s.failJob(ctx, "inbox_queue", id, attempt, next, status, lastErr)
}
func (s *Store) DeferInboxItem(ctx context.Context, id string, until time.Time) error {
	return s.deferJob(ctx, "inbox_queue", id, until)
}

// --- Avatars (kept out of the hot actors row) ---

func (s *Store) PutAvatar(ctx context.Context, actorID, contentType, etag string, data []byte) error {
	_, err := s.q(ctx).ExecContext(ctx, s.rebind(`INSERT INTO actor_avatars (actor_id, content_type, etag, data, updated_at) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(actor_id) DO UPDATE SET content_type = excluded.content_type, etag = excluded.etag, data = excluded.data, updated_at = excluded.updated_at`),
		actorID, contentType, etag, data, time.Now().UTC())
	return err
}

func (s *Store) GetAvatar(ctx context.Context, actorID string) (contentType, etag string, data []byte, err error) {
	err = s.q(ctx).QueryRowContext(ctx, s.rebind(`SELECT content_type, etag, data FROM actor_avatars WHERE actor_id = ?`), actorID).Scan(&contentType, &etag, &data)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return
}

// --- Pruning (keeps queue, dedup, and unattached orphan media tables bounded) ---

// Prune deletes old dedup records, unattached orphan media uploads (excluding media referenced
// by supervised drafts still awaiting sponsor decision), and finished jobs. Audit events are never pruned here.
func (s *Store) Prune(ctx context.Context) (int64, error) {
	now := time.Now().UTC()
	stmts := []struct {
		q    string
		args []any
	}{
		{`DELETE FROM inbox_dedup WHERE received_at < ?`, []any{now.Add(-7 * 24 * time.Hour)}},
		{`DELETE FROM media_attachments
			WHERE note_id = ''
			  AND created_at < ?
			  AND NOT EXISTS (
				SELECT 1 FROM draft_notes dn
				WHERE (dn.status = 'pending_approval' OR dn.status LIKE 'claiming:%')
				  AND dn.media_ids_json LIKE '%' || '"' || media_attachments.id || '"' || '%'
			  )`, []any{now.Add(-24 * time.Hour)}},
	}
	for _, table := range []string{"delivery_jobs", "webhook_deliveries", "inbox_queue"} {
		stmts = append(stmts,
			struct {
				q    string
				args []any
			}{fmt.Sprintf(`DELETE FROM %s WHERE status = 'delivered' AND updated_at < ?`, table), []any{now.Add(-3 * 24 * time.Hour)}},
			struct {
				q    string
				args []any
			}{fmt.Sprintf(`DELETE FROM %s WHERE status = 'dead_letter' AND updated_at < ?`, table), []any{now.Add(-30 * 24 * time.Hour)}},
		)
	}
	var total int64
	for _, st := range stmts {
		res, err := s.q(ctx).ExecContext(ctx, s.rebind(st.q), st.args...)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}

// --- Anti-pester and contact history (governance) ---

// LastInboundFrom returns when senderURI last sent a note to the local recipient (zero if never).
func (s *Store) LastInboundFrom(ctx context.Context, recipientActorID, senderURI string) (time.Time, error) {
	var t time.Time
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(`SELECT created_at FROM notes
		WHERE recipient_actor_id = ? AND actor_uri = ? AND direction IN ('inbound', 'local')
		ORDER BY created_at DESC LIMIT 1`), recipientActorID, senderURI).Scan(&t)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	return t, err
}

// LastInboundInConversation returns when senderURI last sent a note to recipientActorID
// within conversationURI (zero if never).
func (s *Store) LastInboundInConversation(ctx context.Context, recipientActorID, conversationURI, senderURI string) (time.Time, error) {
	conv := strings.TrimSpace(conversationURI)
	if conv == "" {
		return time.Time{}, nil
	}
	var t time.Time
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(`SELECT created_at FROM notes
		WHERE recipient_actor_id = ? AND conversation_uri = ? AND actor_uri = ? AND direction IN ('inbound', 'local')
		ORDER BY created_at DESC LIMIT 1`), recipientActorID, conv, senderURI).Scan(&t)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	return t, err
}

// CountDirectMentionsSince counts direct notes from the local actor that mention handle after since.
func (s *Store) CountDirectMentionsSince(ctx context.Context, localActorID, handle string, since time.Time) (int, error) {
	return s.CountDirectMentionsAliasesSince(ctx, localActorID, "", []string{handle}, since)
}

// CountDirectMentionsInConversationSince counts outbound direct notes from localActorID
// within conversationURI that mention targetHandle after since.
func (s *Store) CountDirectMentionsInConversationSince(ctx context.Context, localActorID, conversationURI, targetHandle string, since time.Time) (int, error) {
	conv := strings.TrimSpace(conversationURI)
	if conv == "" {
		return 0, nil
	}
	return s.CountDirectMentionsAliasesSince(ctx, localActorID, conv, []string{targetHandle}, since)
}

// CountDirectMentionsAliasesSince counts distinct outbound direct notes from localActorID
// mentioning any of handles (normalized with or without leading '@') after since (UTC).
// When conversationURI is non-empty, the count is scoped to that conversation; otherwise it is global.
func (s *Store) CountDirectMentionsAliasesSince(ctx context.Context, localActorID, conversationURI string, handles []string, since time.Time) (int, error) {
	seen := make(map[string]bool, len(handles))
	normHandles := make([]string, 0, len(handles))
	for _, h := range handles {
		norm := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(h)), "@")
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		normHandles = append(normHandles, norm)
	}
	if len(normHandles) == 0 {
		return 0, nil
	}
	escRepl := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	args := []any{localActorID}
	q := `SELECT COUNT(DISTINCT id) FROM notes WHERE local_actor_id = ? AND direction = 'outbound' AND visibility = 'direct'`
	if conv := strings.TrimSpace(conversationURI); conv != "" {
		q += ` AND conversation_uri = ?`
		args = append(args, conv)
	}
	likeConds := make([]string, 0, len(normHandles))
	for _, norm := range normHandles {
		escWithAt := escRepl.Replace("@" + norm)
		escNoAt := escRepl.Replace(norm)
		likeConds = append(likeConds, `(mentions_json LIKE ? ESCAPE '\' OR mentions_json LIKE ? ESCAPE '\')`)
		args = append(args, `%"`+escWithAt+`"%`, `%"`+escNoAt+`"%`)
	}
	q += ` AND (` + strings.Join(likeConds, " OR ") + `) AND created_at > ?`
	args = append(args, since.UTC())
	var n int
	err := s.q(ctx).QueryRowContext(ctx, s.rebind(q), args...).Scan(&n)
	return n, err
}

// EnqueueDeliveryJobs inserts many delivery jobs in one transaction (fan-out of a single post).
func (s *Store) EnqueueDeliveryJobs(ctx context.Context, jobs []*DeliveryJob) error {
	if len(jobs) == 0 {
		return nil
	}
	q := s.rebind(`INSERT INTO delivery_jobs (id, local_actor_id, target_inbox, activity_id, activity_json, attempt, max_attempts, next_attempt_at, last_error, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 0, ?, ?, '', 'pending', ?, ?)`)
	return s.WithTx(ctx, func(txCtx context.Context) error {
		now := time.Now().UTC()
		querier := s.q(txCtx)
		for _, j := range jobs {
			if j.MaxAttempts <= 0 {
				j.MaxAttempts = 8
			}
			nextAt := now
			if !j.NextAttemptAt.IsZero() {
				nextAt = j.NextAttemptAt.UTC()
			}
			if _, err := querier.ExecContext(txCtx, q, j.ID, j.LocalActorID, j.TargetInbox, j.ActivityID, j.ActivityJSON, j.MaxAttempts, nextAt, now, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// FollowerInbox is a deduplicated delivery target for an actor's accepted followers.
type FollowerInbox struct {
	Inbox  string
	Domain string
}

// ListFollowerInboxes returns distinct follower inboxes (shared inbox preferred) in one query.
func (s *Store) ListFollowerInboxes(ctx context.Context, localActorID string) ([]FollowerInbox, error) {
	rows, err := s.q(ctx).QueryContext(ctx, s.rebind(`SELECT DISTINCT
			CASE WHEN ra.shared_inbox_uri <> '' THEN ra.shared_inbox_uri ELSE ra.inbox_uri END, ra.domain
		FROM follows f JOIN remote_actors ra ON ra.uri = f.remote_actor_uri
		WHERE f.local_actor_id = ? AND f.direction = 'inbound' AND f.state = 'accepted'`), localActorID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FollowerInbox
	for rows.Next() {
		var fi FollowerInbox
		if err := rows.Scan(&fi.Inbox, &fi.Domain); err != nil {
			return nil, err
		}
		if fi.Inbox != "" {
			out = append(out, fi)
		}
	}
	return out, rows.Err()
}

// ListLocalFollowerIDs returns the IDs of active local actors who have an accepted follow of localActorID.
func (s *Store) ListLocalFollowerIDs(ctx context.Context, localActorID string) ([]string, error) {
	if strings.TrimSpace(localActorID) == "" {
		return []string{}, nil
	}
	rows, err := s.q(ctx).QueryContext(ctx, s.rebind(`SELECT id FROM (
		SELECT a.id
		FROM follows f
		JOIN actors a
		  ON a.status = 'active'
		 AND a.public_key_uri IN (f.remote_actor_uri || '#main-key', f.remote_actor_uri || '/main-key')
		WHERE f.local_actor_id = ?
		  AND f.direction = 'inbound'
		  AND f.state = 'accepted'
		  AND a.id <> ?
		UNION
		SELECT a.id
		FROM follows f
		JOIN follows f_out
		  ON f.activity_uri <> ''
		 AND f_out.activity_uri = f.activity_uri
		 AND f_out.direction = 'outbound'
		 AND f_out.state = 'accepted'
		JOIN actors a
		  ON a.id = f_out.local_actor_id
		 AND a.status = 'active'
		JOIN actors target_a
		  ON target_a.id = f.local_actor_id
		 AND target_a.public_key_uri IN (f_out.remote_actor_uri || '#main-key', f_out.remote_actor_uri || '/main-key')
		WHERE f.local_actor_id = ?
		  AND f.direction = 'inbound'
		  AND f.state = 'accepted'
		  AND a.id <> ?
	) sub
	ORDER BY id ASC`), localActorID, localActorID, localActorID, localActorID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// ListLocalFollowersOfRemote returns all active local actors with an accepted outbound follow of remoteActorURI.
func (s *Store) ListLocalFollowersOfRemote(ctx context.Context, remoteActorURI string) ([]*Actor, error) {
	uri := strings.TrimSpace(remoteActorURI)
	if uri == "" {
		return []*Actor{}, nil
	}
	q := s.rebind(`SELECT ` + actorSelectColsQualified + `
		FROM follows f
		JOIN actors a ON a.id = f.local_actor_id
		WHERE f.remote_actor_uri = ? AND f.direction = 'outbound' AND f.state = 'accepted' AND a.status = 'active'
		ORDER BY a.handle ASC`)
	rows, err := s.q(ctx).QueryContext(ctx, q, uri)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*Actor, 0)
	for rows.Next() {
		a, err := scanActorScanner(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// QueueCounts holds status counts for a single durable background queue.
type QueueCounts struct {
	Pending    int `json:"pending"`
	Processing int `json:"processing"`
	Completed  int `json:"completed"`
	DeadLetter int `json:"dead_letter"`
}

// DeadLetterItem summarizes a dead-lettered outbound delivery or webhook job for operator triage.
type DeadLetterItem struct {
	Kind      string    `json:"kind"` // delivery | webhook
	ID        string    `json:"id"`
	Target    string    `json:"target"`
	Attempt   int       `json:"attempt"`
	LastError string    `json:"last_error"`
	UpdatedAt time.Time `json:"updated_at"`
}

// QueueSummary summarizes health across ActivityPub delivery, inbound inbox, and webhook queues.
type QueueSummary struct {
	Delivery    QueueCounts      `json:"delivery"`
	Inbox       QueueCounts      `json:"inbox"`
	Webhook     QueueCounts      `json:"webhook"`
	DeadLetters []DeadLetterItem `json:"dead_letters"`
}

// GetQueueSummary returns status counts across all background queues plus up to 25 recent dead-letter items.
func (s *Store) GetQueueSummary(ctx context.Context) (*QueueSummary, error) {
	sum := &QueueSummary{DeadLetters: []DeadLetterItem{}}
	countTable := func(table string, doneStatuses ...string) (QueueCounts, error) {
		var qc QueueCounts
		rows, err := s.q(ctx).QueryContext(ctx, `SELECT status, COUNT(*) FROM `+table+` GROUP BY status`)
		if err != nil {
			return qc, err
		}
		defer rows.Close()
		doneSet := map[string]bool{}
		for _, ds := range doneStatuses {
			doneSet[ds] = true
		}
		for rows.Next() {
			var st string
			var n int
			if err := rows.Scan(&st, &n); err != nil {
				return qc, err
			}
			switch {
			case st == "pending":
				qc.Pending += n
			case st == "in_flight" || st == "processing":
				qc.Processing += n
			case st == "dead_letter":
				qc.DeadLetter += n
			case doneSet[st]:
				qc.Completed += n
			}
		}
		return qc, rows.Err()
	}

	var err error
	if sum.Delivery, err = countTable("delivery_jobs", "delivered"); err != nil {
		return nil, err
	}
	if sum.Inbox, err = countTable("inbox_queue", "delivered"); err != nil {
		return nil, err
	}
	if sum.Webhook, err = countTable("webhook_deliveries", "delivered"); err != nil {
		return nil, err
	}

	scanDL := func(kind, q string) {
		rows, err := s.q(ctx).QueryContext(ctx, q)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var it DeadLetterItem
			it.Kind = kind
			if rows.Scan(&it.ID, &it.Target, &it.Attempt, &it.LastError, &it.UpdatedAt) == nil {
				sum.DeadLetters = append(sum.DeadLetters, it)
			}
		}
	}
	scanDL("delivery", `SELECT id, target_inbox, attempt, last_error, updated_at FROM delivery_jobs WHERE status = 'dead_letter' ORDER BY updated_at DESC LIMIT 15`)
	scanDL("webhook", `SELECT id, target_url, attempt, last_error, updated_at FROM webhook_deliveries WHERE status = 'dead_letter' ORDER BY updated_at DESC LIMIT 10`)
	return sum, nil
}

// RetryDeadLetter resets a dead-lettered delivery or webhook job back to pending for immediate retry.
func (s *Store) RetryDeadLetter(ctx context.Context, kind, id string) (bool, error) {
	var table string
	switch kind {
	case "delivery":
		table = "delivery_jobs"
	case "webhook":
		table = "webhook_deliveries"
	default:
		return false, fmt.Errorf("unsupported queue kind %q", kind)
	}
	now := time.Now().UTC()
	res, err := s.q(ctx).ExecContext(ctx, s.rebind(
		`UPDATE `+table+` SET status = 'pending', attempt = 0, next_attempt_at = ?, last_error = '', updated_at = ? WHERE id = ? AND status = 'dead_letter'`),
		now, now, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
