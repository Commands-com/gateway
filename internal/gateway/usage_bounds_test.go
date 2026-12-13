package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"oss-commands-gateway/internal/config"
)

func TestSampledUsageSnapshotsAreBoundedAndCoalescedBehindBlockedWriter(t *testing.T) {
	var active, maxActive atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	var startedOnce, releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		if _, update := body["UpdateExpression"]; update {
			n := active.Add(1)
			for {
				old := maxActive.Load()
				if n <= old || maxActive.CompareAndSwap(old, n) {
					break
				}
			}
			startedOnce.Do(func() { close(started) })
			<-release
			active.Add(-1)
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	client := dynamodb.New(dynamodb.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(srv.URL),
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, nil
		}),
		RetryMaxAttempts: 1,
	})
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1}, rdb, client)
	t.Cleanup(func() {
		unblock()
		svc.Close()
	})
	// A small service-local capacity makes the cardinality assertion fast;
	// production uses usageSnapshotQueueSize.
	svc.snapshots.mu.Lock()
	svc.snapshots.capacity = 16
	svc.snapshots.mu.Unlock()

	day := "2026-08-28"
	svc.enqueueUsageSnapshotWrite("blocked-owner", day, 1, 1, 1, false)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		unblock()
		svc.Close()
		t.Fatal("sampled snapshot writer did not start")
	}

	// Thousands of boundary crossings for one hot key occupy one slot and the
	// last version wins. Distinct keys stop at the configured bound.
	for version := int64(2); version <= 2_001; version++ {
		svc.enqueueUsageSnapshotWrite("hot-owner", day, version, version, version, false)
	}
	for i := 0; i < 24; i++ {
		version := int64(3_000 + i)
		svc.enqueueUsageSnapshotWrite("owner-"+string(rune('a'+i)), day, 1, version, version, false)
	}

	// A persisted correction for an older version makes durability sticky but
	// must not replace the newer coalesced counters.
	if !svc.snapshots.enqueue(usageSnapshotIntent{
		UserID: "hot-owner", Day: day, MessagesToday: 1, TotalMessages: 1, Version: 1,
	}, true) {
		unblock()
		svc.Close()
		t.Fatal("durable work for an already queued key must coalesce")
	}
	svc.snapshots.mu.Lock()
	pendingCount := len(svc.snapshots.pending)
	hot, hotFound := svc.snapshots.pending[usageSnapshotWorkKey(usageSnapshotIntent{UserID: "hot-owner", Day: day})]
	svc.snapshots.mu.Unlock()
	if pendingCount > 16 {
		t.Fatalf("snapshot queue exceeded its bound: got %d want <= 16", pendingCount)
	}
	if !hotFound || hot.intent.Version != 2_001 || !hot.durable {
		t.Fatalf("hot key did not coalesce to newest version with sticky durability: found=%v work=%+v", hotFound, hot)
	}
	if got := maxActive.Load(); got != 1 {
		t.Fatalf("blocked snapshots created concurrent Dynamo writers: got %d want 1", got)
	}

	closed := make(chan struct{})
	go func() {
		svc.Close()
		close(closed)
	}()
	unblock()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("snapshot worker did not stop after the blocked writer was released")
	}
}

func TestMemoryUsageMapsExpireAndFailClosedAtBounds(t *testing.T) {
	svc := newUsageService(&config.Config{IdempotencyTTLSeconds: 300}, nil, nil)
	t.Cleanup(svc.Close)
	svc.memoryMaxUsers = 3
	svc.memoryMaxDailyEntries = 5
	now := time.Date(2026, 8, 28, 23, 59, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }

	receipts := make(map[string]*usageReservation)
	for _, userID := range []string{"u1", "u2", "u3"} {
		res, _, err := svc.tryConsumeMessage(context.Background(), userID, 1, 0, "")
		if err != nil {
			t.Fatalf("seed %s: %v", userID, err)
		}
		receipts[userID] = res
	}
	if _, _, err := svc.tryConsumeMessage(context.Background(), "u4", 1, 0, ""); !errors.Is(err, ErrUsageUnavailable) {
		t.Fatalf("a fourth live owner must fail closed at the user bound, got %v", err)
	}

	// A charged day remains refundable after midnight for the full configured
	// idempotency/recovery horizon.
	now = time.Date(2026, 8, 29, 0, 2, 0, 0, time.UTC)
	if err := svc.refundMessage(context.Background(), receipts["u1"]); err != nil {
		t.Fatalf("cross-midnight refund inside retention horizon: %v", err)
	}
	svc.mu.RLock()
	retained, retainedOK := svc.dailyByUserDay[usageMemoryDayKey("u1", "2026-08-28")]
	svc.mu.RUnlock()
	if !retainedOK || retained.Count != 0 || !retained.RetainUntil.After(now) {
		t.Fatalf("charged day was not retained through recovery horizon: ok=%v entry=%+v", retainedOK, retained)
	}

	// Old users/days are removed lazily once their horizon passes, admitting
	// new owners without ever evicting live quota state.
	now = time.Date(2026, 8, 29, 0, 8, 0, 0, time.UTC)
	for _, userID := range []string{"u4", "u5", "u6"} {
		if _, _, err := svc.tryConsumeMessage(context.Background(), userID, 1, 0, ""); err != nil {
			t.Fatalf("charge after old entries expired for %s: %v", userID, err)
		}
	}
	if got := len(svc.usageByUser); got != 3 {
		t.Fatalf("expired users were not pruned: got %d want 3", got)
	}
	if got := len(svc.dailyByUserDay); got != 3 {
		t.Fatalf("expired charged days were not pruned: got %d want 3", got)
	}

	// On the next injected day, yesterday's three entries remain refundable.
	// Only two new day entries fit; the third fails closed until the old-day
	// recovery horizon expires, then succeeds after lazy pruning.
	now = time.Date(2026, 8, 30, 0, 1, 0, 0, time.UTC)
	for _, userID := range []string{"u4", "u5"} {
		if _, _, err := svc.tryConsumeMessage(context.Background(), userID, 1, 0, ""); err != nil {
			t.Fatalf("new-day charge for %s: %v", userID, err)
		}
	}
	if _, _, err := svc.tryConsumeMessage(context.Background(), "u6", 1, 0, ""); !errors.Is(err, ErrUsageUnavailable) {
		t.Fatalf("charged-day bound must fail closed while yesterday is retained, got %v", err)
	}
	if got := len(svc.dailyByUserDay); got > svc.memoryMaxDailyEntries {
		t.Fatalf("charged-day map exceeded bound: got %d cap %d", got, svc.memoryMaxDailyEntries)
	}

	now = time.Date(2026, 8, 30, 0, 6, 0, 0, time.UTC)
	if _, _, err := svc.tryConsumeMessage(context.Background(), "u6", 1, 0, ""); err != nil {
		t.Fatalf("new-day charge after prior-day horizon expired: %v", err)
	}
	if got := len(svc.usageByUser); got > svc.memoryMaxUsers {
		t.Fatalf("user map exceeded bound: got %d cap %d", got, svc.memoryMaxUsers)
	}
	if got := len(svc.dailyByUserDay); got != 3 {
		t.Fatalf("prior-day entries were not pruned after horizon: got %d want 3", got)
	}
}

func TestMemoryInterleavedChargesAcrossMidnight(t *testing.T) {
	s := newUsageService(&config.Config{}, nil, nil)
	t.Cleanup(s.Close)
	ctx := t.Context()
	const uid = "metered-owner"
	before := time.Date(2026, 12, 11, 23, 59, 59, 0, time.UTC)
	now := before
	s.now = func() time.Time { return now }
	first, _, err := s.tryConsumeMessageAt(ctx, uid, 1, 2, "old-msg", before)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	if _, _, err := s.tryConsumeMessageAt(ctx, uid, 1, 1, "today", now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.tryConsumeAttachmentBytesAt(ctx, uid, 100, 100, "bytes", now); err != nil {
		t.Fatal(err)
	}
	// The previous day's POST resumes its second reservation after both
	// of today's meters have reached their limits.
	oldBytes, _, err := s.tryConsumeAttachmentBytesAt(ctx, uid, 24, 100, "old-bytes", before)
	if err != nil {
		t.Fatal(err)
	}
	assertToday := func(total int64) {
		t.Helper()
		usage := s.readCurrentMessageUsage(ctx, uid)
		if usage.MessagesToday != 1 || usage.TotalMessages != total || s.readCurrentAttachmentBytes(ctx, uid) != 100 {
			t.Fatalf("today's counters changed: %+v", usage)
		}
		if _, _, err := s.tryConsumeMessageAt(ctx, uid, 1, 1, "extra", now); !errors.Is(err, errUsageLimitExceeded) {
			t.Fatalf("expected message limit, got %v", err)
		}
		if _, _, err := s.tryConsumeAttachmentBytesAt(ctx, uid, 1, 100, "extra-bytes", now); err == nil {
			t.Fatal("byte limit was reset")
		}
	}
	assertToday(2)
	if err := s.refundUsage(ctx, first, oldBytes); err != nil {
		t.Fatal(err)
	}
	assertToday(1)
	// A later reservation pinned to yesterday must see yesterday's refund.
	if _, got, err := s.tryConsumeMessageAt(ctx, uid, 1, 1, "prior", before); err != nil || got != 1 {
		t.Fatalf("prior day got %d, %v", got, err)
	}
	if _, got, err := s.tryConsumeAttachmentBytesAt(ctx, uid, 100, 100, "prior-bytes", before); err != nil || got != 100 {
		t.Fatalf("prior day bytes got %d, %v", got, err)
	}
	assertToday(2)
}

func TestMemoryRefundCapacityTracksRecoveryHorizon(t *testing.T) {
	for _, horizon := range []time.Duration{5 * time.Minute, 17 * time.Minute} {
		t.Run(horizon.String(), func(t *testing.T) {
			cfg := &config.Config{}
			if horizon > 5*time.Minute {
				cfg.IdempotencyTTLSeconds = int(horizon / time.Second)
			}
			s := newUsageService(cfg, nil, nil)
			t.Cleanup(s.Close)
			ctx := t.Context()
			s.memoryMaxRefunds = 1
			now := time.Date(2026, 8, 28, 12, 0, 0, 0, time.UTC)
			s.now = func() time.Time { return now }
			reserve := func() (*usageReservation, *usageReservation) {
				t.Helper()
				msg, _, err := s.tryConsumeMessage(ctx, "owner", 1, 0, "")
				if err != nil {
					t.Fatal(err)
				}
				payload, _, err := s.tryConsumeAttachmentBytes(ctx, "owner", 20, 0, "")
				if err != nil {
					t.Fatal(err)
				}
				return msg, payload
			}
			first, firstBytes := reserve()
			if err := s.refundUsage(ctx, first, firstBytes); err != nil {
				t.Fatal(err)
			}
			now = now.Add(horizon - time.Second)
			second, secondBytes := reserve()
			if err := s.refundUsage(ctx, first, firstBytes); err != nil {
				t.Fatalf("live replay at capacity: %v", err)
			}
			if err := s.refundUsage(ctx, second, secondBytes); !errors.Is(err, ErrUsageUnavailable) {
				t.Fatalf("live outcome was evicted: %v", err)
			}
			now = now.Add(time.Second)
			if err := s.refundUsage(ctx, first, firstBytes); !isAmbiguousUsageError(err) {
				t.Fatalf("stale receipt should fail closed after outcome expiry: %v", err)
			}
			if got := s.readCurrentMessageUsage(ctx, "owner"); got.MessagesToday != 1 || got.TotalMessages != 1 ||
				s.readCurrentAttachmentBytes(ctx, "owner") != 20 {
				t.Fatalf("stale receipt credited a later charge: %+v", got)
			}
			if err := s.refundUsage(ctx, second, secondBytes); err != nil {
				t.Fatalf("expired outcome still used capacity one second after pruning: %v", err)
			}
			if len(s.memoryExpiries) != 3 || len(s.memoryRefundOutcomes) != 1 {
				t.Fatalf("expected one expiry per live key, got %d expiries, %d refunds", len(s.memoryExpiries), len(s.memoryRefundOutcomes))
			}
			now = now.Add(horizon - time.Second)
			// The second receipt is now expired. Its committed outcome must
			// still resolve a replay for the entire window after the refund.
			if err := s.refundUsage(ctx, second, secondBytes); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestMemoryUsagePrunesAtCapacityWithoutEvictingActiveOwner(t *testing.T) {
	s := newUsageService(&config.Config{}, nil, nil)
	t.Cleanup(s.Close)
	ctx := t.Context()
	s.memoryMaxUsers = 2
	s.memoryMaxDailyEntries = 3
	now := time.Date(2026, 8, 28, 23, 59, 59, 0, time.UTC)
	s.now = func() time.Time { return now }
	for _, id := range []string{"old", "active"} {
		if _, _, err := s.tryConsumeMessage(ctx, id, 1, 0, ""); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(5 * time.Minute)
	if _, _, err := s.tryConsumeMessage(ctx, "active", 1, 0, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.tryConsumeMessage(ctx, "new", 1, 0, ""); !errors.Is(err, ErrUsageUnavailable) {
		t.Fatalf("capacity check evicted a live owner: %v", err)
	}
	now = now.Add(time.Second)
	if _, _, err := s.tryConsumeMessage(ctx, "new", 1, 0, ""); err != nil {
		t.Fatal(err)
	}
	if got := s.readCurrentMessageUsage(ctx, "active"); got.TotalMessages != 2 || got.MessagesToday != 1 {
		t.Fatalf("active owner lost counters on earlier expiry: %+v", got)
	}
	if len(s.memoryExpiries) != 4 || len(s.dailyByUserDay) != 2 {
		t.Fatalf("unexpected retained entries: %d expiries, %d days", len(s.memoryExpiries), len(s.dailyByUserDay))
	}
}
