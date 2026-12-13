package gateway

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
)

func TestNonRetryingRedisClientHonorsCallerDeadline(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	go func() {
		_, _ = io.Copy(io.Discard, serverConn)
	}()
	base := redis.NewClient(&redis.Options{
		Addr:                  "blocked-pipe",
		Dialer:                func(context.Context, string, string) (net.Conn, error) { return clientConn, nil },
		ReadTimeout:           -1,
		WriteTimeout:          -1,
		ContextTimeoutEnabled: false,
	})
	defer base.Close()
	bounded := newNonRetryingRedisClient(base)
	defer bounded.Close()
	if !bounded.Options().ContextTimeoutEnabled {
		t.Fatal("bounded Redis client must honor command contexts")
	}
	if got := bounded.Options().MaxRetries; got != 0 {
		t.Fatalf("bounded Redis client must not retry, got MaxRetries=%d", got)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	started := time.Now()
	_ = bounded.Ping(ctx).Err()
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("blocked Redis command ignored caller deadline: %s", elapsed)
	}
}

func TestContextBoundRedisClientPreservesDisabledRetries(t *testing.T) {
	base := redis.NewClient(&redis.Options{Addr: "unused", MaxRetries: -1})
	defer base.Close()
	if got := base.Options().MaxRetries; got != 0 {
		t.Fatalf("test precondition: go-redis should normalize disabled retries to zero, got %d", got)
	}
	bounded := newContextBoundRedisClient(base)
	defer bounded.Close()
	if !bounded.Options().ContextTimeoutEnabled {
		t.Fatal("derived Redis client must honor command contexts")
	}
	if got := bounded.Options().MaxRetries; got != 0 {
		t.Fatalf("derived Redis client silently re-enabled retries: MaxRetries=%d", got)
	}
}

// exerciseUsageReservation runs the same atomic reserve/refund contract
// against whatever backend the service was built with.
func exerciseUsageReservation(t *testing.T, svc *usageService) {
	t.Helper()
	ctx := context.Background()
	const uid = "quota-user"

	consume := func(user string, delta, limit int64) (bool, int64, *usageReservation) {
		t.Helper()
		res, today, err := svc.tryConsumeMessage(ctx, user, delta, limit, "")
		if err != nil && !errors.Is(err, errUsageLimitExceeded) {
			t.Fatalf("tryConsumeMessage backend error: %v", err)
		}
		return err == nil, today, res
	}
	consumeBytes := func(user string, n, limit int64) (bool, int64, *usageReservation) {
		t.Helper()
		res, used, err := svc.tryConsumeAttachmentBytes(ctx, user, n, limit, "")
		if err != nil && !errors.Is(err, errUsageLimitExceeded) {
			t.Fatalf("tryConsumeAttachmentBytes backend error: %v", err)
		}
		return err == nil, used, res
	}
	messageReceipts := make([]*usageReservation, 0, 5)

	// Unlimited: always ok, counts up.
	for i := int64(1); i <= 3; i++ {
		ok, today, res := consume(uid, 1, 0)
		if !ok || today != i || res == nil || res.Delta != 1 || res.Day == "" {
			t.Fatalf("unlimited consume %d: ok=%v today=%d res=%+v", i, ok, today, res)
		}
		messageReceipts = append(messageReceipts, res)
	}
	// Limit 4: one more fits, the next is refused without changing the count.
	if ok, today, res := consume(uid, 1, 4); !ok || today != 4 {
		t.Fatalf("consume within limit: ok=%v today=%d", ok, today)
	} else {
		messageReceipts = append(messageReceipts, res)
	}
	if ok, today, res := consume(uid, 1, 4); ok || today != 4 || res != nil {
		t.Fatalf("consume at limit must be refused: ok=%v today=%d res=%v", ok, today, res)
	}
	if got := svc.readCurrentMessageUsage(ctx, uid); got.MessagesToday != 4 || got.TotalMessages != 4 {
		t.Fatalf("refused reserve must not charge: %+v", got)
	}
	// Refund the exact reservation receipt; arbitrary credits are not valid.
	if err := svc.refundMessage(ctx, messageReceipts[0]); err != nil {
		t.Fatalf("refund: %v", err)
	}
	if got := svc.readCurrentMessageUsage(ctx, uid); got.MessagesToday != 3 || got.TotalMessages != 3 {
		t.Fatalf("after refund: %+v", got)
	}
	if ok, _, res := consume(uid, 1, 4); !ok {
		t.Fatalf("expected a slot after refund")
	} else {
		messageReceipts = append(messageReceipts, res)
	}
	for _, res := range messageReceipts[1:] {
		if err := svc.refundMessage(ctx, res); err != nil {
			t.Fatalf("refund remaining receipt: %v", err)
		}
	}
	if got := svc.readCurrentMessageUsage(ctx, uid); got.MessagesToday != 0 || got.TotalMessages != 0 {
		t.Fatalf("all exact receipts must refund to zero: %+v", got)
	}
	// Empty / nil receipts are no-ops.
	if err := svc.refundMessage(ctx, nil); err != nil {
		t.Fatalf("nil refund must be a no-op: %v", err)
	}
	if err := svc.refundMessage(ctx, &usageReservation{}); err != nil {
		t.Fatalf("empty refund must be a no-op: %v", err)
	}

	// Payload bytes: reserve within limit, refuse over, refund clamps.
	ok, used, bytes600 := consumeBytes(uid, 600, 1000)
	if !ok || used != 600 {
		t.Fatalf("attachment reserve: ok=%v used=%d", ok, used)
	}
	if ok, used, _ := consumeBytes(uid, 500, 1000); ok || used != 600 {
		t.Fatalf("attachment reserve over limit must be refused: ok=%v used=%d", ok, used)
	}
	ok, used, bytes400 := consumeBytes(uid, 400, 1000)
	if !ok || used != 1000 {
		t.Fatalf("attachment reserve to exactly the limit: ok=%v used=%d", ok, used)
	}
	if got := svc.readCurrentAttachmentBytes(ctx, uid); got != 1000 {
		t.Fatalf("attachment bytes today: %d", got)
	}
	if err := svc.refundAttachmentBytes(ctx, bytes600); err != nil {
		t.Fatalf("byte refund: %v", err)
	}
	if got := svc.readCurrentAttachmentBytes(ctx, uid); got != 400 {
		t.Fatalf("attachment bytes after refund: %d", got)
	}
	if err := svc.refundAttachmentBytes(ctx, bytes400); err != nil {
		t.Fatalf("second byte refund: %v", err)
	}
	if got := svc.readCurrentAttachmentBytes(ctx, uid); got != 0 {
		t.Fatalf("all exact byte receipts must refund to zero: %d", got)
	}

	// Concurrency: N goroutines racing on limit L land on exactly L.
	const limit = 7
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := svc.tryConsumeMessage(ctx, "racer", 1, limit, ""); err == nil {
				mu.Lock()
				accepted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if accepted != limit {
		t.Fatalf("expected exactly %d accepted under contention, got %d", limit, accepted)
	}
	if got := svc.readCurrentMessageUsage(ctx, "racer").MessagesToday; got != limit {
		t.Fatalf("expected messagesToday=%d under contention, got %d", limit, got)
	}
}

func TestUsageReservationMemory(t *testing.T) {
	svc := newUsageService(&config.Config{FreeDailyMessageLimit: 50}, nil, nil)
	exerciseUsageReservation(t, svc)
}

func TestUsageReservationRedis(t *testing.T) {
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{FreeDailyMessageLimit: 50}, rdb, nil)
	t.Cleanup(svc.Close)
	if svc.usageScript == nil || svc.refundScript == nil || svc.attachmentScript == nil || svc.reserveClient == nil {
		t.Fatalf("expected redis scripts and the non-retrying client to be configured")
	}
	if svc.redisClient == rdb || !svc.redisClient.Options().ContextTimeoutEnabled {
		t.Fatal("usage service must own a context-bound Redis client")
	}
	// go-redis normalises MaxRetries -1 to 0 ("no retries") in Options.init;
	// the base client keeps its default of 3.
	if got := svc.reserveClient.Options().MaxRetries; got != 0 {
		t.Fatalf("reserve client must not retry, got MaxRetries=%d", got)
	}
	if got := rdb.Options().MaxRetries; got == 0 {
		t.Fatalf("test precondition: base client should retry by default, got MaxRetries=%d", got)
	}
	exerciseUsageReservation(t, svc)
	if n := len(svc.usageByUser); n != 0 {
		t.Fatalf("redis backend must never touch the in-memory counters, got %d entries", n)
	}

	// The Redis counters (not the memory fallback) must hold the values.
	day := usageDay(time.Now().UTC())
	n, err := rdb.Get(context.Background(), usageDailyKey("racer", day)).Int64()
	if err != nil || n != 7 {
		t.Fatalf("expected redis daily counter 7, got %d err=%v", n, err)
	}
	if ttl := rdb.TTL(context.Background(), usageDailyKey("racer", day)).Val(); ttl <= 0 {
		t.Fatalf("expected a TTL on the daily key, got %v", ttl)
	}
	svc.Close()
	if err := rdb.Ping(context.Background()).Err(); err != nil {
		t.Fatalf("usage service closed caller-owned Redis client: %v", err)
	}
}
