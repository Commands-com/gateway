package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

type usageBootstrapDynamoStub struct {
	client   *dynamodb.Client
	failing  atomic.Bool
	mu       sync.Mutex
	requests []map[string]any
}

func newUsageBootstrapDynamoStub(t *testing.T, itemResponse string) *usageBootstrapDynamoStub {
	t.Helper()
	stub := &usageBootstrapDynamoStub{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		stub.mu.Lock()
		stub.requests = append(stub.requests, body)
		stub.mu.Unlock()

		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		if stub.failing.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"__type":"InternalServerError","message":"usage read unavailable"}`))
			return
		}
		_, _ = w.Write([]byte(itemResponse))
	}))
	t.Cleanup(srv.Close)
	stub.client = dynamodb.New(dynamodb.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(srv.URL),
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, nil
		}),
		RetryMaxAttempts: 1,
	})
	return stub
}

func durableUsageItem(userID, day string, daily, total, version int64) string {
	return fmt.Sprintf(
		`{"Item":{"userId":{"S":%q},"usageCount":{"N":%q},"usageVersion":{"N":%q},"dailyUsage":{"M":{%q:{"N":%q}}},"dailyUsageVersions":{"M":{%q:{"N":%q}}}}}`,
		userID,
		fmt.Sprint(total),
		fmt.Sprint(version),
		usageDayMapKey(day),
		fmt.Sprint(daily),
		usageDayMapKey(day),
		fmt.Sprint(version),
	)
}

func (s *usageBootstrapDynamoStub) assertConsistentReads(t *testing.T) {
	t.Helper()
	s.mu.Lock()
	requests := append([]map[string]any(nil), s.requests...)
	s.mu.Unlock()
	reads := 0
	for _, request := range requests {
		if _, isWrite := request["UpdateExpression"]; isWrite {
			continue
		}
		reads++
		if consistent, _ := request["ConsistentRead"].(bool); !consistent {
			t.Fatalf("usage bootstrap must use ConsistentRead=true, request=%v", request)
		}
	}
	if reads == 0 {
		t.Fatal("expected at least one durable usage bootstrap read")
	}
}

func fixedUsageClock(day string) func() time.Time {
	parsed, _ := time.Parse("2006-01-02", day)
	return func() time.Time { return parsed.Add(12 * time.Hour) }
}

func TestMemoryUsageBootstrapUsesConsistentReadAndHonorsDurableLimit(t *testing.T) {
	const day = "2026-08-28"
	stub := newUsageBootstrapDynamoStub(t, durableUsageItem("memory-seed", day, 5, 12, 900))
	svc := newUsageService(&config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1000}, nil, stub.client)
	t.Cleanup(svc.Close)
	svc.now = fixedUsageClock(day)

	res, current, err := svc.tryConsumeMessage(context.Background(), "memory-seed", 1, 5, "")
	if !errors.Is(err, errUsageLimitExceeded) || res != nil || current != 5 {
		t.Fatalf("durable count at the limit must refuse admission: res=%+v current=%d err=%v", res, current, err)
	}
	counter := svc.usageByUser["memory-seed"]
	if svc.dailyByUserDay[usageMemoryDayKey("memory-seed", day)].Count != 5 || counter.TotalMessages != 12 || counter.Version != 900 {
		t.Fatalf("memory counter must retain the durable floor, got %+v", counter)
	}
	stub.assertConsistentReads(t)
}

func TestMemoryUsageBootstrapReadFailureFailsClosedWithoutCreatingCounter(t *testing.T) {
	const day = "2026-08-28"
	stub := newUsageBootstrapDynamoStub(t, durableUsageItem("memory-fail", day, 3, 9, 901))
	stub.failing.Store(true)
	svc := newUsageService(&config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1000}, nil, stub.client)
	t.Cleanup(svc.Close)
	svc.now = fixedUsageClock(day)

	res, _, err := svc.tryConsumeMessage(context.Background(), "memory-fail", 1, 4, "")
	if res != nil || !errors.Is(err, ErrUsageUnavailable) {
		t.Fatalf("failed durable read must fail closed: res=%+v err=%v", res, err)
	}
	if _, exists := svc.usageByUser["memory-fail"]; exists {
		t.Fatal("failed bootstrap must not create a zero-valued memory counter")
	}

	stub.failing.Store(false)
	if _, current, err := svc.tryConsumeMessage(context.Background(), "memory-fail", 1, 4, ""); err != nil || current != 4 {
		t.Fatalf("request after durable recovery must seed then charge: current=%d err=%v", current, err)
	}
	stub.assertConsistentReads(t)
}

func TestMemoryUsageBootstrapConfirmedMissingItemStartsAtZero(t *testing.T) {
	const day = "2026-08-28"
	stub := newUsageBootstrapDynamoStub(t, `{}`)
	svc := newUsageService(&config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1000}, nil, stub.client)
	t.Cleanup(svc.Close)
	svc.now = fixedUsageClock(day)

	if _, current, err := svc.tryConsumeMessage(context.Background(), "memory-new", 1, 1, ""); err != nil || current != 1 {
		t.Fatalf("confirmed missing durable item must be a safe zero seed: current=%d err=%v", current, err)
	}
	stub.assertConsistentReads(t)
}

func TestRedisUsageRestartBootstrapsDurableFloorBeforeAdmission(t *testing.T) {
	const day = "2026-08-28"
	stub := newUsageBootstrapDynamoStub(t, durableUsageItem("redis-seed", day, 5, 12, 902))
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1000}, rdb, stub.client)
	t.Cleanup(svc.Close)
	svc.now = fixedUsageClock(day)
	ctx := context.Background()

	res, current, err := svc.tryConsumeMessage(ctx, "redis-seed", 1, 5, "redis-seed:limited")
	if !errors.Is(err, errUsageLimitExceeded) || res != nil || current != 5 {
		t.Fatalf("empty Redis after restart must honor durable limit: res=%+v current=%d err=%v", res, current, err)
	}
	if daily := rdb.Get(ctx, usageDailyKey("redis-seed", day)).Val(); daily != "5" {
		t.Fatalf("Redis daily counter must be bootstrapped to 5, got %q", daily)
	}
	if total := rdb.Get(ctx, usageTotalKey("redis-seed")).Val(); total != "12" {
		t.Fatalf("Redis total counter must be bootstrapped to 12, got %q", total)
	}
	if exists := rdb.Exists(ctx, usageMessageBootstrapKey("redis-seed", day)).Val(); exists != 1 {
		t.Fatal("successful reconciliation must install the Redis bootstrap marker")
	}

	// A lost marker with surviving, newer Redis counters must reconcile by
	// maximum, never reset those counters back to the older durable snapshot.
	if err := rdb.Set(ctx, usageDailyKey("redis-seed", day), 7, usageDailyKeyTTL).Err(); err != nil {
		t.Fatal(err)
	}
	if err := rdb.Set(ctx, usageTotalKey("redis-seed"), 20, 0).Err(); err != nil {
		t.Fatal(err)
	}
	if err := rdb.Del(ctx, usageMessageBootstrapKey("redis-seed", day)).Err(); err != nil {
		t.Fatal(err)
	}
	if _, current, err := svc.tryConsumeMessage(ctx, "redis-seed", 1, 0, "redis-seed:reconcile"); err != nil || current != 8 {
		t.Fatalf("reconciliation must preserve the higher Redis floor: current=%d err=%v", current, err)
	}
	if total := rdb.Get(ctx, usageTotalKey("redis-seed")).Val(); total != "21" {
		t.Fatalf("reconciliation must preserve and increment total=20, got %q", total)
	}
	stub.assertConsistentReads(t)
}

func TestRedisUsageBootstrapReadFailureFailsClosed(t *testing.T) {
	const day = "2026-08-28"
	stub := newUsageBootstrapDynamoStub(t, durableUsageItem("redis-fail", day, 4, 11, 903))
	stub.failing.Store(true)
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1000}, rdb, stub.client)
	t.Cleanup(svc.Close)
	svc.now = fixedUsageClock(day)
	ctx := context.Background()

	res, _, err := svc.tryConsumeMessage(ctx, "redis-fail", 1, 5, "redis-fail:1")
	if res != nil || !errors.Is(err, ErrUsageUnavailable) {
		t.Fatalf("failed durable Redis bootstrap must fail closed: res=%+v err=%v", res, err)
	}
	if exists := rdb.Exists(ctx,
		usageDailyKey("redis-fail", day),
		usageTotalKey("redis-fail"),
		usageMessageBootstrapKey("redis-fail", day),
	).Val(); exists != 0 {
		t.Fatalf("failed durable read must not initialize Redis counters, found %d keys", exists)
	}
	stub.assertConsistentReads(t)
}

func TestRedisUsageConcurrentFirstBootstrapDoesNotOvershoot(t *testing.T) {
	const day = "2026-08-28"
	stub := newUsageBootstrapDynamoStub(t, durableUsageItem("redis-race", day, 4, 20, 904))
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1000}, rdb, stub.client)
	t.Cleanup(svc.Close)
	svc.now = fixedUsageClock(day)
	ctx := context.Background()

	const attempts = 20
	var wg sync.WaitGroup
	var accepted atomic.Int32
	var unexpected atomic.Int32
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, err := svc.tryConsumeMessage(ctx, "redis-race", 1, 10, fmt.Sprintf("redis-race:%d", i))
			switch {
			case err == nil:
				accepted.Add(1)
			case errors.Is(err, errUsageLimitExceeded):
			default:
				unexpected.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if accepted.Load() != 6 || unexpected.Load() != 0 {
		t.Fatalf("durable daily=4 with limit=10 must accept exactly 6: accepted=%d unexpected=%d", accepted.Load(), unexpected.Load())
	}
	if daily := rdb.Get(ctx, usageDailyKey("redis-race", day)).Val(); daily != "10" {
		t.Fatalf("concurrent bootstrap must stop at daily=10, got %q", daily)
	}
	if total := rdb.Get(ctx, usageTotalKey("redis-race")).Val(); total != "26" {
		t.Fatalf("concurrent bootstrap must increment durable total 20 exactly six times, got %q", total)
	}
	stub.assertConsistentReads(t)
}
