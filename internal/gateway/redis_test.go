package gateway

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// Never guess a localhost endpoint. Store and usage tests flush the selected
// database. The CI service and local test runners must opt in explicitly.
func connectTestRedis(t *testing.T) *redis.Client {
	t.Helper()
	url := strings.TrimSpace(os.Getenv("TEST_REDIS_URL"))
	if url == "" {
		if ci := strings.TrimSpace(os.Getenv("CI")); strings.EqualFold(ci, "true") || ci == "1" {
			t.Fatal("TEST_REDIS_URL is required for Redis tests in CI")
		}
		t.Skip("set TEST_REDIS_URL to a disposable Redis database to run the Redis tests")
	}
	opts, err := redis.ParseURL(url)
	if err != nil {
		t.Fatal("invalid TEST_REDIS_URL")
	}
	rdb := redis.NewClient(opts)
	t.Cleanup(func() { _ = rdb.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatalf("Redis test backend unavailable: %v", err)
	}
	return rdb
}

func newTestRedisClient(t *testing.T) *redis.Client {
	t.Helper()
	rdb := connectTestRedis(t)
	flush := func() {
		t.Helper()
		if err := rdb.FlushDB(context.Background()).Err(); err != nil {
			t.Fatalf("flush disposable Redis test database: %v", err)
		}
	}
	flush()
	t.Cleanup(flush)
	return rdb
}
