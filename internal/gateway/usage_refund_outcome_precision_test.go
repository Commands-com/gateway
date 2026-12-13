package gateway

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"

	"oss-commands-gateway/internal/config"
)

// TestRedisRefundOutcomeTombstonePreservesExactVersion pins the encoding of the
// exact-refund tombstone.
//
// The mutation version is seeded from microsecond wall time, so it carries 16
// significant digits. cjson serializes numbers with %.14g, so encoding the
// tombstone with cjson.encode silently rounds the version to the nearest 100.
// A lost-reply retry reads that tombstone back and hands the rounded value to
// the DynamoDB snapshot compare-and-set (usageVersion < :version): rounding up
// rejects every later legitimate snapshot until the real counter catches up.
// Rounding down rejects the immediate corrective snapshot and delays durable
// correction until the exact pending intent is swept. Both are silent.
//
// Asserting err == nil on a replay does not catch this, which is why the
// existing exact-replay coverage passed while the version drifted. The
// assertion has to compare the tombstone against the live counter.
func TestRedisRefundOutcomeTombstonePreservesExactVersion(t *testing.T) {
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{IdempotencyTTLSeconds: 300}, rdb, nil)
	t.Cleanup(svc.Close)
	ctx := context.Background()
	const userID = "refund-precision-user"

	messageRes, _, err := svc.tryConsumeMessage(ctx, userID, 1, 0, "refund-precision:m")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.refundUsage(ctx, messageRes, nil); err != nil {
		t.Fatalf("refund: %v", err)
	}

	day := usageDay(svc.clock())
	liveVersion, err := rdb.Get(ctx, "gateway:usage:user:"+userID+":messages:version").Int64()
	if err != nil {
		t.Fatalf("read live version: %v", err)
	}

	refundID := usageRefundOutcomeID(userID, day, messageRes.Delta, messageRes.Token, 0, "")
	raw, err := rdb.Get(ctx, usageRefundOutcomeKeyPrefix+refundID).Result()
	if err != nil {
		t.Fatalf("read refund tombstone: %v", err)
	}

	// json.Number keeps the on-the-wire digits, so a tombstone written in
	// scientific notation is visible here rather than being re-rounded.
	var values []json.Number
	if err := json.Unmarshal([]byte(raw), &values); err != nil || len(values) != 4 {
		t.Fatalf("tombstone %q: len=%d err=%v", raw, len(values), err)
	}
	tombstoneVersion, err := strconv.ParseInt(values[2].String(), 10, 64)
	if err != nil {
		t.Fatalf("tombstone version %q is not an exact integer (raw=%q): %v", values[2], raw, err)
	}
	if tombstoneVersion != liveVersion {
		t.Fatalf("tombstone version %d drifted from live counter %d by %d (raw=%q)",
			tombstoneVersion, liveVersion, tombstoneVersion-liveVersion, raw)
	}
	if liveVersion < 1_000_000_000_000_000 {
		t.Fatalf("version %d is too small to exercise %%.14g rounding; the test would pass vacuously", liveVersion)
	}
}
