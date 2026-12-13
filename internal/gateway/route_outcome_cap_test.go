package gateway

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestRedisRouteOutcomeIndexCapsActivationAndAdminProofs(t *testing.T) {
	store, rdb := newRound13RedisStore(t)
	store.maxRouteOutcomes = 1
	ctx := context.Background()
	const (
		routeID  = "route-outcome-cap-a"
		nodeID   = "route-outcome-cap-node"
		deviceID = "route-outcome-cap-device"
		token    = "route-outcome-cap-token"
		activeAt = "2026-08-30T12:00:00Z"
	)

	seedRouteActivation(t, store, routeID, nodeID, deviceID, token)
	if updated, err := store.SetRouteActivationStatus(ctx, routeID, nodeID, deviceID, token, "active", activeAt); err != nil || !updated {
		t.Fatalf("initial activation: updated=%v err=%v", updated, err)
	}
	outcomeID := routeActivationOutcomeID("activate", routeID, nodeID, deviceID, token, "active", activeAt)
	activationOutcomeKey := rKeyRouteOutcome + outcomeID
	if got := rdb.ZCard(ctx, rKeyRouteOutcomeIdx).Val(); got != 1 {
		t.Fatalf("indexed activation outcomes=%d, want 1", got)
	}
	if score := rdb.ZScore(ctx, rKeyRouteOutcomeIdx, activationOutcomeKey).Val(); score <= float64(time.Now().UnixMilli()) {
		t.Fatalf("activation outcome has invalid expiry score: %f", score)
	}

	// Exact retries remain recoverable even while the global proof cap is full.
	if updated, err := store.SetRouteActivationStatus(ctx, routeID, nodeID, deviceID, token, "active", activeAt); err != nil || !updated {
		t.Fatalf("exact retry at cap: updated=%v err=%v", updated, err)
	}

	// Admin outcomes share the same cap. Capacity failure must happen before
	// deleting the route generation, and failed attempts must not create a new
	// standalone proof key that bypasses the index.
	for attempt := 0; attempt < 3; attempt++ {
		if _, deactivated, err := store.AdminDeactivateRouteActivation(ctx, routeID, token); err == nil || deactivated {
			t.Fatalf("admin attempt %d at cap: deactivated=%v err=%v", attempt, deactivated, err)
		}
	}
	if got := rdb.ZCard(ctx, rKeyRouteOutcomeIdx).Val(); got != 1 {
		t.Fatalf("outcome index grew past cap: %d", got)
	}
	if keys := rdb.Keys(ctx, rKeyRouteAdminOutcome+"*").Val(); len(keys) != 0 {
		t.Fatalf("failed admin attempts created unindexed proofs: %v", keys)
	}
	if gotDevice, routable, err := store.GetRoutableRouteActivation(ctx, routeID, token); err != nil || !routable || gotDevice != deviceID {
		t.Fatalf("capacity failure mutated route generation: device=%q routable=%v err=%v", gotDevice, routable, err)
	}

	// Expired entries are pruned atomically before admission, allowing a new
	// admin proof while keeping the shared index at its configured bound.
	if err := rdb.Del(ctx, activationOutcomeKey).Err(); err != nil {
		t.Fatal(err)
	}
	if err := rdb.ZAdd(ctx, rKeyRouteOutcomeIdx, redis.Z{
		Score:  float64(time.Now().Add(-time.Minute).UnixMilli()),
		Member: activationOutcomeKey,
	}).Err(); err != nil {
		t.Fatal(err)
	}
	gotDevice, deactivated, err := store.AdminDeactivateRouteActivation(ctx, routeID, token)
	if err != nil || !deactivated || gotDevice != deviceID {
		t.Fatalf("admin after expiry: device=%q deactivated=%v err=%v", gotDevice, deactivated, err)
	}
	if got := rdb.ZCard(ctx, rKeyRouteOutcomeIdx).Val(); got != 1 {
		t.Fatalf("outcome index after prune=%d, want 1", got)
	}
	members := rdb.ZRange(ctx, rKeyRouteOutcomeIdx, 0, -1).Val()
	if len(members) != 1 || !strings.HasPrefix(members[0], rKeyRouteAdminOutcome) {
		t.Fatalf("expected one indexed admin proof, got %v", members)
	}

	// The cap is global across proof kinds in both directions: the live admin
	// proof now prevents another activation from mutating its route record.
	const routeB = "route-outcome-cap-b"
	seedRouteActivation(t, store, routeB, nodeID, deviceID, token+"-b")
	before, found, err := store.GetIntegrationRoute(ctx, routeB)
	if err != nil || !found {
		t.Fatalf("route B before capacity check: found=%v err=%v", found, err)
	}
	if updated, err := store.SetRouteActivationStatus(ctx, routeB, nodeID, deviceID, token+"-b", "active", activeAt); err == nil || updated {
		t.Fatalf("activation admitted past admin proof: updated=%v err=%v", updated, err)
	}
	after, found, err := store.GetIntegrationRoute(ctx, routeB)
	if err != nil || !found || after.Status != before.Status || after.UpdatedAt != before.UpdatedAt ||
		after.Version != before.Version || after.ActivationStatusToken != before.ActivationStatusToken ||
		after.DeactivationToken != before.DeactivationToken {
		t.Fatalf("capacity failure partially mutated route B: found=%v before=%+v after=%+v err=%v", found, before, after, err)
	}
}
