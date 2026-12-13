package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
)

type lateSuccessfulRouteRenewStore struct {
	StateStore
	entered chan struct{}
	release chan struct{}
}

type blockRedisKeyReadUntilContext struct {
	prefix string
}

type signalSecondRoutableProofStore struct {
	StateStore
	reads  atomic.Int32
	second chan struct{}
	once   sync.Once
}

func (s *signalSecondRoutableProofStore) GetRoutableRouteActivation(ctx context.Context, routeID, expectedOwnerToken string) (string, bool, error) {
	deviceID, active, err := s.StateStore.GetRoutableRouteActivation(ctx, routeID, expectedOwnerToken)
	if s.reads.Add(1) == 2 {
		s.once.Do(func() { close(s.second) })
	}
	return deviceID, active, err
}

func (*blockRedisKeyReadUntilContext) DialHook(next redis.DialHook) redis.DialHook { return next }
func (*blockRedisKeyReadUntilContext) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *blockRedisKeyReadUntilContext) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if strings.EqualFold(cmd.Name(), "get") {
			for _, arg := range cmd.Args() {
				if strings.HasPrefix(fmt.Sprint(arg), h.prefix) {
					<-ctx.Done()
					return ctx.Err()
				}
			}
		}
		return next(ctx, cmd)
	}
}

func (s *lateSuccessfulRouteRenewStore) RenewRouteActivationLease(
	_ context.Context,
	routeID, nodeID, ownerToken string,
	ttl time.Duration,
) (RouteLease, bool, error) {
	select {
	case s.entered <- struct{}{}:
	default:
	}
	<-s.release
	// Deliberately model a backend that reports a committed success after the
	// request context expired; the caller's final launch check must still win.
	return s.StateStore.RenewRouteActivationLease(context.Background(), routeID, nodeID, ownerToken, ttl)
}

func TestRedisMessageUsageValidatesCountersBeforeFirstWrite(t *testing.T) {
	for _, corrupt := range []string{"total", "version"} {
		t.Run(corrupt, func(t *testing.T) {
			rdb := newTestRedisClient(t)
			svc := newUsageService(&config.Config{}, rdb, nil)
			t.Cleanup(svc.Close)
			ctx := context.Background()
			userID := "round14-corrupt-" + corrupt
			day := usageDay(svc.clock())
			dailyKey := usageDailyKey(userID, day)
			totalKey := usageTotalKey(userID)
			versionKey := usageRedisKeyPrefix + userID + usageRedisKeySeparator + "messages:version"
			bootstrapKey := usageMessageBootstrapKey(userID, day)
			if err := rdb.Set(ctx, dailyKey, "4", usageDailyKeyTTL).Err(); err != nil {
				t.Fatal(err)
			}
			if err := rdb.Set(ctx, totalKey, "9", 0).Err(); err != nil {
				t.Fatal(err)
			}
			if err := rdb.Set(ctx, versionKey, "100", usageUpdatedAtKeyTTL).Err(); err != nil {
				t.Fatal(err)
			}
			if err := rdb.Set(ctx, bootstrapKey, "1", usageUpdatedAtKeyTTL).Err(); err != nil {
				t.Fatal(err)
			}
			if corrupt == "total" {
				if err := rdb.Set(ctx, totalKey, "bad", 0).Err(); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := rdb.Set(ctx, versionKey, "bad", usageUpdatedAtKeyTTL).Err(); err != nil {
					t.Fatal(err)
				}
			}

			const token = "round14-corrupt-token"
			res, _, err := svc.tryConsumeMessage(ctx, userID, 1, 0, token)
			if err == nil || res != nil {
				t.Fatalf("corrupt counter admitted: res=%+v err=%v", res, err)
			}
			if got := rdb.Get(ctx, dailyKey).Val(); got != "4" {
				t.Fatalf("daily counter partially mutated: %q", got)
			}
			wantTotal, wantVersion := "9", "100"
			if corrupt == "total" {
				wantTotal = "bad"
			} else {
				wantVersion = "bad"
			}
			if got := rdb.Get(ctx, totalKey).Val(); got != wantTotal {
				t.Fatalf("total counter changed: got=%q want=%q", got, wantTotal)
			}
			if got := rdb.Get(ctx, versionKey).Val(); got != wantVersion {
				t.Fatalf("version counter changed: got=%q want=%q", got, wantVersion)
			}
			if n := rdb.Exists(ctx, usageResKeyPrefix+token).Val(); n != 0 {
				t.Fatal("failed charge wrote a success outcome token")
			}
		})
	}
}

func seedRouteActivation(t *testing.T, store StateStore, routeID, nodeID, deviceID, token string) {
	t.Helper()
	ctx := context.Background()
	if err := store.SaveIntegrationRoute(ctx, &integrationRoute{
		RouteID: routeID, OwnerUID: "route-owner", DeviceID: deviceID,
		Status: "provisioned", UpdatedAt: "initial", Version: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, claimed, err := store.ClaimRouteActivation(ctx, routeID, nodeID, deviceID, token, routeLeaseTTL); err != nil || !claimed {
		t.Fatalf("claim: claimed=%v err=%v", claimed, err)
	}
}

func TestRouteActivationOutcomeDoesNotUseMutableUpdatedAt(t *testing.T) {
	runForEachStore(t, "OutcomeProof", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const (
			routeID   = "round14-route-outcome"
			nodeID    = "round14-node"
			deviceID  = "round14-device"
			token     = "round14-token"
			attemptAt = "2026-08-30T10:00:00Z"
			touchAt   = "2026-08-30T10:00:01Z"
		)
		seedRouteActivation(t, store, routeID, nodeID, deviceID, token)
		if updated, err := store.SetRouteActivationStatus(ctx, routeID, nodeID, deviceID, token, "active", attemptAt); err != nil || !updated {
			t.Fatalf("activate: updated=%v err=%v", updated, err)
		}
		if err := store.TouchIntegrationRouteLastUsed(ctx, routeID, touchAt); err != nil {
			t.Fatal(err)
		}
		beforeRetry, _, _ := store.GetIntegrationRoute(ctx, routeID)
		if updated, err := store.SetRouteActivationStatus(ctx, routeID, nodeID, deviceID, token, "active", attemptAt); err != nil || !updated {
			t.Fatalf("exact activation retry: updated=%v err=%v", updated, err)
		}
		afterRetry, _, _ := store.GetIntegrationRoute(ctx, routeID)
		if afterRetry.UpdatedAt != touchAt || afterRetry.Version != beforeRetry.Version {
			t.Fatalf("activation retry rewound mutable state: before=%+v after=%+v", beforeRetry, afterRetry)
		}

		const deactivateAt = "2026-08-30T10:00:02Z"
		const secondTouchAt = "2026-08-30T10:00:03Z"
		if deactivated, err := store.DeactivateRouteActivation(ctx, routeID, nodeID, deviceID, token, "inactive", deactivateAt); err != nil || !deactivated {
			t.Fatalf("deactivate: deactivated=%v err=%v", deactivated, err)
		}
		if err := store.TouchIntegrationRouteLastUsed(ctx, routeID, secondTouchAt); err != nil {
			t.Fatal(err)
		}
		beforeRetry, _, _ = store.GetIntegrationRoute(ctx, routeID)
		if deactivated, err := store.DeactivateRouteActivation(ctx, routeID, nodeID, deviceID, token, "inactive", deactivateAt); err != nil || !deactivated {
			t.Fatalf("exact deactivation retry: deactivated=%v err=%v", deactivated, err)
		}
		afterRetry, _, _ = store.GetIntegrationRoute(ctx, routeID)
		if afterRetry.UpdatedAt != secondTouchAt || afterRetry.Version != beforeRetry.Version {
			t.Fatalf("deactivation retry rewound mutable state: before=%+v after=%+v", beforeRetry, afterRetry)
		}
	})
}

func TestRedisRouteActivationLostReplyUsesExactOutcome(t *testing.T) {
	store, _ := newRound13RedisStore(t)
	ctx := context.Background()
	const (
		routeID   = "round14-redis-route-outcome"
		nodeID    = "round14-node"
		deviceID  = "round14-device"
		token     = "round14-token"
		attemptAt = "2026-08-30T11:00:00Z"
		touchAt   = "2026-08-30T11:00:01Z"
	)
	seedRouteActivation(t, store, routeID, nodeID, deviceID, token)
	var touchErr error
	hook := &injectedRedisReplyLoss{script: luaSetRouteActivationStatus, after: func() {
		touchErr = store.TouchIntegrationRouteLastUsed(context.Background(), routeID, touchAt)
	}}
	store.agentFenceRDB.AddHook(hook)
	updated, err := store.SetRouteActivationStatus(ctx, routeID, nodeID, deviceID, token, "active", attemptAt)
	if touchErr != nil {
		t.Fatalf("touch during lost reply: %v", touchErr)
	}
	if err != nil || !updated || !hook.fired() {
		t.Fatalf("lost reply not recovered: updated=%v fired=%v err=%v", updated, hook.fired(), err)
	}
	route, _, _ := store.GetIntegrationRoute(ctx, routeID)
	if route.UpdatedAt != touchAt || route.Status != "active" || route.ActivationStatusToken != token {
		t.Fatalf("mutable route state was used as commit proof: %+v", route)
	}
}

func TestAdminRouteDeactivationCannotDeleteSuccessor(t *testing.T) {
	runForEachStore(t, "AdminExactGeneration", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const routeID = "round14-admin-route"
		seedRouteActivation(t, store, routeID, "node-a", "device-a", "token-a")
		if updated, err := store.SetRouteActivationStatus(ctx, routeID, "node-a", "device-a", "token-a", "active", "a"); err != nil || !updated {
			t.Fatalf("activate A: updated=%v err=%v", updated, err)
		}
		if err := store.ForceReleaseRouteLease(ctx, routeID); err != nil {
			t.Fatal(err)
		}
		if _, _, claimed, err := store.ClaimRouteActivation(ctx, routeID, "node-b", "device-a", "token-b", routeLeaseTTL); err != nil || !claimed {
			t.Fatalf("claim B: claimed=%v err=%v", claimed, err)
		}
		if updated, err := store.SetRouteActivationStatus(ctx, routeID, "node-b", "device-a", "token-b", "active", "b"); err != nil || !updated {
			t.Fatalf("activate B: updated=%v err=%v", updated, err)
		}
		if _, deactivated, err := store.AdminDeactivateRouteActivation(ctx, routeID, "token-a"); err != nil || deactivated {
			t.Fatalf("stale admin cleanup touched successor: deactivated=%v err=%v", deactivated, err)
		}
		if deviceID, routable, err := store.GetRoutableRouteActivation(ctx, routeID, "token-b"); err != nil || !routable || deviceID != "device-a" {
			t.Fatalf("successor not routable: device=%q routable=%v err=%v", deviceID, routable, err)
		}
	})
}

func newRound14ActiveTunnel(t *testing.T) (*Handler, *tunnelConn, string, string) {
	t.Helper()
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{})
	t.Cleanup(h.Close)
	const (
		routeID = "round14-tunnel-route"
		token   = "round14-tunnel-token"
	)
	seedRouteActivation(t, h.store, routeID, h.nodeID, "round14-tunnel-device", token)
	if updated, err := h.store.SetRouteActivationStatus(context.Background(), routeID, h.nodeID, "round14-tunnel-device", token, "active", time.Now().UTC().Format(time.RFC3339Nano)); err != nil || !updated {
		t.Fatalf("activate: updated=%v err=%v", updated, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	tc := &tunnelConn{
		deviceID: "round14-tunnel-device", ownerUID: "route-owner", connID: "round14-tunnel-conn",
		ctx: ctx, cancel: cancel, activatedRoutes: map[string]bool{routeID: true},
		routeActivationTokens: map[string]string{routeID: token}, routeBusSubs: make(map[string]*routeBusSub),
	}
	h.mu.Lock()
	h.tunnelConns[tc.deviceID] = tc
	h.mu.Unlock()
	return h, tc, routeID, token
}

func TestTunnelRequestDedupSurvivesAmbiguousWriteAndFastResponse(t *testing.T) {
	h, tc, routeID, token := newRound14ActiveTunnel(t)
	var writes atomic.Int32
	h.tunnelWriteFn = func(context.Context, *tunnelConn, map[string]any) error {
		writes.Add(1)
		return io.ErrUnexpectedEOF
	}
	req := TunnelRequestMessage{
		RequestID: "round14-request", RouteID: routeID, ActivationToken: token,
		Method: "POST", Path: "/hook", DeadlineMS: 30_000, ReceivedAt: time.Now().UTC(),
	}
	h.handleBusTunnelRequest(tc, req)
	h.handleBusTunnelRequest(tc, req)
	if got := writes.Load(); got != 1 {
		t.Fatalf("ambiguous socket write replayed: writes=%d", got)
	}
	h.handleTunnelResponse(context.Background(), tc, map[string]any{"request_id": req.RequestID, "status": 200})
	h.handleBusTunnelRequest(tc, req)
	if got := writes.Load(); got != 1 {
		t.Fatalf("fast response removed dedup guard: writes=%d", got)
	}
}

type tunnelPublishReplyLossHook struct {
	calls atomic.Int32
}

func (*tunnelPublishReplyLossHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (*tunnelPublishReplyLossHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *tunnelPublishReplyLossHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if !strings.EqualFold(cmd.Name(), "publish") {
			return next(ctx, cmd)
		}
		attempt := h.calls.Add(1)
		if err := next(ctx, cmd); err != nil {
			return err
		}
		if attempt == 1 {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
}

func TestRedisTunnelPublishLostReplyIsNotRetried(t *testing.T) {
	rdb := newTestRedisClient(t)
	bus := NewRedisMessageBus(rdb)
	t.Cleanup(bus.Close)
	hook := &tunnelPublishReplyLossHook{}
	bus.publishRDB.AddHook(hook)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	requests := make(chan TunnelRequestMessage, 4)
	unsub, err := bus.SubscribeTunnelRequests(ctx, "round14-publish-route", requests)
	if err != nil {
		t.Fatal(err)
	}
	defer unsub()
	err = bus.PublishTunnelRequest(ctx, "round14-publish-route", TunnelRequestMessage{RequestID: "round14-publish"})
	if !errors.Is(err, ErrMessageBusPartialDelivery) {
		t.Fatalf("lost publish reply must be ambiguous: %v", err)
	}
	select {
	case <-requests:
	case <-ctx.Done():
		t.Fatal("committed publish was not delivered")
	}
	select {
	case duplicate := <-requests:
		t.Fatalf("publish was automatically retried: %+v", duplicate)
	case <-time.After(150 * time.Millisecond):
	}
	if calls := hook.calls.Load(); calls != 1 {
		t.Fatalf("PUBLISH command count=%d, want 1", calls)
	}
}

func TestRedisAgentRelayPublishLostReplyIsNotRetried(t *testing.T) {
	rdb := newTestRedisClient(t)
	bus := NewRedisMessageBus(rdb)
	t.Cleanup(bus.Close)
	hook := &tunnelPublishReplyLossHook{}
	bus.publishRDB.AddHook(hook)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	relays := make(chan AgentRelayMessage, 4)
	unsub, err := bus.SubscribeAgentRelay(ctx, "round14-agent-node", relays)
	if err != nil {
		t.Fatal(err)
	}
	defer unsub()
	err = bus.PublishAgentRelay(ctx, "round14-agent-node", AgentRelayMessage{
		RelayID: "round14-agent-relay", DeviceID: "round14-agent-device", Payload: []byte(`{"type":"session.message"}`),
	})
	if !errors.Is(err, ErrMessageBusPartialDelivery) {
		t.Fatalf("lost publish reply must be ambiguous: %v", err)
	}
	select {
	case <-relays:
	case <-ctx.Done():
		t.Fatal("committed agent relay was not delivered")
	}
	select {
	case duplicate := <-relays:
		t.Fatalf("agent relay publish was automatically retried: %+v", duplicate)
	case <-time.After(150 * time.Millisecond):
	}
	if calls := hook.calls.Load(); calls != 1 {
		t.Fatalf("agent relay PUBLISH command count=%d, want 1", calls)
	}
}

func TestAgentRelayReceiverDeduplicatesRelayIDBeforeDeviceWrite(t *testing.T) {
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{})
	defer h.Close()
	state := &agentConn{deviceID: "round14-dedup-device", ownerUID: "owner", connID: "conn"}
	h.mu.Lock()
	h.agents[state.deviceID] = state
	h.agentConnCountByOwner[state.ownerUID] = 1
	h.mu.Unlock()
	var writes atomic.Int32
	h.agentWriteFn = func(*agentConn, map[string]any) error {
		writes.Add(1)
		return nil
	}
	msg := AgentRelayMessage{
		RelayID: "round14-dedup-relay", DeviceID: state.deviceID, SessionID: "session",
		Payload: []byte(`{"type":"session.message","message_id":"message"}`),
	}
	h.deliverAgentRelayMessage(msg)
	h.deliverAgentRelayMessage(msg)
	if got := writes.Load(); got != 1 {
		t.Fatalf("duplicate RelayID reached device %d times", got)
	}
}

func TestBusTunnelRequestDoesNotWriteAfterDeadlineDuringRouteRenew(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &lateSuccessfulRouteRenewStore{
		StateStore: base,
		entered:    make(chan struct{}, 1),
		release:    make(chan struct{}),
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "round14-deadline-node"})
	defer h.Close()
	const (
		routeID  = "round14-deadline-route"
		deviceID = "round14-deadline-device"
		token    = "round14-deadline-token"
	)
	seedRouteActivation(t, base, routeID, h.nodeID, deviceID, token)
	if updated, err := base.SetRouteActivationStatus(context.Background(), routeID, h.nodeID, deviceID, token, "active", time.Now().UTC().Format(time.RFC3339Nano)); err != nil || !updated {
		t.Fatalf("activate route: updated=%v err=%v", updated, err)
	}
	tc := &tunnelConn{
		deviceID: deviceID, ownerUID: "route-owner", connID: "round14-deadline-conn", ctx: context.Background(),
		activatedRoutes: map[string]bool{routeID: true}, routeActivationTokens: map[string]string{routeID: token},
		routeBusSubs: make(map[string]*routeBusSub),
	}
	h.mu.Lock()
	h.tunnelConns[deviceID] = tc
	h.mu.Unlock()
	var writes atomic.Int32
	h.tunnelWriteFn = func(context.Context, *tunnelConn, map[string]any) error {
		writes.Add(1)
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.handleBusTunnelRequest(tc, TunnelRequestMessage{
			RequestID: "round14-deadline-request", RouteID: routeID, ActivationToken: token,
			Method: "POST", Path: "/hook", ReceivedAt: time.Now().UTC(), DeadlineMS: 100,
		})
	}()
	select {
	case <-store.entered:
	case <-time.After(time.Second):
		t.Fatal("request did not reach route renewal")
	}
	time.Sleep(150 * time.Millisecond)
	close(store.release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("request did not finish after late renewal")
	}
	if got := writes.Load(); got != 0 {
		t.Fatalf("expired request reached device %d time(s)", got)
	}
}

func TestBusTunnelRequestDeadlineCancelsSendMutexWait(t *testing.T) {
	base := NewInMemoryStateStore()
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: base, NodeID: "round14-send-deadline-node"})
	defer h.Close()
	const (
		routeID  = "round14-send-deadline-route"
		deviceID = "round14-send-deadline-device"
		token    = "round14-send-deadline-token"
	)
	seedRouteActivation(t, base, routeID, h.nodeID, deviceID, token)
	if updated, err := base.SetRouteActivationStatus(context.Background(), routeID, h.nodeID, deviceID, token, "active", time.Now().UTC().Format(time.RFC3339Nano)); err != nil || !updated {
		t.Fatalf("activate route: updated=%v err=%v", updated, err)
	}
	tc := &tunnelConn{
		deviceID: deviceID, ownerUID: "route-owner", connID: "round14-send-deadline-conn", ctx: context.Background(),
		activatedRoutes: map[string]bool{routeID: true}, routeActivationTokens: map[string]string{routeID: token},
		routeBusSubs: make(map[string]*routeBusSub),
	}
	h.mu.Lock()
	h.tunnelConns[deviceID] = tc
	h.mu.Unlock()

	// Hold the production socket serialization lock. The request must retire
	// at its own deadline without acquiring the lock or touching tc.conn.
	tc.sendMu.Lock()
	done := make(chan struct{})
	startedAt := time.Now().UTC()
	go func() {
		defer close(done)
		h.handleBusTunnelRequest(tc, TunnelRequestMessage{
			RequestID: "round14-send-deadline-request", RouteID: routeID, ActivationToken: token,
			Method: "POST", Path: "/hook", ReceivedAt: startedAt, DeadlineMS: 200,
		})
	}()
	deadline := time.Now().Add(time.Second)
	for {
		h.mu.RLock()
		_, inflight := h.inflightRequests["round14-send-deadline-request"]
		h.mu.RUnlock()
		if inflight {
			break
		}
		if time.Now().After(deadline) {
			tc.sendMu.Unlock()
			t.Fatal("request did not reach the device-write stage")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-done:
		// Correct: the deadline-aware lock returned while sendMu stayed held.
	case <-time.After(350 * time.Millisecond):
		tc.sendMu.Unlock()
		<-done
		t.Fatal("expired request remained queued behind tunnel sendMu")
	}
	tc.sendMu.Unlock()
}

func TestRedisRouteMutationRecoveryCannotOutliveCallerDeadline(t *testing.T) {
	for _, tc := range []struct {
		name       string
		outcomeKey string
		script     *redis.Script
		call       func(context.Context, *RedisStateStore) error
	}{
		{
			name:       "activation",
			outcomeKey: rKeyRouteOutcome,
			script:     luaSetRouteActivationStatus,
			call: func(ctx context.Context, store *RedisStateStore) error {
				_, err := store.SetRouteActivationStatus(ctx, "deadline-route", "node", "device", "token", "active", "now")
				return err
			},
		},
		{
			name:       "admin-deactivation",
			outcomeKey: rKeyRouteAdminOutcome,
			script:     luaAdminDeactivateRouteActivation,
			call: func(ctx context.Context, store *RedisStateStore) error {
				_, _, err := store.AdminDeactivateRouteActivation(ctx, "deadline-route", "token")
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rdb := newTestRedisClient(t)
			store := NewRedisStateStore(rdb)
			store.agentFenceRDB.AddHook(&injectedRedisReplyLoss{script: tc.script, before: true})
			store.rdb.AddHook(&blockRedisKeyReadUntilContext{prefix: tc.outcomeKey})
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
			defer cancel()
			started := time.Now()
			if err := tc.call(ctx, store); err == nil {
				t.Fatal("injected ambiguous route mutation unexpectedly succeeded")
			}
			if elapsed := time.Since(started); elapsed > 250*time.Millisecond {
				t.Fatalf("route recovery outlived caller deadline: %s", elapsed)
			}
		})
	}
}

func TestPendingRouteActivationIsVisibleToAdminDeactivation(t *testing.T) {
	runForEachStore(t, "PendingActivationAdminFence", func(t *testing.T, store StateStore) {
		const (
			routeID  = "round14-pending-admin-route"
			nodeID   = "round14-pending-admin-node"
			deviceID = "round14-pending-admin-device"
			token    = "round14-pending-admin-token"
		)
		seedRouteActivation(t, store, routeID, nodeID, deviceID, token)
		route, found, err := store.GetIntegrationRoute(context.Background(), routeID)
		if err != nil || !found || route == nil || route.ActivationStatusToken != token {
			t.Fatalf("claim did not publish pending token: route=%+v found=%v err=%v", route, found, err)
		}
		if _, deactivated, err := store.AdminDeactivateRouteActivation(context.Background(), routeID, token); err != nil || !deactivated {
			t.Fatalf("admin did not deactivate pending generation: deactivated=%v err=%v", deactivated, err)
		}
		if activated, err := store.SetRouteActivationStatus(context.Background(), routeID, nodeID, deviceID, token, "active", time.Now().UTC().Format(time.RFC3339Nano)); err != nil || activated {
			t.Fatalf("deactivated pending generation became active: activated=%v err=%v", activated, err)
		}
	})
}

func TestBusTunnelFinalRouteProofIsHeldThroughSocketWrite(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &signalSecondRoutableProofStore{StateStore: base, second: make(chan struct{})}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "round14-proof-node-a"})
	defer h.Close()
	const (
		routeID  = "round14-proof-route"
		deviceID = "round14-proof-device"
		tokenA   = "round14-proof-token-a"
		tokenB   = "round14-proof-token-b"
	)
	seedRouteActivation(t, base, routeID, h.nodeID, deviceID, tokenA)
	if updated, err := base.SetRouteActivationStatus(context.Background(), routeID, h.nodeID, deviceID, tokenA, "active", time.Now().UTC().Format(time.RFC3339Nano)); err != nil || !updated {
		t.Fatalf("activate predecessor: updated=%v err=%v", updated, err)
	}
	tc := &tunnelConn{
		deviceID: deviceID, ownerUID: "route-owner", connID: "round14-proof-conn", ctx: context.Background(),
		activatedRoutes: map[string]bool{routeID: true}, routeActivationTokens: map[string]string{routeID: tokenA},
		routeBusSubs: make(map[string]*routeBusSub),
	}
	h.mu.Lock()
	h.tunnelConns[deviceID] = tc
	h.mu.Unlock()
	var writes atomic.Int32
	h.tunnelWriteFn = func(context.Context, *tunnelConn, map[string]any) error {
		writes.Add(1)
		return nil
	}

	tc.sendMu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.handleBusTunnelRequest(tc, TunnelRequestMessage{
			RequestID: "round14-proof-request", RouteID: routeID, ActivationToken: tokenA,
			Method: "POST", Path: "/hook", ReceivedAt: time.Now().UTC(), DeadlineMS: 1500,
		})
	}()
	deadline := time.Now().Add(time.Second)
	for {
		h.mu.RLock()
		_, inflight := h.inflightRequests["round14-proof-request"]
		h.mu.RUnlock()
		if inflight {
			break
		}
		if time.Now().After(deadline) {
			tc.sendMu.Unlock()
			t.Fatal("request did not reach socket serialization")
		}
		time.Sleep(time.Millisecond)
	}
	// On the buggy ordering, the second proof happens before sendMu and this
	// channel closes. On the fixed ordering it cannot happen while the lock is
	// held. Either way, install a remote successor before releasing the socket.
	select {
	case <-store.second:
	case <-time.After(75 * time.Millisecond):
	}
	if err := base.ForceReleaseRouteLease(context.Background(), routeID); err != nil {
		t.Fatal(err)
	}
	if _, _, claimed, err := base.ClaimRouteActivation(context.Background(), routeID, "round14-proof-node-b", deviceID, tokenB, routeLeaseTTL); err != nil || !claimed {
		t.Fatalf("claim successor: claimed=%v err=%v", claimed, err)
	}
	if updated, err := base.SetRouteActivationStatus(context.Background(), routeID, "round14-proof-node-b", deviceID, tokenB, "active", time.Now().UTC().Format(time.RFC3339Nano)); err != nil || !updated {
		t.Fatalf("activate successor: updated=%v err=%v", updated, err)
	}
	tc.sendMu.Unlock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("predecessor request did not settle")
	}
	if got := writes.Load(); got != 0 {
		t.Fatalf("stale route generation wrote after successor claim: writes=%d", got)
	}
}
