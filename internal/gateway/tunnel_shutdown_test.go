package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"oss-commands-gateway/internal/config"
)

type shutdownAwareTunnelStore struct {
	StateStore

	closed         atomic.Bool
	postCloseCalls atomic.Int32
	renewEntered   chan struct{}
	renewExited    chan struct{}
	renewOnce      sync.Once
	exitOnce       sync.Once
}

func (s *shutdownAwareTunnelStore) noteCall() {
	if s.closed.Load() {
		s.postCloseCalls.Add(1)
	}
}

func (s *shutdownAwareTunnelStore) RenewRouteActivationLease(
	ctx context.Context,
	routeID, nodeID, ownerToken string,
	ttl time.Duration,
) (RouteLease, bool, error) {
	s.noteCall()
	s.renewOnce.Do(func() { close(s.renewEntered) })
	<-ctx.Done()
	s.noteCall()
	s.exitOnce.Do(func() { close(s.renewExited) })
	return RouteLease{}, false, ctx.Err()
}

func (s *shutdownAwareTunnelStore) GetActiveRouteDevice(ctx context.Context, routeID string) (string, bool, error) {
	s.noteCall()
	return s.StateStore.GetActiveRouteDevice(ctx, routeID)
}

func (s *shutdownAwareTunnelStore) Close() error {
	s.closed.Store(true)
	return nil
}

func TestTunnelShutdownInterruptsAndDrainsAllSocketWork(t *testing.T) {
	base := NewInMemoryStateStore()
	const (
		deviceID = "shutdown-tunnel-device"
		ownerUID = "shutdown-tunnel-owner"
	)
	if err := base.SaveDevice(context.Background(), deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	store := &shutdownAwareTunnelStore{
		StateStore:   base,
		renewEntered: make(chan struct{}),
		renewExited:  make(chan struct{}),
	}
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{
		Store:  store,
		NodeID: "shutdown-tunnel-node",
	})
	h.tunnelPingEvery = 5 * time.Millisecond
	h.tunnelLeaseRenewEvery = 5 * time.Millisecond

	pingEntered := make(chan struct{})
	pingExited := make(chan struct{})
	var pingOnce sync.Once
	var pingExitOnce sync.Once
	h.tunnelPingControlFn = func(tc *tunnelConn) error {
		pingOnce.Do(func() { close(pingEntered) })
		<-tc.ctx.Done()
		pingExitOnce.Do(func() { close(pingExited) })
		return tc.ctx.Err()
	}

	_, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()
	conn := mustDialWS(t, wsBase+"/gateway/v1/integrations/tunnel/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer conn.Close()
	_ = mustReadWSJSONByType(t, conn, 2*time.Second, "tunnel.connected")

	h.mu.Lock()
	tc := h.tunnelConns[deviceID]
	if tc == nil {
		h.mu.Unlock()
		t.Fatal("tunnel was not published after tunnel.connected")
	}
	tc.activatedRoutes["shutdown-route"] = true
	h.mu.Unlock()

	select {
	case <-pingEntered:
	case <-time.After(time.Second):
		t.Fatal("ping worker did not start")
	}
	select {
	case <-store.renewEntered:
	case <-time.After(time.Second):
		t.Fatal("lease heartbeat did not enter the store")
	}

	h.agentLifecycleMu.Lock()
	liveBefore := len(h.tunnelLiveSockets)
	h.agentLifecycleMu.Unlock()
	if liveBefore != 1 {
		t.Fatalf("expected one tracked tunnel socket before shutdown, got %d", liveBefore)
	}

	clientReadDone := make(chan error, 1)
	go func() {
		_, _, err := conn.ReadMessage()
		clientReadDone <- err
	}()
	shutdownDone := make(chan struct{})
	go func() {
		h.Close()
		_ = store.Close()
		close(shutdownDone)
	}()

	select {
	case err := <-clientReadDone:
		if err == nil {
			t.Fatal("client read unexpectedly succeeded after handler shutdown")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not interrupt the tunnel WebSocket read")
	}
	select {
	case <-shutdownDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not drain the tunnel callback and workers")
	}
	select {
	case <-pingExited:
	default:
		t.Fatal("Close returned before the blocked ping worker exited")
	}
	select {
	case <-store.renewExited:
	default:
		t.Fatal("Close returned before the blocked lease renewal exited")
	}

	h.mu.RLock()
	remainingConns := len(h.tunnelConns)
	remainingOwners := len(h.tunnelConnCountByOwner)
	h.mu.RUnlock()
	h.agentLifecycleMu.Lock()
	remainingLive := len(h.tunnelLiveSockets)
	h.agentLifecycleMu.Unlock()
	if remainingConns != 0 || remainingOwners != 0 || remainingLive != 0 {
		t.Fatalf("tunnel shutdown leaked state: conns=%d owners=%d live=%d", remainingConns, remainingOwners, remainingLive)
	}
	if calls := store.postCloseCalls.Load(); calls != 0 {
		t.Fatalf("tunnel work reached the store after Close returned: %d call(s)", calls)
	}
}

type blockingCancelDeadlineStore struct {
	StateStore
	entered        chan struct{}
	exited         chan struct{}
	enterOnce      sync.Once
	exitOnce       sync.Once
	closed         atomic.Bool
	postCloseCalls atomic.Int32
}

func (s *blockingCancelDeadlineStore) GetSession(ctx context.Context, sessionID string) (*sessionState, bool, error) {
	if s.closed.Load() {
		s.postCloseCalls.Add(1)
	}
	s.enterOnce.Do(func() { close(s.entered) })
	<-ctx.Done()
	if s.closed.Load() {
		s.postCloseCalls.Add(1)
	}
	s.exitOnce.Do(func() { close(s.exited) })
	return nil, false, ctx.Err()
}

func (s *blockingCancelDeadlineStore) Close() error {
	s.closed.Store(true)
	return nil
}

func TestHandlerCloseJoinsBlockedCancelDeadlineStoreCall(t *testing.T) {
	store := &blockingCancelDeadlineStore{
		StateStore: NewInMemoryStateStore(),
		entered:    make(chan struct{}),
		exited:     make(chan struct{}),
	}
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{Store: store})
	h.enqueueCancelDeadline("shutdown-cancel-session", time.Now().Add(-time.Second), true)

	select {
	case <-store.entered:
	case <-time.After(time.Second):
		t.Fatal("cancel deadline worker did not enter GetSession")
	}

	done := make(chan struct{})
	go func() {
		h.Close()
		_ = store.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not cancel and join the blocked deadline worker")
	}
	select {
	case <-store.exited:
	default:
		t.Fatal("Close returned before GetSession exited")
	}
	if calls := store.postCloseCalls.Load(); calls != 0 {
		t.Fatalf("deadline worker used the store after it closed: %d call(s)", calls)
	}
	h.cancelScheduleMu.Lock()
	queued := len(h.cancelScheduleBySession)
	h.cancelScheduleMu.Unlock()
	if queued != 0 {
		t.Fatalf("shutdown requeued %d cancel deadline(s)", queued)
	}
}

type slowRouteRenewStore struct {
	StateStore
	current atomic.Int32
	max     atomic.Int32
	calls   atomic.Int32
}

type blockedLostRouteRenewStore struct {
	StateStore
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (s *blockedLostRouteRenewStore) RenewRouteActivationLease(
	ctx context.Context,
	_, _, _ string,
	_ time.Duration,
) (RouteLease, bool, error) {
	s.once.Do(func() { close(s.entered) })
	select {
	case <-s.release:
		return RouteLease{}, false, nil
	case <-ctx.Done():
		return RouteLease{}, false, ctx.Err()
	}
}

func (s *slowRouteRenewStore) RenewRouteActivationLease(
	ctx context.Context,
	routeID, nodeID, ownerToken string,
	ttl time.Duration,
) (RouteLease, bool, error) {
	s.calls.Add(1)
	current := s.current.Add(1)
	defer s.current.Add(-1)
	for {
		previous := s.max.Load()
		if current <= previous || s.max.CompareAndSwap(previous, current) {
			break
		}
	}
	<-ctx.Done()
	return RouteLease{}, false, ctx.Err()
}

func TestTunnelLeaseSweepIsConcurrentAndPerCallBounded(t *testing.T) {
	store := &slowRouteRenewStore{StateStore: NewInMemoryStateStore()}
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{
		Store:  store,
		NodeID: "renew-node",
	})
	defer h.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tc := &tunnelConn{
		deviceID:        "renew-device",
		connID:          "renew-conn",
		ctx:             ctx,
		cancel:          cancel,
		activatedRoutes: make(map[string]bool),
		routeBusSubs:    make(map[string]*routeBusSub),
	}
	for i := 0; i < maxIntegrationRoutesPerOwner; i++ {
		tc.activatedRoutes[fmt.Sprintf("route-%03d", i)] = true
	}
	h.mu.Lock()
	h.tunnelConns[tc.deviceID] = tc
	h.mu.Unlock()

	const (
		callTimeout = 20 * time.Millisecond
		workers     = 25
	)
	started := time.Now()
	h.renewTunnelLeasesWithLimits(tc, callTimeout, workers)
	elapsed := time.Since(started)

	if calls := store.calls.Load(); calls != maxIntegrationRoutesPerOwner {
		t.Fatalf("renew calls: want %d, got %d", maxIntegrationRoutesPerOwner, calls)
	}
	if max := store.max.Load(); max < 2 || max > workers {
		t.Fatalf("renew concurrency: want 2..%d, got %d", workers, max)
	}
	// Serial renewal would take two seconds. Four bounded concurrent batches
	// should finish near 80ms, with generous headroom for a loaded race run.
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("bounded concurrent renewal took %s", elapsed)
	}
}

func TestLostLeaseCleanupCannotDeleteConcurrentReactivation(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &blockedLostRouteRenewStore{
		StateStore: base,
		entered:    make(chan struct{}),
		release:    make(chan struct{}),
	}
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{
		Store: store, NodeID: "route-gate-node",
	})
	defer h.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const routeID = "route_gate_reactivation"
	now := time.Now().UTC().Format(time.RFC3339Nano)
	if err := base.SaveIntegrationRoute(ctx, &integrationRoute{
		RouteID: routeID, OwnerUID: "owner", DeviceID: "device", InterfaceType: "test",
		TokenAuthMode: "path", Status: "active", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	tc := &tunnelConn{
		deviceID: "device", ownerUID: "owner", connID: "tun:epoch:1", ctx: ctx, cancel: cancel,
		activatedRoutes:       map[string]bool{routeID: true},
		routeActivationTokens: map[string]string{routeID: "tun:epoch:1:act:old"},
		routeBusSubs:          make(map[string]*routeBusSub),
	}
	oldToken := tc.routeActivationTokens[routeID]
	if _, _, claimed, err := base.ClaimRouteActivation(ctx, routeID, h.nodeID, tc.deviceID, oldToken, routeLeaseTTL); err != nil || !claimed {
		t.Fatalf("seed activation: claimed=%v err=%v", claimed, err)
	}
	h.mu.Lock()
	h.tunnelConns[tc.deviceID] = tc
	h.mu.Unlock()

	renewDone := make(chan struct{})
	go func() {
		h.renewTunnelLeasesWithLimits(tc, time.Second, 1)
		close(renewDone)
	}()
	<-store.entered

	activateDone := make(chan error, 1)
	newToken := "tun:epoch:1:act:new"
	go func() {
		if !tc.acquireFrame(ctx) {
			activateDone <- ctx.Err()
			return
		}
		defer tc.releaseFrame()
		if _, _, claimed, err := base.ClaimRouteActivation(ctx, routeID, h.nodeID, tc.deviceID, newToken, routeLeaseTTL); err != nil || !claimed {
			activateDone <- fmt.Errorf("reclaim: claimed=%v err=%w", claimed, err)
			return
		}
		reactivatedAt := time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)
		updated, err := base.SetRouteActivationStatus(ctx, routeID, h.nodeID, tc.deviceID, newToken, "active", reactivatedAt)
		if err != nil || !updated {
			activateDone <- fmt.Errorf("status: updated=%v err=%w", updated, err)
			return
		}
		h.mu.Lock()
		tc.activatedRoutes[routeID] = true
		tc.routeActivationTokens[routeID] = newToken
		h.mu.Unlock()
		activateDone <- nil
	}()

	select {
	case err := <-activateDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("reactivation was blocked behind an unrelated renewal result")
	}
	close(store.release)
	<-renewDone
	lease, leased, err := base.GetRouteLease(ctx, routeID)
	if err != nil || !leased || lease.OwnerToken != newToken {
		t.Fatalf("new activation lease was removed: lease=%+v leased=%v err=%v", lease, leased, err)
	}
	route, found, err := base.GetIntegrationRoute(ctx, routeID)
	if err != nil || !found || route == nil || route.Status != "active" {
		t.Fatalf("new activation status was removed: route=%+v found=%v err=%v", route, found, err)
	}
}

func TestTunnelSocketRejectedAfterHandlerClose(t *testing.T) {
	h := NewHandler(&config.Config{StateBackend: config.StateBackendMemory})
	h.Close()
	if !h.isAgentClosing() {
		t.Fatal("handler did not enter closing state")
	}
	_, _, _, admitted := h.beginTunnelSocket(nil)
	if admitted {
		t.Fatal("tunnel socket admitted after Handler.Close")
	}
}

func TestTunnelReconnectFencesStaleGeneration(t *testing.T) {
	store := NewInMemoryStateStore()
	const (
		deviceID = "reconnect-tunnel-device"
		ownerUID = "reconnect-tunnel-owner"
		routeID  = "route_reconnect_stale"
	)
	if err := store.SaveDevice(context.Background(), deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if err := store.SaveIntegrationRoute(context.Background(), &integrationRoute{
		RouteID:       routeID,
		OwnerUID:      ownerUID,
		DeviceID:      deviceID,
		InterfaceType: "test",
		TokenAuthMode: "path",
		Status:        "provisioned",
		CreatedAt:     now,
		UpdatedAt:     now,
	}); err != nil {
		t.Fatal(err)
	}
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{
		Store:  store,
		NodeID: "reconnect-tunnel-node",
	})
	_, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()
	defer h.Close()

	connA := mustDialWS(t, wsBase+"/gateway/v1/integrations/tunnel/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer connA.Close()
	_ = mustReadWSJSONByType(t, connA, 2*time.Second, "tunnel.connected")
	h.mu.RLock()
	stale := h.tunnelConns[deviceID]
	h.mu.RUnlock()
	if stale == nil {
		t.Fatal("first tunnel generation was not published")
	}

	connB := mustDialWS(t, wsBase+"/gateway/v1/integrations/tunnel/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer connB.Close()
	_ = mustReadWSJSONByType(t, connB, 2*time.Second, "tunnel.connected")

	_ = connA.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := connA.ReadMessage(); err == nil {
		t.Fatal("superseded tunnel generation remained readable")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		h.agentLifecycleMu.Lock()
		live := len(h.tunnelLiveSockets)
		h.agentLifecycleMu.Unlock()
		if live == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("superseded tunnel callback did not exit; live=%d", live)
		}
		time.Sleep(5 * time.Millisecond)
	}

	activatePayload, err := json.Marshal(map[string]any{
		"type":       "tunnel.activate",
		"request_id": "stale-activate",
		"routes":     []any{routeID},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.handleTunnelFrame(stale.ctx, stale, activatePayload)
	if activeDevice, active, err := store.GetActiveRouteDevice(context.Background(), routeID); err != nil || active {
		t.Fatalf("stale activation mutated active route: device=%q active=%v err=%v", activeDevice, active, err)
	}
	if lease, found, err := store.GetRouteLease(context.Background(), routeID); err != nil || found {
		t.Fatalf("stale activation claimed route lease: lease=%+v found=%v err=%v", lease, found, err)
	}

	responseCh := make(chan *tunnelResponse, 1)
	h.mu.Lock()
	h.inflightRequests["stale-response"] = &inflightRequest{
		requestID:  "stale-response",
		routeID:    routeID,
		deviceID:   deviceID,
		responseCh: responseCh,
		createdAt:  time.Now().UTC(),
	}
	h.mu.Unlock()
	responsePayload, err := json.Marshal(map[string]any{
		"type":       "tunnel.response",
		"request_id": "stale-response",
		"status":     200,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.handleTunnelFrame(stale.ctx, stale, responsePayload)
	h.mu.RLock()
	_, stillInflight := h.inflightRequests["stale-response"]
	h.mu.RUnlock()
	if !stillInflight {
		t.Fatal("stale generation consumed the current tunnel's inflight response")
	}
	select {
	case <-responseCh:
		t.Fatal("stale generation delivered an inflight response")
	default:
	}
}

type blockingActivationCommitStore struct {
	StateStore
	targetRoute string
	committed   chan struct{}
	release     chan struct{}
	once        sync.Once
}

func (s *blockingActivationCommitStore) ClaimRouteActivation(ctx context.Context, routeID, nodeID, deviceID, ownerToken string, ttl time.Duration) (RouteLease, string, bool, error) {
	lease, previous, claimed, err := s.StateStore.ClaimRouteActivation(ctx, routeID, nodeID, deviceID, ownerToken, ttl)
	if err == nil && claimed && routeID == s.targetRoute {
		s.once.Do(func() { close(s.committed) })
		<-s.release
	}
	return lease, previous, claimed, err
}

func TestTunnelReconnectDrainsActivationCommittedByAdmittedFrame(t *testing.T) {
	base := NewInMemoryStateStore()
	const (
		deviceID = "drain-activation-device"
		ownerUID = "drain-activation-owner"
		routeID  = "rt_0123456789abcdef0123456789abcdef"
	)
	if err := base.SaveDevice(context.Background(), deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if err := base.SaveIntegrationRoute(context.Background(), &integrationRoute{
		RouteID: routeID, OwnerUID: ownerUID, DeviceID: deviceID,
		InterfaceType: "test", TokenAuthMode: "path", Status: "provisioned",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	store := &blockingActivationCommitStore{
		StateStore: base, targetRoute: routeID,
		committed: make(chan struct{}), release: make(chan struct{}),
	}
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{Store: store, NodeID: "drain-node"})
	_, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()
	defer h.Close()

	connA := mustDialWS(t, wsBase+"/gateway/v1/integrations/tunnel/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer connA.Close()
	_ = mustReadWSJSONByType(t, connA, 2*time.Second, "tunnel.connected")
	if err := connA.WriteJSON(map[string]any{
		"type": "tunnel.activate", "request_id": "blocked-activation", "routes": []any{routeID},
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-store.committed:
	case <-time.After(time.Second):
		t.Fatal("activation did not commit before blocking")
	}

	connB := mustDialWS(t, wsBase+"/gateway/v1/integrations/tunnel/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer connB.Close()
	type readResult struct {
		payload []byte
		err     error
	}
	connectedB := make(chan readResult, 1)
	go func() {
		_, payload, err := connB.ReadMessage()
		connectedB <- readResult{payload: payload, err: err}
	}()
	select {
	case result := <-connectedB:
		t.Fatalf("replacement installed before admitted activation drained: payload=%s err=%v", result.payload, result.err)
	case <-time.After(75 * time.Millisecond):
	}
	close(store.release)
	select {
	case result := <-connectedB:
		if result.err != nil {
			t.Fatalf("replacement connect failed after drain: %v", result.err)
		}
		var frame map[string]any
		if err := json.Unmarshal(result.payload, &frame); err != nil || firstStringMap(frame, "type") != "tunnel.connected" {
			t.Fatalf("replacement frame=%s err=%v", result.payload, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("replacement did not install after admitted activation settled")
	}

	if device, active, err := base.GetActiveRouteDevice(context.Background(), routeID); err != nil || active {
		t.Fatalf("predecessor activation survived replacement cleanup: device=%q active=%v err=%v", device, active, err)
	}
	route, found, err := base.GetIntegrationRoute(context.Background(), routeID)
	if err != nil || !found || route == nil || route.Status != "provisioned" {
		t.Fatalf("route status not reconciled after predecessor drain: route=%+v found=%v err=%v", route, found, err)
	}
}

type blockingTunnelResponseBus struct {
	MessageBus
	entered chan struct{}
	release chan struct{}
	exited  chan struct{}
	once    sync.Once
	calls   atomic.Int32
}

func (b *blockingTunnelResponseBus) PublishTunnelResponse(context.Context, string, TunnelResponseMessage) error {
	b.calls.Add(1)
	b.once.Do(func() { close(b.entered) })
	<-b.release
	close(b.exited)
	return nil
}

func TestTunnelReconnectDrainsResponseDeliveryAndRejectsQueuedStaleFrame(t *testing.T) {
	store := NewInMemoryStateStore()
	const (
		deviceID = "drain-response-device"
		ownerUID = "drain-response-owner"
	)
	if err := store.SaveDevice(context.Background(), deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	bus := &blockingTunnelResponseBus{
		MessageBus: NewInMemoryMessageBus(),
		entered:    make(chan struct{}), release: make(chan struct{}), exited: make(chan struct{}),
	}
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{
		Store: store, Bus: bus, NodeID: "drain-response-node",
	})
	_, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()
	defer h.Close()

	connA := mustDialWS(t, wsBase+"/gateway/v1/integrations/tunnel/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer connA.Close()
	_ = mustReadWSJSONByType(t, connA, 2*time.Second, "tunnel.connected")
	h.mu.Lock()
	stale := h.tunnelConns[deviceID]
	h.inflightRequests["admitted-response"] = &inflightRequest{
		requestID: "admitted-response", routeID: "route-admitted", deviceID: deviceID,
		publishResponseToBus: true, createdAt: time.Now().UTC(),
	}
	h.mu.Unlock()
	if err := connA.WriteJSON(map[string]any{
		"type": "tunnel.response", "request_id": "admitted-response", "status": 200,
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-bus.entered:
	case <-time.After(time.Second):
		t.Fatal("admitted response did not reach its blocked delivery")
	}

	connB := mustDialWS(t, wsBase+"/gateway/v1/integrations/tunnel/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer connB.Close()
	connectedB := make(chan error, 1)
	go func() {
		_, payload, err := connB.ReadMessage()
		if err == nil {
			var frame map[string]any
			err = json.Unmarshal(payload, &frame)
			if err == nil && firstStringMap(frame, "type") != "tunnel.connected" {
				err = fmt.Errorf("unexpected frame %s", payload)
			}
		}
		connectedB <- err
	}()
	select {
	case err := <-connectedB:
		t.Fatalf("replacement installed before response delivery settled: %v", err)
	case <-time.After(75 * time.Millisecond):
	}

	queuedCh := make(chan *tunnelResponse, 1)
	h.mu.Lock()
	h.inflightRequests["queued-stale-response"] = &inflightRequest{
		requestID: "queued-stale-response", routeID: "route-queued", deviceID: deviceID,
		responseCh: queuedCh, createdAt: time.Now().UTC(),
	}
	h.mu.Unlock()
	queuedPayload, err := json.Marshal(map[string]any{
		"type": "tunnel.response", "request_id": "queued-stale-response", "status": 201,
	})
	if err != nil {
		t.Fatal(err)
	}
	queuedDone := make(chan struct{})
	go func() {
		h.handleTunnelFrame(stale.ctx, stale, queuedPayload)
		close(queuedDone)
	}()

	close(bus.release)
	select {
	case err := <-connectedB:
		if err != nil {
			t.Fatalf("replacement failed after response drain: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("replacement did not install after response delivery settled")
	}
	select {
	case <-queuedDone:
	case <-time.After(time.Second):
		t.Fatal("queued stale response did not leave frame admission")
	}
	if calls := bus.calls.Load(); calls != 1 {
		t.Fatalf("stale queued response published; calls=%d", calls)
	}
	h.mu.RLock()
	_, stillInflight := h.inflightRequests["queued-stale-response"]
	h.mu.RUnlock()
	if !stillInflight {
		t.Fatal("queued stale response consumed the replacement generation's inflight request")
	}
	select {
	case <-queuedCh:
		t.Fatal("queued stale response was delivered")
	default:
	}
}

type slowRouteCleanupStore struct {
	StateStore
	slowRoute string
}

func (s *slowRouteCleanupStore) DeactivateRouteActivation(ctx context.Context, routeID, nodeID, deviceID, ownerToken, status, updatedAt string) (bool, error) {
	if routeID == s.slowRoute {
		<-ctx.Done()
		return false, ctx.Err()
	}
	return s.StateStore.DeactivateRouteActivation(ctx, routeID, nodeID, deviceID, ownerToken, status, updatedAt)
}

func TestTunnelRouteCleanupDoesNotHeadOfLineBlockOtherRoutes(t *testing.T) {
	base := NewInMemoryStateStore()
	const (
		deviceID = "cleanup-routes-device"
		ownerUID = "cleanup-routes-owner"
		slowID   = "route_cleanup_slow"
		fastID   = "route_cleanup_fast"
	)
	now := time.Now().UTC().Format(time.RFC3339)
	for _, routeID := range []string{slowID, fastID} {
		if err := base.SaveIntegrationRoute(context.Background(), &integrationRoute{
			RouteID: routeID, OwnerUID: ownerUID, DeviceID: deviceID,
			InterfaceType: "test", TokenAuthMode: "path", Status: "active",
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if _, _, claimed, err := base.ClaimRouteActivation(context.Background(), routeID, "cleanup-node", deviceID, "cleanup-conn", routeLeaseTTL); err != nil || !claimed {
			t.Fatalf("claim %s: claimed=%v err=%v", routeID, claimed, err)
		}
	}
	store := &slowRouteCleanupStore{StateStore: base, slowRoute: slowID}
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{Store: store, NodeID: "cleanup-node"})
	defer h.Close()
	tc := &tunnelConn{
		deviceID: deviceID, ownerUID: ownerUID, connID: "cleanup-conn", ctx: context.Background(),
		activatedRoutes: map[string]bool{slowID: true, fastID: true}, routeBusSubs: make(map[string]*routeBusSub),
	}
	started := time.Now()
	h.deactivateAllTunnelRoutesWithLimits(context.Background(), tc, "test", 20*time.Millisecond, 2)
	if elapsed := time.Since(started); elapsed >= 250*time.Millisecond {
		t.Fatalf("concurrent route cleanup took %s", elapsed)
	}
	if device, active, err := base.GetActiveRouteDevice(context.Background(), fastID); err != nil || active {
		t.Fatalf("fast route remained active: device=%q active=%v err=%v", device, active, err)
	}
	if _, found, err := base.GetRouteLease(context.Background(), fastID); err != nil || found {
		t.Fatalf("fast route lease survived cleanup: found=%v err=%v", found, err)
	}
	fastRoute, found, err := base.GetIntegrationRoute(context.Background(), fastID)
	if err != nil || !found || fastRoute == nil || fastRoute.Status != "provisioned" {
		t.Fatalf("fast route status not cleaned: route=%+v found=%v err=%v", fastRoute, found, err)
	}
}

func TestTunnelRouteCleanupAtomicallyClearsBindingLeaseAndStatus(t *testing.T) {
	base := NewInMemoryStateStore()
	const (
		deviceID = "cleanup-deadline-device"
		ownerUID = "cleanup-deadline-owner"
		routeID  = "route_cleanup_deadline"
	)
	now := time.Now().UTC().Format(time.RFC3339)
	if err := base.SaveIntegrationRoute(context.Background(), &integrationRoute{
		RouteID: routeID, OwnerUID: ownerUID, DeviceID: deviceID,
		InterfaceType: "test", TokenAuthMode: "path", Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, claimed, err := base.ClaimRouteActivation(context.Background(), routeID, "cleanup-node", deviceID, "cleanup-atomic-conn", routeLeaseTTL); err != nil || !claimed {
		t.Fatalf("claim: claimed=%v err=%v", claimed, err)
	}
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{Store: base, NodeID: "cleanup-node"})
	defer h.Close()
	tc := &tunnelConn{
		deviceID: deviceID, ownerUID: ownerUID, connID: "cleanup-atomic-conn", ctx: context.Background(),
		activatedRoutes: map[string]bool{routeID: true}, routeBusSubs: make(map[string]*routeBusSub),
	}

	h.deactivateAllTunnelRoutesWithLimits(context.Background(), tc, "test", 50*time.Millisecond, 1)
	route, found, err := base.GetIntegrationRoute(context.Background(), routeID)
	if err != nil || !found || route == nil || route.Status != "provisioned" {
		t.Fatalf("atomic status cleanup was not applied: route=%+v found=%v err=%v", route, found, err)
	}
	if _, active, err := base.GetActiveRouteDevice(context.Background(), routeID); err != nil || active {
		t.Fatalf("atomic cleanup left active binding: active=%v err=%v", active, err)
	}
	if _, leased, err := base.GetRouteLease(context.Background(), routeID); err != nil || leased {
		t.Fatalf("atomic cleanup left lease: leased=%v err=%v", leased, err)
	}
}

func TestLostLeaseCleanupCannotClobberSuccessorActivation(t *testing.T) {
	base := NewInMemoryStateStore()
	const (
		deviceID = "cleanup-successor-device"
		ownerUID = "cleanup-successor-owner"
		routeID  = "route_cleanup_successor"
	)
	now := time.Now().UTC().Format(time.RFC3339)
	if err := base.SaveIntegrationRoute(context.Background(), &integrationRoute{
		RouteID: routeID, OwnerUID: ownerUID, DeviceID: deviceID,
		InterfaceType: "test", TokenAuthMode: "path", Status: "active",
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, claimed, err := base.ClaimRouteActivation(context.Background(), routeID, "old-node", deviceID, "old-conn", routeLeaseTTL); err != nil || !claimed {
		t.Fatalf("old activation: claimed=%v err=%v", claimed, err)
	}
	if err := base.ForceReleaseRouteLease(context.Background(), routeID); err != nil {
		t.Fatal(err)
	}
	if _, _, claimed, err := base.ClaimRouteActivation(context.Background(), routeID, "new-node", deviceID, "new-conn", routeLeaseTTL); err != nil || !claimed {
		t.Fatalf("successor activation: claimed=%v err=%v", claimed, err)
	}
	if updated, err := base.SetRouteActivationStatus(context.Background(), routeID, "new-node", deviceID, "new-conn", "active", time.Now().UTC().Format(time.RFC3339Nano)); err != nil || !updated {
		t.Fatalf("successor status commit: updated=%v err=%v", updated, err)
	}

	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{Store: base, NodeID: "old-node"})
	defer h.Close()
	old := &tunnelConn{
		deviceID: deviceID, ownerUID: ownerUID, connID: "old-conn", ctx: context.Background(),
		activatedRoutes: map[string]bool{routeID: true}, routeBusSubs: make(map[string]*routeBusSub),
	}
	h.mu.Lock()
	h.tunnelConns[deviceID] = old
	h.mu.Unlock()
	h.handleLostTunnelLease(old, routeID, old.connID)

	if device, active, err := base.GetActiveRouteDevice(context.Background(), routeID); err != nil || !active || device != deviceID {
		t.Fatalf("stale cleanup changed successor binding: device=%q active=%v err=%v", device, active, err)
	}
	lease, leased, err := base.GetRouteLease(context.Background(), routeID)
	if err != nil || !leased || lease.NodeID != "new-node" || lease.OwnerToken != "new-conn" {
		t.Fatalf("stale cleanup changed successor lease: lease=%+v leased=%v err=%v", lease, leased, err)
	}
	route, found, err := base.GetIntegrationRoute(context.Background(), routeID)
	if err != nil || !found || route == nil || route.Status != "active" {
		t.Fatalf("stale cleanup changed successor status: route=%+v found=%v err=%v", route, found, err)
	}
}
