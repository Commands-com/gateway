package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

// Spec 57 post-build gateway ownership/relay regressions.

type failFirstPresenceFenceStore struct {
	StateStore
	mu       sync.Mutex
	failNext bool
	offline  chan struct{}
}

func (s *failFirstPresenceFenceStore) SetDeviceOffline(ctx context.Context, deviceID, nodeID, connID string) error {
	err := s.StateStore.SetDeviceOffline(ctx, deviceID, nodeID, connID)
	if err == nil {
		select {
		case s.offline <- struct{}{}:
		default:
		}
	}
	return err
}

func (s *failFirstPresenceFenceStore) AcquireAgentOwnershipFence(
	ctx context.Context,
	deviceID, expectedOwnerUID, nodeID, connID string,
) (AgentOwnershipFenceLease, bool, error) {
	s.mu.Lock()
	fail := s.failNext
	s.failNext = false
	s.mu.Unlock()
	if fail {
		return nil, false, errors.New("injected presence-fence failure")
	}
	return s.StateStore.AcquireAgentOwnershipFence(ctx, deviceID, expectedOwnerUID, nodeID, connID)
}

type transientGenerationCleanupStore struct {
	StateStore
	mu              sync.Mutex
	releaseFailures int
	offlineFailures int
	releaseCalls    int
	offlineCalls    int
}

func (s *transientGenerationCleanupStore) ReleaseAgentOwnership(
	ctx context.Context,
	deviceID, nodeID, connID string,
) error {
	s.mu.Lock()
	s.releaseCalls++
	fail := s.releaseFailures > 0
	if fail {
		s.releaseFailures--
	}
	s.mu.Unlock()
	if fail {
		return errors.New("injected ownership-release failure")
	}
	return s.StateStore.ReleaseAgentOwnership(ctx, deviceID, nodeID, connID)
}

func (s *transientGenerationCleanupStore) SetDeviceOffline(
	ctx context.Context,
	deviceID, nodeID, connID string,
) error {
	s.mu.Lock()
	s.offlineCalls++
	fail := s.offlineFailures > 0
	if fail {
		s.offlineFailures--
	}
	s.mu.Unlock()
	if fail {
		return errors.New("injected presence-offline failure")
	}
	return s.StateStore.SetDeviceOffline(ctx, deviceID, nodeID, connID)
}

func (s *transientGenerationCleanupStore) calls() (release, offline int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.releaseCalls, s.offlineCalls
}

// blockFirstAgentFenceRenewUntilCanceled makes one background renewal remain
// in flight until Release cancels the lease's renewal context. It pins the
// distinction between a self-cancelled renewal and an actual uncertain fence:
// the former must not poison the final post-operation validation.
type blockFirstAgentFenceRenewUntilCanceled struct {
	mu      sync.Mutex
	blocked bool
	entered chan struct{}
}

func (h *blockFirstAgentFenceRenewUntilCanceled) DialHook(next redis.DialHook) redis.DialHook {
	return next
}

func (h *blockFirstAgentFenceRenewUntilCanceled) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		name := strings.ToLower(cmd.Name())
		args := cmd.Args()
		matches := (name == "eval" || name == "evalsha") && len(args) >= 2 &&
			(fmt.Sprint(args[1]) == luaRenewAgentFence.Hash() ||
				strings.Contains(fmt.Sprint(args[1]), "registryExpiry <= nowMS or redis.call('GET', KEYS[1]) ~= ARGV[1]"))
		if !matches {
			return next(ctx, cmd)
		}
		h.mu.Lock()
		if h.blocked {
			h.mu.Unlock()
			return next(ctx, cmd)
		}
		h.blocked = true
		close(h.entered)
		h.mu.Unlock()
		<-ctx.Done()
		return ctx.Err()
	}
}

func (h *blockFirstAgentFenceRenewUntilCanceled) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func TestRedisAgentFenceReleaseDoesNotTreatSelfCanceledRenewalAsLoss(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	t.Cleanup(func() { _ = store.Close() })
	store.agentFenceLeaseTTL = 2 * time.Second
	store.agentFenceRenewEvery = 10 * time.Millisecond
	hook := &blockFirstAgentFenceRenewUntilCanceled{entered: make(chan struct{})}
	store.agentFenceRDB.AddHook(hook)

	lease, err := store.acquireRedisAgentFence(context.Background(), "release-cancels-renew-device")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-hook.entered:
	case <-time.After(time.Second):
		t.Fatal("background fence renewal did not enter the blocking hook")
	}

	held, err := lease.Release()
	if err != nil || !held {
		t.Fatalf("self-cancelled renewal poisoned final fence validation: held=%v err=%v", held, err)
	}
	if err := lease.Err(); err != nil {
		t.Fatalf("normal release recorded a fence-loss cause: %v", err)
	}
	select {
	case <-lease.Lost():
		t.Fatal("normal release closed the lease-loss signal")
	default:
	}
}

func TestRedisAgentFenceLeaseExceedsBoundedHoldAndRenews(t *testing.T) {
	if defaultRedisAgentFenceLeaseTTL <= agentOwnershipFenceMaxHold {
		t.Fatalf("Redis fence lease %s must exceed maximum fenced hold %s",
			defaultRedisAgentFenceLeaseTTL, agentOwnershipFenceMaxHold)
	}

	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	// Millisecond-scale margins make this assert scheduler timing rather than
	// renewal behaviour: under -race with the package running in parallel the
	// renewal goroutine can be starved past a 120ms lease and the test fails
	// spuriously. The renew:TTL ratio (and therefore what is being tested) is
	// unchanged; only the absolute slack grows.
	store.agentFenceLeaseTTL = 600 * time.Millisecond
	store.agentFenceRenewEvery = 100 * time.Millisecond
	store.agentFenceRetryDelay = time.Millisecond

	lease, err := store.acquireRedisAgentFence(context.Background(), "renewed-fence-device")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = lease.Release() }()

	// Remain held for several original lease periods. A non-renewed SetNX
	// mutex would have expired and admitted the contender.
	time.Sleep(1400 * time.Millisecond)
	if ttl, err := rdb.PTTL(context.Background(), rKeyAgentFence+"renewed-fence-device").Result(); err != nil || ttl <= 0 {
		t.Fatalf("renewed ownership fence expired while held: ttl=%s err=%v", ttl, err)
	}
	contenderCtx, contenderCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer contenderCancel()
	if contenderLease, contenderErr := store.acquireRedisAgentFence(contenderCtx, "renewed-fence-device"); !errors.Is(contenderErr, context.DeadlineExceeded) {
		if contenderLease != nil {
			_, _ = contenderLease.Release()
		}
		t.Fatalf("contender crossed renewed fence: %v", contenderErr)
	}

	if held, err := lease.Release(); err != nil || !held {
		t.Fatalf("release renewed fence: held=%v err=%v", held, err)
	}
	if exists, err := rdb.Exists(context.Background(), rKeyAgentFence+"renewed-fence-device").Result(); err != nil || exists != 0 {
		t.Fatalf("release did not remove exact fence token: exists=%d err=%v", exists, err)
	}
}

func TestRedisReconnectWaitsPastFormerTwoSecondFenceBudget(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	ctx := context.Background()
	const deviceID = "redis-slow-reconnect-device"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "old-node", "old-conn", presenceTTL); err != nil {
		t.Fatal(err)
	}
	created, err := store.CreateSession(ctx, &sessionState{
		SessionID: "redis-slow-reconnect-session", DeviceID: deviceID, OwnerUID: "owner",
		Status: "agent_acknowledged", Version: 1,
	})
	if err != nil || !created {
		t.Fatalf("create session: created=%v err=%v", created, err)
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "old-node"})
	t.Cleanup(h.Close)
	oldConn := &agentConn{
		deviceID: deviceID, ownerUID: "owner", connID: "old-conn",
		enforceOwnership: true, lastLivenessRenewAt: time.Now().UTC(),
	}
	oldConn.ready.Store(true)
	h.mu.Lock()
	h.agents[deviceID] = oldConn
	h.agentConnCountByOwner[oldConn.ownerUID] = 1
	h.mu.Unlock()
	writeEntered := make(chan struct{})
	allowWrite := make(chan struct{})
	h.agentWriteFn = func(*agentConn, map[string]any) error {
		close(writeEntered)
		<-allowWrite
		return nil
	}
	writeDone := make(chan error, 1)
	go func() {
		writeDone <- h.sendToAgentForSession(ctx, "redis-slow-reconnect-session", map[string]any{"type": "session.message"})
	}()
	select {
	case <-writeEntered:
	case <-time.After(time.Second):
		t.Fatal("old socket write did not acquire the ownership fence")
	}

	claimDone := make(chan error, 1)
	claimCtx, claimCancel := context.WithTimeout(ctx, 5*time.Second)
	defer claimCancel()
	go func() {
		_, _, claimErr := store.ClaimAgentOwnership(claimCtx, deviceID, "owner", "new-node", "new-conn", presenceTTL)
		claimDone <- claimErr
	}()

	// This duration is intentionally greater than the removed private 2s
	// timeout. A healthy reconnect remains pending rather than being rejected.
	time.Sleep(2100 * time.Millisecond)
	select {
	case claimErr := <-claimDone:
		t.Fatalf("reconnect was rejected while the old bounded write held the fence: %v", claimErr)
	default:
	}
	close(allowWrite)
	if writeErr := <-writeDone; writeErr != nil {
		t.Fatalf("old bounded write failed: %v", writeErr)
	}
	select {
	case claimErr := <-claimDone:
		if claimErr != nil {
			t.Fatalf("reconnect did not claim after write settled: %v", claimErr)
		}
	case <-time.After(time.Second):
		t.Fatal("reconnect remained blocked after old write released its fence")
	}
	node, ownerConn, ok, err := store.GetAgentOwner(ctx, deviceID)
	if err != nil || !ok || node != "new-node" || ownerConn != "new-conn" {
		t.Fatalf("replacement ownership mismatch: node=%q conn=%q ok=%v err=%v", node, ownerConn, ok, err)
	}
}

func TestRedisWebSocketReconnectWaitsPastFormerTwoSecondFenceBudget(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	ctx := context.Background()
	const (
		deviceID  = "redis-slow-websocket-reconnect-device"
		sessionID = "redis-slow-websocket-reconnect-session"
	)
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "websocket-reconnect-node"})
	writeEntered := make(chan struct{})
	allowWrite := make(chan struct{})
	var releaseWriteOnce sync.Once
	releaseWrite := func() { releaseWriteOnce.Do(func() { close(allowWrite) }) }
	h.agentWriteFn = func(*agentConn, map[string]any) error {
		close(writeEntered)
		<-allowWrite
		return nil
	}
	_, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()
	defer releaseWrite()

	oldSocket := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, "owner", "owner@example.test")
	defer oldSocket.Close()
	_ = mustReadWSJSONByType(t, oldSocket, 2*time.Second, "gateway.connected")
	// gateway.connected is a setup frame: it precedes releasing the setup
	// fence and publishing the connection as routable. Wait for the exact old
	// generation to finish setup before testing a competing reconnect.
	h.mu.RLock()
	oldState := h.agents[deviceID]
	h.mu.RUnlock()
	if oldState == nil {
		t.Fatal("old WebSocket connection was not registered")
	}
	readyDeadline := time.Now().Add(2 * time.Second)
	for {
		device, found, deviceErr := store.GetDevice(ctx, deviceID)
		if deviceErr == nil && found && device.Connected &&
			device.ConnectedNodeID == h.nodeID && device.ConnectedConnID == oldState.connID && oldState.ready.Load() {
			break
		}
		if time.Now().After(readyDeadline) {
			t.Fatalf("old WebSocket did not finish setup: ready=%v found=%v connected=%v err=%v", oldState.ready.Load(), found, device.Connected, deviceErr)
		}
		time.Sleep(5 * time.Millisecond)
	}
	created, err := store.CreateSession(ctx, &sessionState{
		SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner",
		Status: "agent_acknowledged", Version: 1,
	})
	if err != nil || !created {
		t.Fatalf("create session: created=%v err=%v", created, err)
	}

	writeDone := make(chan error, 1)
	go func() {
		writeDone <- h.sendToAgentForSession(ctx, sessionID, map[string]any{"type": "session.message"})
	}()
	select {
	case <-writeEntered:
	case writeErr := <-writeDone:
		t.Fatalf("old WebSocket write returned before acquiring the Redis ownership fence: %v", writeErr)
	case <-time.After(time.Second):
		t.Fatal("old WebSocket write did not acquire the Redis ownership fence")
	}

	newSocket := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, "owner", "owner@example.test")
	defer newSocket.Close()
	type readResult struct {
		frame map[string]any
		err   error
	}
	readDone := make(chan readResult, 1)
	go func() {
		_ = newSocket.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, payload, readErr := newSocket.ReadMessage()
		var frame map[string]any
		if readErr == nil {
			readErr = json.Unmarshal(payload, &frame)
		}
		readDone <- readResult{frame: frame, err: readErr}
	}()

	// The removed Redis path closed this replacement after its private two-
	// second acquisition timeout. The live path remains pending behind the
	// old socket's bounded write instead.
	time.Sleep(2100 * time.Millisecond)
	select {
	case result := <-readDone:
		t.Fatalf("replacement WebSocket settled while the live old write held the fence: frame=%v err=%v", result.frame, result.err)
	default:
	}

	releaseWrite()
	if writeErr := <-writeDone; writeErr != nil {
		t.Fatalf("old WebSocket write failed: %v", writeErr)
	}
	select {
	case result := <-readDone:
		if result.err != nil || result.frame["type"] != "gateway.connected" {
			t.Fatalf("replacement WebSocket did not initialize after fence release: frame=%v err=%v", result.frame, result.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("replacement WebSocket remained blocked after the old write released its fence")
	}

	_ = newSocket.Close()
	_ = oldSocket.Close()
	cleanupDeadline := time.Now().Add(2 * time.Second)
	for {
		_, _, owned, ownerErr := store.GetAgentOwner(ctx, deviceID)
		if ownerErr == nil && !owned {
			break
		}
		if time.Now().After(cleanupDeadline) {
			t.Fatalf("replacement WebSocket generation did not settle before teardown: owned=%v err=%v", owned, ownerErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestFencedConnectionCleansExactRedisOwnership(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	ctx := context.Background()
	const deviceID = "redis-clean-fenced-generation"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "cleanup-node", "closed-conn", presenceTTL); err != nil {
		t.Fatal(err)
	}
	if err := store.SetDeviceOnline(ctx, deviceID, "cleanup-node", "closed-conn", time.Now().UTC(), presenceTTL); err != nil {
		t.Fatal(err)
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "cleanup-node"})
	t.Cleanup(h.Close)
	connCtx, cancel := context.WithCancel(context.Background())
	conn := &agentConn{
		deviceID: deviceID, ownerUID: "owner", connID: "closed-conn",
		ctx: connCtx, cancel: cancel, enforceOwnership: true,
	}
	h.mu.Lock()
	h.agents[deviceID] = conn
	h.agentConnCountByOwner[conn.ownerUID] = 1
	h.mu.Unlock()

	h.fenceAgentConnection(deviceID, conn, "test_fence")
	if _, _, ok, err := store.GetAgentOwner(ctx, deviceID); err != nil || ok {
		t.Fatalf("closed generation remained the Redis owner: ok=%v err=%v", ok, err)
	}
	device, found, err := store.GetDevice(ctx, deviceID)
	if err != nil || !found || device.Connected {
		t.Fatalf("closed generation remained present: device=%+v found=%v err=%v", device, found, err)
	}
}

func TestPresenceFenceFailureClosesSocketAndClearsClaimedGeneration(t *testing.T) {
	runForEachStore(t, "PresenceFenceFailureCleanup", func(t *testing.T, base StateStore) {
		ctx := context.Background()
		const deviceID = "presence-fence-failure-device"
		if err := base.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		store := &failFirstPresenceFenceStore{StateStore: base, failNext: true, offline: make(chan struct{}, 1)}
		h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "presence-fence-node"})
		defer h.Close()
		_, wsBase, cleanup := startGatewayWSHarness(t, h)
		defer cleanup()

		conn := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, "owner", "owner@example.test")
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := conn.ReadMessage(); err == nil {
			t.Fatal("presence-fenced WebSocket remained open")
		}

		// The connection closes before clearAgentGeneration releases ownership
		// and marks the device offline. Wait for that final store operation.
		select {
		case <-store.offline:
		case <-time.After(2 * time.Second):
			t.Fatal("presence fence cleanup did not finish")
		}
		if node, connID, owned, err := base.GetAgentOwner(ctx, deviceID); err != nil || owned {
			t.Fatalf("failed presence fence left claimed generation routable: node=%q conn=%q owned=%v err=%v", node, connID, owned, err)
		}
		device, found, err := base.GetDevice(ctx, deviceID)
		if err != nil || !found || device.Connected {
			t.Fatalf("failed presence fence left device online: device=%+v found=%v err=%v", device, found, err)
		}
	})
}

func TestGenerationCleanupRetriesTransientOwnershipAndPresenceFailures(t *testing.T) {
	runForEachStore(t, "GenerationCleanupRetry", func(t *testing.T, base StateStore) {
		ctx := context.Background()
		const deviceID = "generation-cleanup-retry-device"
		if err := base.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := base.ClaimAgentOwnership(ctx, deviceID, "owner", "cleanup-retry-node", "cleanup-retry-conn", presenceTTL); err != nil {
			t.Fatal(err)
		}
		if err := base.SetDeviceOnline(ctx, deviceID, "cleanup-retry-node", "cleanup-retry-conn", time.Now().UTC(), presenceTTL); err != nil {
			t.Fatal(err)
		}

		store := &transientGenerationCleanupStore{
			StateStore: base, releaseFailures: 1, offlineFailures: 1,
		}
		h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "cleanup-retry-node"})
		defer h.Close()
		conn := &agentConn{
			deviceID: deviceID, ownerUID: "owner", connID: "cleanup-retry-conn",
			enforceOwnership: true,
		}
		h.mu.Lock()
		h.agents[deviceID] = conn
		h.agentConnCountByOwner[conn.ownerUID] = 1
		h.mu.Unlock()

		h.fenceAgentConnection(deviceID, conn, "injected_cleanup_retry")
		deadline := time.Now().Add(2 * time.Second)
		for {
			_, _, owned, ownerErr := base.GetAgentOwner(ctx, deviceID)
			device, found, deviceErr := base.GetDevice(ctx, deviceID)
			if ownerErr == nil && !owned && deviceErr == nil && found && !device.Connected {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("cleanup retry did not clear generation: owned=%v ownerErr=%v device=%+v found=%v deviceErr=%v", owned, ownerErr, device, found, deviceErr)
			}
			time.Sleep(10 * time.Millisecond)
		}
		releaseCalls, offlineCalls := store.calls()
		if releaseCalls < 2 || offlineCalls < 2 {
			t.Fatalf("cleanup did not retry both conditional writes: release=%d offline=%d", releaseCalls, offlineCalls)
		}
	})
}

func TestLocalWriteFailureDoesNotLeaveClosedGenerationOwned(t *testing.T) {
	runForEachStore(t, "LocalWriteOwnershipCleanup", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const (
			deviceID  = "failed-local-write-device"
			sessionID = "failed-local-write-session"
		)
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "failed-write-node", "failed-write-conn", presenceTTL); err != nil {
			t.Fatal(err)
		}
		if err := store.SetDeviceOnline(ctx, deviceID, "failed-write-node", "failed-write-conn", time.Now().UTC(), presenceTTL); err != nil {
			t.Fatal(err)
		}
		created, err := store.CreateSession(ctx, &sessionState{
			SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner",
			Status: "agent_acknowledged", Version: 1,
		})
		if err != nil || !created {
			t.Fatalf("create session: created=%v err=%v", created, err)
		}

		h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "failed-write-node"})
		t.Cleanup(h.Close)
		conn := &agentConn{
			deviceID: deviceID, ownerUID: "owner", connID: "failed-write-conn",
			enforceOwnership: true,
		}
		conn.ready.Store(true)
		h.mu.Lock()
		h.agents[deviceID] = conn
		h.agentConnCountByOwner[conn.ownerUID] = 1
		h.mu.Unlock()
		h.agentWriteFn = func(*agentConn, map[string]any) error { return errors.New("slow socket failed") }

		if err := h.sendToAgentForSession(ctx, sessionID, map[string]any{"type": "session.message"}); err == nil || isDefiniteRelayFailure(err) {
			t.Fatalf("failed attempted write must be ambiguous: %v", err)
		}
		if _, _, ok, err := store.GetAgentOwner(ctx, deviceID); err != nil || ok {
			t.Fatalf("failed local write left closed generation owned: ok=%v err=%v", ok, err)
		}
		device, found, err := store.GetDevice(ctx, deviceID)
		if err != nil || !found || device.Connected {
			t.Fatalf("failed local write left presence online: device=%+v found=%v err=%v", device, found, err)
		}
	})
}

func TestAgentRelaySlowDeviceDoesNotBlockOtherDeviceAndKeepsFIFO(t *testing.T) {
	testAgentRelaySlowDeviceDoesNotBlockOtherDeviceAndKeepsFIFO(t, memoryBusFactory(t))
}

func TestRedisAgentRelaySlowDeviceDoesNotBlockOtherDeviceAndKeepsFIFO(t *testing.T) {
	testAgentRelaySlowDeviceDoesNotBlockOtherDeviceAndKeepsFIFO(t, redisBusFactory(t))
}

func testAgentRelaySlowDeviceDoesNotBlockOtherDeviceAndKeepsFIFO(t *testing.T, bus MessageBus) {
	store := NewInMemoryStateStore()
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, Bus: bus, NodeID: "relay-worker-node"})
	t.Cleanup(h.Close)
	ctx := context.Background()

	for _, deviceID := range []string{"relay-slow-device", "relay-fast-device"} {
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", h.nodeID, deviceID+"-conn", presenceTTL); err != nil {
			t.Fatal(err)
		}
		conn := &agentConn{
			deviceID: deviceID, ownerUID: "owner", connID: deviceID + "-conn",
			enforceOwnership:    true,
			lastLivenessRenewAt: time.Now().UTC(),
		}
		conn.ready.Store(true)
		h.mu.Lock()
		h.agents[deviceID] = conn
		h.agentConnCountByOwner[conn.ownerUID]++
		h.mu.Unlock()
	}

	// Wait until the handler's asynchronous subscription has registered. Redis
	// reports this through PUBSUB NUMSUB; the memory bus exposes the same state
	// under its test-visible lock.
	deadline := time.Now().Add(time.Second)
	for {
		subscribed := false
		switch typed := bus.(type) {
		case *InMemoryMessageBus:
			typed.mu.RLock()
			subscribed = len(typed.agentRelay[h.nodeID]) > 0
			typed.mu.RUnlock()
		case *RedisMessageBus:
			counts, err := typed.rdb.PubSubNumSub(ctx, rBusAgentRelay+h.nodeID).Result()
			if err != nil {
				t.Fatalf("query relay subscription: %v", err)
			}
			subscribed = counts[rBusAgentRelay+h.nodeID] > 0
		default:
			t.Fatalf("unsupported relay test bus %T", bus)
		}
		if subscribed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("relay subscriber did not start")
		}
		time.Sleep(time.Millisecond)
	}

	slowEntered := make(chan struct{})
	allowSlow := make(chan struct{})
	var slowOnce sync.Once
	var writesMu sync.Mutex
	var slowOrder []string
	h.agentWriteFn = func(conn *agentConn, frame map[string]any) error {
		id, _ := frame["id"].(string)
		if conn.deviceID == "relay-slow-device" {
			slowOnce.Do(func() {
				close(slowEntered)
				<-allowSlow
			})
			writesMu.Lock()
			slowOrder = append(slowOrder, id)
			writesMu.Unlock()
		}
		return nil
	}

	ackChannels := make(map[string]chan AgentRelayAckMessage)
	for _, relayID := range []string{"slow-1", "slow-2", "slow-3", "fast-1"} {
		ackChannels[relayID] = make(chan AgentRelayAckMessage, 1)
		unsub, err := bus.SubscribeAgentRelayAck(ctx, relayID, ackChannels[relayID])
		if err != nil {
			t.Fatal(err)
		}
		defer unsub()
	}
	payload := func(id string) json.RawMessage {
		raw, err := json.Marshal(map[string]any{"type": "session.message", "id": id})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	publish := func(deviceID, relayID string) {
		t.Helper()
		pubCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if err := bus.PublishAgentRelay(pubCtx, h.nodeID, AgentRelayMessage{
			DeviceID: deviceID, RelayID: relayID, Payload: payload(relayID),
		}); err != nil {
			t.Fatalf("publish %s: %v", relayID, err)
		}
	}

	publish("relay-slow-device", "slow-1")
	select {
	case <-slowEntered:
	case <-time.After(time.Second):
		t.Fatal("slow relay did not enter its device worker")
	}
	publish("relay-slow-device", "slow-2")
	publish("relay-slow-device", "slow-3")
	publish("relay-fast-device", "fast-1")
	select {
	case ack := <-ackChannels["slow-3"]:
		if ack.OK || !ack.NotAttempted || ack.Error != relayNackBackpressure {
			t.Fatalf("bounded per-device overflow was not a definite pre-write NACK: %+v", ack)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("bounded per-device overflow did not settle")
	}
	select {
	case ack := <-ackChannels["fast-1"]:
		if !ack.OK {
			t.Fatalf("unrelated fast device was NACKed: %+v", ack)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("slow device head-of-line blocked unrelated relay delivery")
	}

	close(allowSlow)
	for _, relayID := range []string{"slow-1", "slow-2"} {
		select {
		case ack := <-ackChannels[relayID]:
			if !ack.OK {
				t.Fatalf("%s was NACKed: %+v", relayID, ack)
			}
		case <-time.After(time.Second):
			t.Fatalf("%s did not settle", relayID)
		}
	}
	writesMu.Lock()
	defer writesMu.Unlock()
	if len(slowOrder) != 2 || slowOrder[0] != "slow-1" || slowOrder[1] != "slow-2" {
		t.Fatalf("same-device relay order changed: %v", slowOrder)
	}
}
