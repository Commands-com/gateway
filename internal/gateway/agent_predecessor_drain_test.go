package gateway

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type reconnectDrainStore struct {
	StateStore

	mu            sync.Mutex
	claims        int
	secondEntered chan struct{}
	allowSecond   chan struct{}
	secondOnce    sync.Once
	trackedConnID atomic.Value
	trackedCalls  atomic.Int32
}

func (s *reconnectDrainStore) ClaimAgentOwnership(
	ctx context.Context,
	deviceID, expectedOwnerUID, nodeID, connID string,
	ttl time.Duration,
) (string, string, error) {
	s.mu.Lock()
	s.claims++
	claimNumber := s.claims
	s.mu.Unlock()
	if claimNumber == 2 {
		s.secondOnce.Do(func() { close(s.secondEntered) })
		select {
		case <-s.allowSecond:
		case <-ctx.Done():
			return "", "", ctx.Err()
		}
	}
	return s.StateStore.ClaimAgentOwnership(ctx, deviceID, expectedOwnerUID, nodeID, connID, ttl)
}

func (s *reconnectDrainStore) AcquireAgentOwnershipFence(
	ctx context.Context,
	deviceID, expectedOwnerUID, nodeID, connID string,
) (AgentOwnershipFenceLease, bool, error) {
	if tracked, _ := s.trackedConnID.Load().(string); tracked != "" && tracked == connID {
		s.trackedCalls.Add(1)
	}
	return s.StateStore.AcquireAgentOwnershipFence(ctx, deviceID, expectedOwnerUID, nodeID, connID)
}

func TestReconnectQuiescesChattyPredecessorThroughClaim(t *testing.T) {
	base := NewInMemoryStateStore()
	const (
		deviceID = "reconnect-drain-device"
		ownerUID = "reconnect-drain-owner"
		nodeID   = "reconnect-drain-node"
	)
	if err := base.SaveDevice(context.Background(), deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	store := &reconnectDrainStore{
		StateStore:    base,
		secondEntered: make(chan struct{}),
		allowSecond:   make(chan struct{}),
	}
	defer func() {
		select {
		case <-store.allowSecond:
		default:
			close(store.allowSecond)
		}
	}()
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	defer h.Close()
	_, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()

	oldSocket := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer oldSocket.Close()
	_ = mustReadWSJSONByType(t, oldSocket, 2*time.Second, "gateway.connected")
	var oldState *agentConn
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		h.mu.RLock()
		oldState = h.agents[deviceID]
		h.mu.RUnlock()
		if oldState != nil && oldState.ready.Load() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if oldState == nil || !oldState.ready.Load() {
		t.Fatal("predecessor did not become ready")
	}
	store.trackedConnID.Store(oldState.connID)

	// Hold one in-flight predecessor operation. The reconnect must mark it
	// draining first, then wait for this operation before entering Claim.
	oldState.sendMu.Lock()
	newSocket := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer newSocket.Close()
	drainDeadline := time.Now().Add(time.Second)
	for !oldState.draining.Load() && time.Now().Before(drainDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !oldState.draining.Load() {
		oldState.sendMu.Unlock()
		t.Fatal("reconnect did not mark the predecessor draining")
	}
	select {
	case <-store.secondEntered:
		oldState.sendMu.Unlock()
		t.Fatal("reconnect entered Claim before quiescing predecessor sendMu")
	case <-time.After(50 * time.Millisecond):
	}
	oldState.sendMu.Unlock()
	select {
	case <-store.secondEntered:
	case <-time.After(time.Second):
		t.Fatal("reconnect did not enter Claim after predecessor quiesced")
	}

	// Work queued on the old pointer must remain behind the reconnect and then
	// fail locally; it must never reacquire Redis for the draining generation.
	type acquireResult struct {
		valid bool
		err   error
	}
	queuedResult := make(chan acquireResult, 1)
	go func() {
		lease, valid, err := h.acquireAgentConnectionOwnershipFence(context.Background(), deviceID, oldState)
		if lease != nil {
			_, _ = lease.Release()
		}
		queuedResult <- acquireResult{valid: valid, err: err}
	}()
	select {
	case result := <-queuedResult:
		t.Fatalf("queued predecessor work escaped reconnect drain early: %+v", result)
	case <-time.After(50 * time.Millisecond):
	}
	if calls := store.trackedCalls.Load(); calls != 0 {
		t.Fatalf("draining predecessor reached the distributed fence %d time(s)", calls)
	}

	close(store.allowSecond)
	_ = mustReadWSJSONByType(t, newSocket, 2*time.Second, "gateway.connected")
	select {
	case result := <-queuedResult:
		if result.valid || !errors.Is(result.err, errAgentConnectionDraining) {
			t.Fatalf("queued predecessor admission: valid=%v err=%v", result.valid, result.err)
		}
	case <-time.After(time.Second):
		t.Fatal("queued predecessor work did not settle after reconnect")
	}
	if calls := store.trackedCalls.Load(); calls != 0 {
		t.Fatalf("superseded predecessor reached the distributed fence %d time(s)", calls)
	}
}

func TestTerminalFenceRejectsWorkQueuedOnRemovedConnection(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &reconnectDrainStore{StateStore: base}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "queued-fence-node"})
	defer h.Close()
	ctx, cancel := context.WithCancel(context.Background())
	state := &agentConn{
		deviceID:         "queued-fence-device",
		ownerUID:         "queued-fence-owner",
		connID:           "queued-fence-conn",
		ctx:              ctx,
		cancel:           cancel,
		enforceOwnership: true,
	}
	state.ready.Store(true)
	store.trackedConnID.Store(state.connID)
	h.mu.Lock()
	h.agents[state.deviceID] = state
	h.agentConnCountByOwner[state.ownerUID] = 1
	h.mu.Unlock()

	state.sendMu.Lock()
	result := make(chan error, 1)
	go func() {
		lease, _, err := h.acquireAgentConnectionOwnershipFence(context.Background(), state.deviceID, state)
		if lease != nil {
			_, _ = lease.Release()
		}
		result <- err
	}()
	time.Sleep(20 * time.Millisecond)
	h.fenceAgentConnection(state.deviceID, state, "test_terminal_fence")
	state.sendMu.Unlock()

	select {
	case err := <-result:
		if !errors.Is(err, errAgentConnectionDraining) {
			t.Fatalf("queued admission: want draining/superseded, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("queued admission did not settle after terminal fence")
	}
	if calls := store.trackedCalls.Load(); calls != 0 {
		t.Fatalf("removed connection reached the distributed fence %d time(s)", calls)
	}
}
