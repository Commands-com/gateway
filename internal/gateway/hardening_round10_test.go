package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type rejectConcurrentOwnershipFenceStore struct {
	StateStore
	mu      sync.Mutex
	held    bool
	overlap chan struct{}
}

type rejectConcurrentOwnershipFenceLease struct {
	lost    chan struct{}
	token   string
	release func()
	once    sync.Once
}

func (l *rejectConcurrentOwnershipFenceLease) Lost() <-chan struct{}       { return l.lost }
func (l *rejectConcurrentOwnershipFenceLease) Err() error                  { return nil }
func (l *rejectConcurrentOwnershipFenceLease) Token() string               { return l.token }
func (l *rejectConcurrentOwnershipFenceLease) Check(context.Context) error { return nil }
func (l *rejectConcurrentOwnershipFenceLease) Release() (bool, error) {
	l.once.Do(l.release)
	return true, nil
}

func (s *rejectConcurrentOwnershipFenceStore) AcquireAgentOwnershipFence(
	ctx context.Context,
	deviceID, expectedOwnerUID, nodeID, connID string,
) (AgentOwnershipFenceLease, bool, error) {
	s.mu.Lock()
	if s.held {
		s.mu.Unlock()
		select {
		case s.overlap <- struct{}{}:
		default:
		}
		return nil, false, errors.New("concurrent ownership fence acquisition")
	}
	s.held = true
	s.mu.Unlock()

	valid, err := s.StateStore.CheckAgentOwnership(ctx, deviceID, expectedOwnerUID, nodeID, connID)
	if err != nil || !valid {
		s.mu.Lock()
		s.held = false
		s.mu.Unlock()
		return nil, valid, err
	}
	return &rejectConcurrentOwnershipFenceLease{
		lost:  make(chan struct{}),
		token: "test-fence-token",
		release: func() {
			s.mu.Lock()
			s.held = false
			s.mu.Unlock()
		},
	}, true, nil
}

func TestIdempotencyKeyValidationBoundsRetainedKeys(t *testing.T) {
	valid := []string{
		"550e8400-e29b-41d4-a716-446655440000",
		"gw_post_550e8400-e29b-41d4-a716-446655440000",
		strings.Repeat("a", 128),
		"legacy:key.with-safe_chars",
	}
	for _, value := range valid {
		if got, err := validateIdempotencyKey(value); err != nil || got != value {
			t.Fatalf("valid idempotency key rejected: value=%q got=%q err=%v", value, got, err)
		}
	}

	invalid := []string{
		"",
		strings.Repeat("a", 129),
		"contains space",
		"contains/slash",
		"contains\nnewline",
		"snowman-☃",
	}
	for _, value := range invalid {
		if _, err := validateIdempotencyKey(value); err == nil {
			t.Errorf("invalid idempotency key accepted: %q", value)
		}
	}
}

func TestIdempotencyCompoundKeyIsInjectiveAcrossColonComponents(t *testing.T) {
	// These tuples collided under plain strings.Join(..., ":").
	first := idempotencyCompoundKey("sess", "owner:delegate", "request")
	second := idempotencyCompoundKey("sess:owner", "delegate", "request")
	if first == second {
		t.Fatalf("distinct idempotency tuples collided: %q", first)
	}
	if first != idempotencyCompoundKey("sess", "owner:delegate", "request") {
		t.Fatal("compound idempotency key is not deterministic")
	}
}

func TestSlowAgentWriteDoesNotTurnInboundHeartbeatIntoOwnershipLoss(t *testing.T) {
	ctx := context.Background()
	base := NewInMemoryStateStore()
	if err := base.SaveDevice(ctx, deviceRecord{DeviceID: "slow-write-device", OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := base.ClaimAgentOwnership(ctx, "slow-write-device", "owner", "slow-write-node", "slow-write-conn", time.Minute); err != nil {
		t.Fatal(err)
	}
	if created, err := base.CreateSession(ctx, &sessionState{
		SessionID: "slow-write-session", DeviceID: "slow-write-device", OwnerUID: "owner",
		Status: "agent_acknowledged", Version: 1,
	}); err != nil || !created {
		t.Fatalf("create session: created=%v err=%v", created, err)
	}

	store := &rejectConcurrentOwnershipFenceStore{
		StateStore: base,
		overlap:    make(chan struct{}, 1),
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "slow-write-node"})
	t.Cleanup(h.Close)
	conn := &agentConn{
		deviceID: "slow-write-device", ownerUID: "owner", connID: "slow-write-conn",
		enforceOwnership:    true,
		lastLivenessRenewAt: time.Now().UTC(),
	}
	conn.ready.Store(true)
	h.mu.Lock()
	h.agents[conn.deviceID] = conn
	h.agentConnCountByOwner[conn.ownerUID] = 1
	h.mu.Unlock()

	writeEntered := make(chan struct{})
	allowWrite := make(chan struct{})
	var allowWriteOnce sync.Once
	releaseWrite := func() { allowWriteOnce.Do(func() { close(allowWrite) }) }
	t.Cleanup(releaseWrite)
	h.agentWriteFn = func(*agentConn, map[string]any) error {
		close(writeEntered)
		<-allowWrite
		return nil
	}

	sendDone := make(chan error, 1)
	go func() {
		sendDone <- h.sendToAgentForSession(ctx, "slow-write-session", map[string]any{"type": "session.message"})
	}()
	select {
	case <-writeEntered:
	case <-time.After(time.Second):
		t.Fatal("slow agent write did not start")
	}

	heartbeatDone := make(chan struct{})
	go func() {
		h.handleAgentFrame(ctx, conn.deviceID, []byte(`{"type":"heartbeat"}`), conn)
		close(heartbeatDone)
	}()
	select {
	case <-store.overlap:
		t.Fatal("inbound heartbeat contended on the distributed fence held by a slow write")
	case <-heartbeatDone:
		t.Fatal("inbound heartbeat bypassed the active exact-generation write fence")
	case <-time.After(50 * time.Millisecond):
	}

	releaseWrite()
	select {
	case err := <-sendDone:
		if err != nil {
			t.Fatalf("slow write failed: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("slow write did not finish")
	}
	select {
	case <-heartbeatDone:
	case <-time.After(time.Second):
		t.Fatal("heartbeat did not resume after the slow write")
	}
	select {
	case <-store.overlap:
		t.Fatal("heartbeat overlapped the write's distributed ownership fence")
	default:
	}
	h.mu.RLock()
	installed := h.agents[conn.deviceID] == conn
	h.mu.RUnlock()
	if !installed {
		t.Fatal("healthy agent connection was fenced by local write contention")
	}
}

func TestInMemoryAgentOwnershipFencesAreExactPerDeviceAndReclaimed(t *testing.T) {
	store := NewInMemoryStateStore()
	ctx := context.Background()

	// These ids collide in the low byte of the FNV hash used by the former
	// 256-lane implementation. Holding one device's ownership fence must not
	// delay, time out, or otherwise affect the other device.
	firstRelease, err := store.acquireAgentFenceToken(ctx, "device-25")
	if err != nil {
		t.Fatal(err)
	}
	secondCtx, secondCancel := context.WithTimeout(ctx, 100*time.Millisecond)
	secondRelease, err := store.acquireAgentFenceToken(secondCtx, "device-50")
	secondCancel()
	if err != nil {
		_, _ = firstRelease.Release()
		t.Fatalf("unrelated device fence contended: %v", err)
	}
	_, _ = secondRelease.Release()

	store.agentFenceMu.Lock()
	if got := len(store.agentFences); got != 1 {
		store.agentFenceMu.Unlock()
		_, _ = firstRelease.Release()
		t.Fatalf("released unrelated fence was not reclaimed: got %d entries, want 1", got)
	}
	store.agentFenceMu.Unlock()

	// A waiter for the same device remains serialized and releases its
	// reference after cancellation without deleting the active holder.
	waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Millisecond)
	if release, err := store.acquireAgentFenceToken(waitCtx, "device-25"); !errors.Is(err, context.DeadlineExceeded) {
		waitCancel()
		if release != nil {
			_, _ = release.Release()
		}
		_, _ = firstRelease.Release()
		t.Fatalf("same-device waiter was not blocked: %v", err)
	}
	waitCancel()
	store.agentFenceMu.Lock()
	if got := len(store.agentFences); got != 1 {
		store.agentFenceMu.Unlock()
		_, _ = firstRelease.Release()
		t.Fatalf("cancelled waiter removed the live fence: got %d entries, want 1", got)
	}
	store.agentFenceMu.Unlock()

	_, _ = firstRelease.Release()
	store.agentFenceMu.Lock()
	if got := len(store.agentFences); got != 0 {
		store.agentFenceMu.Unlock()
		t.Fatalf("last holder did not reclaim fence entry: got %d", got)
	}
	store.agentFenceMu.Unlock()

	// Churn through unique device ids; exact keyed fences must not turn into
	// an unbounded map after every holder has released.
	for i := 0; i < 1_000; i++ {
		release, err := store.acquireAgentFenceToken(ctx, fmt.Sprintf("churn-device-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = release.Release()
	}
	store.agentFenceMu.Lock()
	defer store.agentFenceMu.Unlock()
	if got := len(store.agentFences); got != 0 {
		t.Fatalf("fence churn leaked %d entries", got)
	}
}
