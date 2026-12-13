package gateway

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/auth"
)

type shutdownBlockingFenceLease struct {
	entered chan struct{}
	allow   chan struct{}
	lost    chan struct{}
	once    sync.Once
}

func newShutdownBlockingFenceLease() *shutdownBlockingFenceLease {
	return &shutdownBlockingFenceLease{
		entered: make(chan struct{}),
		allow:   make(chan struct{}),
		lost:    make(chan struct{}),
	}
}

func (l *shutdownBlockingFenceLease) Lost() <-chan struct{}       { return l.lost }
func (l *shutdownBlockingFenceLease) Err() error                  { return nil }
func (l *shutdownBlockingFenceLease) Token() string               { return "shutdown-fence-token" }
func (l *shutdownBlockingFenceLease) Check(context.Context) error { return nil }
func (l *shutdownBlockingFenceLease) Release() (bool, error) {
	l.once.Do(func() { close(l.entered) })
	<-l.allow
	return true, nil
}

type shutdownFenceStore struct {
	StateStore
	lease        AgentOwnershipFenceLease
	acquireCalls atomic.Int32
	closed       atomic.Bool
}

func (s *shutdownFenceStore) AcquireAgentOwnershipFence(
	context.Context,
	string,
	string,
	string,
	string,
) (AgentOwnershipFenceLease, bool, error) {
	s.acquireCalls.Add(1)
	return s.lease, true, nil
}

func (s *shutdownFenceStore) Close() error {
	s.closed.Store(true)
	return nil
}

func TestSocketCallbackDrainsWritesAndRetiresShutdownSnapshots(t *testing.T) {
	for _, kind := range []string{"agent", "tunnel"} {
		t.Run(kind, func(t *testing.T) {
			h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: NewInMemoryStateStore()})
			defer h.Close()
			begin := h.beginAgentSocket
			if kind == "tunnel" {
				begin = h.beginTunnelSocket
			}
			ctx, live, finish, admitted := begin(nil)
			if !admitted {
				t.Fatal("socket admission failed")
			}
			entered, release := make(chan struct{}), make(chan struct{})
			writeDone := make(chan error, 1)
			go func() {
				writeDone <- live.withTransport(func() error {
					close(entered)
					<-release
					return nil
				})
			}()
			<-entered
			finished := make(chan struct{})
			go func() { finish(); close(finished) }()
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
				t.Error("retiring socket failed to interrupt active I/O")
			}
			select {
			case <-finished:
				t.Error("upgrade callback returned while a writer still used the transport")
			default:
			}
			close(release)
			if err := <-writeDone; err != nil {
				t.Fatal(err)
			}
			select {
			case <-finished:
			case <-time.After(2 * time.Second):
				t.Fatal("retiring socket failed to drain")
			}
			// Simulate a shutdown snapshot taken just before callback completion.
			live.interrupt()
			if err := live.withTransport(func() error {
				t.Fatal("late write reached a retired transport")
				return nil
			}); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("late write returned %v", err)
			}
		})
	}
}

func TestAgentShutdownClosesBlockedWebSocketAndDrainsHandler(t *testing.T) {
	store := NewInMemoryStateStore()
	const (
		deviceID = "shutdown-live-device"
		ownerUID = "shutdown-live-owner"
		nodeID   = "shutdown-live-node"
	)
	if err := store.SaveDevice(context.Background(), deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	_, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()

	conn := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer conn.Close()
	_ = mustReadWSJSONByType(t, conn, 2*time.Second, "gateway.connected")
	readyDeadline := time.Now().Add(time.Second)
	for {
		h.mu.RLock()
		state := h.agents[deviceID]
		ready := state != nil && state.ready.Load()
		h.mu.RUnlock()
		if ready {
			break
		}
		if time.Now().After(readyDeadline) {
			t.Fatal("agent connection did not finish setup")
		}
		time.Sleep(5 * time.Millisecond)
	}
	h.agentLifecycleMu.Lock()
	liveBeforeClose := len(h.agentLiveSockets)
	h.agentLifecycleMu.Unlock()
	if liveBeforeClose != 1 {
		t.Fatalf("expected one tracked live socket before shutdown, got %d", liveBeforeClose)
	}

	clientReadDone := make(chan error, 1)
	go func() {
		_, _, err := conn.ReadMessage()
		clientReadDone <- err
	}()
	closeDone := make(chan struct{})
	go func() {
		h.Close()
		close(closeDone)
	}()

	select {
	case err := <-clientReadDone:
		if err == nil {
			t.Fatal("client read unexpectedly succeeded after handler shutdown")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("closing the handler did not close the blocked agent WebSocket")
	}
	select {
	case <-closeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Handler.Close did not drain the blocked WebSocket callback")
	}
	h.mu.RLock()
	remaining := len(h.agents)
	h.mu.RUnlock()
	if remaining != 0 {
		t.Fatalf("Handler.Close returned with %d published agent connection(s)", remaining)
	}
}

func TestAgentShutdownWaitsForFenceBeforeStoreClose(t *testing.T) {
	lease := newShutdownBlockingFenceLease()
	store := &shutdownFenceStore{StateStore: NewInMemoryStateStore(), lease: lease}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "shutdown-fence-node"})
	state := &agentConn{
		deviceID: "shutdown-fence-device",
		ownerUID: "shutdown-fence-owner",
		connID:   "shutdown-fence-conn",
	}
	state.enforceOwnership = true
	state.lastLivenessRenewAt = time.Now().UTC()
	state.ctx, state.cancel = context.WithCancel(context.Background())
	state.ready.Store(true)
	h.mu.Lock()
	h.agents[state.deviceID] = state
	h.agentConnCountByOwner[state.ownerUID] = 1
	h.mu.Unlock()

	fence, valid, err := h.acquireAgentConnectionOwnershipFence(context.Background(), state.deviceID, state)
	if err != nil || !valid {
		t.Fatalf("acquire shutdown fence: valid=%v err=%v", valid, err)
	}
	releaseDone := make(chan struct{})
	go func() {
		_, _ = fence.Release()
		close(releaseDone)
	}()
	select {
	case <-lease.entered:
	case <-time.After(time.Second):
		t.Fatal("fence release did not reach the blocked store release")
	}

	shutdownDone := make(chan struct{})
	go func() {
		// This is the production shutdown order in internal/app/server.go.
		h.Close()
		_ = store.Close()
		close(shutdownDone)
	}()
	select {
	case <-shutdownDone:
		t.Fatal("shutdown closed the store while handler-owned fence work was live")
	case <-time.After(75 * time.Millisecond):
	}
	if store.closed.Load() {
		t.Fatal("store closed before handler-owned fence release drained")
	}

	close(lease.allow)
	select {
	case <-releaseDone:
	case <-time.After(time.Second):
		t.Fatal("fence release did not settle")
	}
	select {
	case <-shutdownDone:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not finish after fence release drained")
	}
	if !store.closed.Load() {
		t.Fatal("store was not closed after the handler drain")
	}
}

func TestAgentShutdownRetriesGenerationCleanupWithinAdmittedSocketWork(t *testing.T) {
	base := NewInMemoryStateStore()
	const (
		deviceID = "shutdown-cleanup-device"
		ownerUID = "shutdown-cleanup-owner"
		nodeID   = "shutdown-cleanup-node"
		connID   = "shutdown-cleanup-conn"
	)
	ctx := context.Background()
	if err := base.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := base.ClaimAgentOwnership(ctx, deviceID, ownerUID, nodeID, connID, presenceTTL); err != nil {
		t.Fatal(err)
	}
	if err := base.FinalizeAgentConnection(ctx, deviceID, ownerUID, nodeID, connID, time.Now().UTC(), presenceTTL, presenceTTL); err != nil {
		t.Fatal(err)
	}
	store := &transientGenerationCleanupStore{
		StateStore: base, releaseFailures: 1, offlineFailures: 1,
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	state := &agentConn{
		deviceID: deviceID, ownerUID: ownerUID, connID: connID,
		enforceOwnership: true,
	}

	// Model the terminal path of an already-admitted WebSocket callback: it
	// wakes when shutdown cancels the lifecycle, performs exact-generation
	// cleanup, and only then releases its existing work token.
	workCtx, finish, admitted := h.beginAgentWork()
	if !admitted {
		t.Fatal("socket work was not admitted before shutdown")
	}
	workerDone := make(chan struct{})
	go func() {
		defer finish()
		// Publish completion before releasing the admitted work token. Close
		// waits for that token, not for this goroutine's remaining defers.
		defer close(workerDone)
		<-workCtx.Done()
		h.clearAgentGeneration(deviceID, state)
	}()

	h.Close()
	select {
	case <-workerDone:
	default:
		t.Fatal("Handler.Close returned before admitted cleanup work finished")
	}
	releaseCalls, offlineCalls := store.calls()
	if releaseCalls < 2 || offlineCalls < 2 {
		t.Fatalf("shutdown cleanup did not retry both writes: release=%d offline=%d", releaseCalls, offlineCalls)
	}
	if ownerNode, ownerConn, owned, err := base.GetAgentOwner(ctx, deviceID); err != nil || owned {
		t.Fatalf("shutdown left durable owner: node=%q conn=%q owned=%v err=%v", ownerNode, ownerConn, owned, err)
	}
	device, found, err := base.GetDevice(ctx, deviceID)
	if err != nil || !found || device.Connected {
		t.Fatalf("shutdown left durable presence online: device=%+v found=%v err=%v", device, found, err)
	}
}

func TestAgentShutdownRejectsNewConnectAndFenceAdmission(t *testing.T) {
	store := &shutdownFenceStore{
		StateStore: NewInMemoryStateStore(),
		lease:      newShutdownBlockingFenceLease(),
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "shutdown-admission-node"})
	h.Close()

	if release, ok := h.tryAcquireAgentSetupSlot("shutdown-owner", "shutdown-device"); ok {
		release()
		t.Fatal("agent setup was admitted after Handler.Close")
	}
	state := &agentConn{
		deviceID:         "shutdown-device",
		ownerUID:         "shutdown-owner",
		connID:           "shutdown-conn",
		enforceOwnership: true,
	}
	if _, valid, err := h.acquireAgentConnectionOwnershipFence(context.Background(), state.deviceID, state); valid || !errors.Is(err, errAgentHandlerClosing) {
		t.Fatalf("post-close fence admission: valid=%v err=%v", valid, err)
	}
	if calls := store.acquireCalls.Load(); calls != 0 {
		t.Fatalf("post-close fence admission reached the store %d time(s)", calls)
	}

	app := fiber.New()
	app.Get("/connect", func(c fiber.Ctx) error {
		c.Locals("principal", &auth.Principal{UID: "shutdown-owner"})
		return h.RequireAgentWebSocketUpgrade(c)
	})
	req := httptest.NewRequest("GET", "/connect?device_id=shutdown-device", nil)
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != fiber.StatusServiceUnavailable {
		t.Fatalf("post-close connect status: want 503, got %d", resp.StatusCode)
	}
}

// A writer can be admitted before shutdown but set its write deadline after
// interruption. Hold the callback open so fasthttp cannot close the socket
// on return and mask an ineffective interrupt.
func TestAgentInterruptClosesPhysicalSocketBeforeWriterDrain(t *testing.T) {
	store := NewInMemoryStateStore()
	const deviceID = "interrupt-writer-device"
	if err := store.SaveDevice(t.Context(), deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "interrupt-writer-node"})
	defer h.Close()
	_, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()
	client := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, "owner", "owner@example.test")
	defer client.Close()
	_ = mustReadWSJSONByType(t, client, 2*time.Second, "gateway.connected")
	h.mu.RLock()
	state := h.agents[deviceID]
	h.mu.RUnlock()
	if state == nil {
		t.Fatal("missing live agent")
	}
	live := state.lifecycle
	if err := live.withTransport(func() error {
		transport := state.conn.NetConn()
		live.interrupt()
		// An already admitted WebSocket write would now set this deadline.
		if err := transport.SetWriteDeadline(time.Now().Add(wsWriteTimeout)); err == nil {
			t.Error("write deadline was re-armed after interruption")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSocketInterruptRejectsWritesBeforeCallbackRetires(t *testing.T) {
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: NewInMemoryStateStore()})
	defer h.Close()
	for _, kind := range []string{"agent", "tunnel"} {
		t.Run(kind, func(t *testing.T) {
			begin := h.beginAgentSocket
			if kind == "tunnel" {
				begin = h.beginTunnelSocket
			}
			_, live, finish, ok := begin(nil)
			if !ok {
				t.Fatal("socket admission failed")
			}
			defer finish()
			live.interrupt()
			if err := live.withTransport(func() error {
				t.Fatal("write admitted on interrupted socket")
				return nil
			}); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("write after interrupt: %v", err)
			}
		})
	}
}

func TestAgentEvictionInterruptsHalfOpenSocket(t *testing.T) {
	const deviceID = "evict-half-open-device"
	store := NewInMemoryStateStore()
	if err := store.SaveDevice(t.Context(), deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	bus := NewInMemoryMessageBus()
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, Bus: bus, NodeID: "first-node"})
	defer h.Close()
	_, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()
	client := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, "owner", "owner@example.test")
	defer client.Close()
	// Deliberately stop reading before the peer sends a close frame.
	_ = mustReadWSJSONByType(t, client, 2*time.Second, "gateway.connected")
	var state *agentConn
	deadline := time.Now().Add(2 * time.Second)
	for {
		h.mu.RLock()
		state = h.agents[deviceID]
		h.mu.RUnlock()
		bus.mu.RLock()
		listening := len(bus.agentEvict) != 0
		bus.mu.RUnlock()
		if listening && state != nil && state.ready.Load() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("agent or eviction subscription did not become ready")
		}
		time.Sleep(time.Millisecond)
	}
	// A stalled write must not prevent cancellation or transport closure.
	state.sendMu.Lock()
	defer state.sendMu.Unlock()
	if err := bus.PublishAgentEvict(t.Context(), AgentEvictMessage{
		DeviceID: deviceID, EvictConnID: state.connID, NewNodeID: "next-node", NewConnID: "next-connection",
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-state.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("eviction did not cancel the old connection")
	}
	deadline = time.Now().Add(time.Second)
	for {
		h.agentLifecycleMu.Lock()
		_, live := h.agentLiveSockets[state.lifecycle]
		h.agentLifecycleMu.Unlock()
		if !live {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("evicted socket still waiting for the peer to read or acknowledge close")
		}
		time.Sleep(time.Millisecond)
	}
	if state.ready.Load() {
		t.Fatal("evicted agent still marked ready")
	}
}
