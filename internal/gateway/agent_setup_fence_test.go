package gateway

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type blockingSetupFenceLease struct {
	base    *controllableAgentOwnershipFenceLease
	entered chan struct{}
	allow   chan struct{}
	once    sync.Once
}

func (l *blockingSetupFenceLease) Lost() <-chan struct{} { return l.base.Lost() }
func (l *blockingSetupFenceLease) Err() error            { return l.base.Err() }
func (l *blockingSetupFenceLease) Token() string         { return l.base.Token() }
func (l *blockingSetupFenceLease) Check(ctx context.Context) error {
	return l.base.Check(ctx)
}
func (l *blockingSetupFenceLease) Release() (bool, error) {
	l.once.Do(func() { close(l.entered) })
	<-l.allow
	return l.base.Release()
}

type blockingSetupFenceStore struct {
	StateStore
	lease AgentOwnershipFenceLease
}

type failSecondAgentClaimStore struct {
	StateStore
	mu            sync.Mutex
	claims        int
	secondEntered chan struct{}
	allowSecond   chan struct{}
}

type blockingFailFinalizeStore struct {
	StateStore
	sessionID       string
	finalizeEntered chan struct{}
	allowFinalize   chan struct{}
	sessionRead     chan struct{}
	finalizeOnce    sync.Once
	sessionReadOnce sync.Once
}

func (s *blockingFailFinalizeStore) FinalizeAgentConnection(
	ctx context.Context,
	_, _, _, _ string,
	_ time.Time,
	_, _ time.Duration,
) error {
	s.finalizeOnce.Do(func() { close(s.finalizeEntered) })
	select {
	case <-s.allowFinalize:
		return errors.New("injected connection-finalize failure")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *blockingFailFinalizeStore) GetSession(ctx context.Context, sessionID string) (*sessionState, bool, error) {
	if sessionID == s.sessionID {
		s.sessionReadOnce.Do(func() { close(s.sessionRead) })
	}
	return s.StateStore.GetSession(ctx, sessionID)
}

func (s *failSecondAgentClaimStore) ClaimAgentOwnership(
	ctx context.Context,
	deviceID, expectedOwnerUID, nodeID, connID string,
	ttl time.Duration,
) (string, string, error) {
	s.mu.Lock()
	s.claims++
	claimNumber := s.claims
	s.mu.Unlock()
	if claimNumber == 2 {
		close(s.secondEntered)
		select {
		case <-s.allowSecond:
			return "", "", errors.New("injected reconnect claim failure")
		case <-ctx.Done():
			return "", "", ctx.Err()
		}
	}
	return s.StateStore.ClaimAgentOwnership(ctx, deviceID, expectedOwnerUID, nodeID, connID, ttl)
}

func (s *blockingSetupFenceStore) AcquireAgentOwnershipFence(
	context.Context,
	string,
	string,
	string,
	string,
) (AgentOwnershipFenceLease, bool, error) {
	return s.lease, true, nil
}

func (s *blockingSetupFenceStore) SetDeviceOnlineFenced(
	context.Context,
	string,
	string,
	string,
	string,
	string,
	time.Time,
	time.Duration,
) error {
	return nil
}

func TestAgentConnectStaysUnreadyUntilSetupFenceReleaseValidates(t *testing.T) {
	base := NewInMemoryStateStore()
	const (
		deviceID = "setup-release-ready-device"
		ownerUID = "setup-release-ready-owner"
		nodeID   = "setup-release-ready-node"
	)
	if err := base.SaveDevice(context.Background(), deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	lease := &blockingSetupFenceLease{
		base:    newControllableAgentOwnershipFenceLease(),
		entered: make(chan struct{}),
		allow:   make(chan struct{}),
	}
	defer func() {
		select {
		case <-lease.allow:
		default:
			close(lease.allow)
		}
	}()
	store := &blockingSetupFenceStore{StateStore: base, lease: lease}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	_, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()
	conn := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer conn.Close()

	select {
	case <-lease.entered:
	case <-time.After(time.Second):
		t.Fatal("connect setup did not reach final fence release")
	}
	h.mu.RLock()
	state := h.agents[deviceID]
	readyBeforeRelease := state != nil && state.ready.Load()
	h.mu.RUnlock()
	if state == nil {
		t.Fatal("connection was not installed during setup")
	}
	if readyBeforeRelease {
		t.Fatal("connection became routable before final setup fence validation")
	}

	close(lease.allow)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if state.ready.Load() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("connection did not become routable after valid setup fence release")
}

func TestAgentSetupTransportStaysDurablyOfflineUntilFinalized(t *testing.T) {
	base := NewInMemoryStateStore()
	const (
		deviceID = "setup-transport-offline-device"
		ownerUID = "setup-transport-offline-owner"
		nodeID   = "setup-transport-offline-node"
	)
	if err := base.SaveDevice(context.Background(), deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: base, NodeID: nodeID})
	h.transportTokenIssuer = NewTransportTokenIssuer("setup-transport-offline-secret")
	h.transportTokenTTL = time.Hour

	transportEntered := make(chan struct{})
	allowTransport := make(chan struct{})
	var transportOnce sync.Once
	h.agentSetupWriteFn = func(_ *agentConn, frame map[string]any) error {
		if frame["type"] == "transport.init" {
			transportOnce.Do(func() { close(transportEntered) })
			<-allowTransport
		}
		return nil
	}
	defer func() {
		select {
		case <-allowTransport:
		default:
			close(allowTransport)
		}
	}()

	h.mu.RLock()
	initialNotify := h.deviceStateNotify
	h.mu.RUnlock()
	_, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()
	conn := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer conn.Close()

	select {
	case <-transportEntered:
	case <-time.After(time.Second):
		t.Fatal("connect setup did not reach blocked transport.init")
	}
	device, found, err := base.GetDevice(context.Background(), deviceID)
	if err != nil || !found {
		t.Fatalf("GetDevice during setup: found=%v err=%v", found, err)
	}
	if device.Connected || device.ConnectedNodeID != "" || device.ConnectedConnID != "" {
		t.Fatalf("GetDevice published blocked setup transport: %#v", device)
	}
	devices, err := base.ListDevices(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 1 || devices[0].Connected || devices[0].ConnectedConnID != "" {
		t.Fatalf("ListDevices published blocked setup transport: %#v", devices)
	}
	select {
	case <-initialNotify:
		t.Fatal("device-state notification fired before connection finalization")
	default:
	}
	h.mu.RLock()
	state := h.agents[deviceID]
	h.mu.RUnlock()
	if state == nil || state.ready.Load() {
		t.Fatalf("blocked setup routability = state:%p ready:%v", state, state != nil && state.ready.Load())
	}

	close(allowTransport)
	select {
	case <-initialNotify:
	case <-time.After(time.Second):
		t.Fatal("successful connection finalization did not notify device listeners")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		device, found, err = base.GetDevice(context.Background(), deviceID)
		if err == nil && found && device.Connected && device.ConnectedNodeID == nodeID && state.ready.Load() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("connection was not atomically published after transport setup: device=%#v ready=%v err=%v", device, state.ready.Load(), err)
}

func TestQueuedSendCannotWriteWhenConnectionFinalizeFails(t *testing.T) {
	base := NewInMemoryStateStore()
	const (
		deviceID  = "setup-finalize-failure-device"
		ownerUID  = "setup-finalize-failure-owner"
		nodeID    = "setup-finalize-failure-node"
		sessionID = "setup-finalize-failure-session"
	)
	if err := base.SaveDevice(context.Background(), deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	if created, err := base.CreateSession(context.Background(), &sessionState{
		SessionID: sessionID,
		DeviceID:  deviceID,
		OwnerUID:  ownerUID,
		Status:    "agent_acknowledged",
		Version:   1,
	}); err != nil || !created {
		t.Fatalf("create session: created=%v err=%v", created, err)
	}
	store := &blockingFailFinalizeStore{
		StateStore:      base,
		sessionID:       sessionID,
		finalizeEntered: make(chan struct{}),
		allowFinalize:   make(chan struct{}),
		sessionRead:     make(chan struct{}),
	}
	defer func() {
		select {
		case <-store.allowFinalize:
		default:
			close(store.allowFinalize)
		}
	}()
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	writeAttempted := make(chan struct{}, 1)
	h.agentWriteFn = func(*agentConn, map[string]any) error {
		writeAttempted <- struct{}{}
		return nil
	}
	_, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()
	conn := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer conn.Close()

	select {
	case <-store.finalizeEntered:
	case <-time.After(time.Second):
		t.Fatal("connect setup did not reach blocked connection finalization")
	}
	h.mu.RLock()
	state := h.agents[deviceID]
	h.mu.RUnlock()
	if state == nil || !state.ready.Load() {
		t.Fatalf("finalize did not hold provisional ready boundary: state=%p ready=%v", state, state != nil && state.ready.Load())
	}

	sendDone := make(chan error, 1)
	go func() {
		sendDone <- h.sendToAgentForSession(context.Background(), sessionID, map[string]any{"type": "session.message"})
	}()
	select {
	case <-store.sessionRead:
	case <-time.After(time.Second):
		t.Fatal("queued send did not pass its session precheck")
	}
	select {
	case err := <-sendDone:
		t.Fatalf("queued send settled before finalization: %v", err)
	default:
	}

	close(store.allowFinalize)
	select {
	case err := <-sendDone:
		if err == nil {
			t.Fatal("queued send succeeded after connection finalization failed")
		}
	case <-time.After(time.Second):
		t.Fatal("queued send did not settle after connection finalization failed")
	}
	select {
	case <-writeAttempted:
		t.Fatal("queued send wrote after connection finalization failed")
	default:
	}
	if state.ready.Load() {
		t.Fatal("failed finalization left connection ready")
	}
}

func TestFailedReconnectClaimNeverUnpublishesLivePredecessor(t *testing.T) {
	base := NewInMemoryStateStore()
	const (
		deviceID = "failed-reconnect-preserves-device"
		ownerUID = "failed-reconnect-preserves-owner"
		nodeID   = "failed-reconnect-preserves-node"
	)
	if err := base.SaveDevice(context.Background(), deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	store := &failSecondAgentClaimStore{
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
	// The connected frame is written before the setup fence is released.
	// Start the competing claim only when the predecessor can handle traffic.
	var oldState *agentConn
	readyDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(readyDeadline) {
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

	newSocket := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer newSocket.Close()
	select {
	case <-store.secondEntered:
	case <-time.After(time.Second):
		t.Fatal("reconnect did not reach blocked durable claim")
	}
	h.mu.RLock()
	publishedDuringClaim := h.agents[deviceID]
	h.mu.RUnlock()
	if publishedDuringClaim != oldState {
		t.Fatal("provisional reconnect displaced the live predecessor before durable claim")
	}

	close(store.allowSecond)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		h.mu.RLock()
		current := h.agents[deviceID]
		h.mu.RUnlock()
		if current == oldState {
			select {
			case <-oldState.ctx.Done():
			default:
				mustWriteWSJSON(t, oldSocket, map[string]any{"type": "ping"})
				_ = mustReadWSJSONByType(t, oldSocket, time.Second, "heartbeat")
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("failed reconnect did not leave the live predecessor routable")
}

func TestTransportAuthenticationFailureRetiresExactSocketBeforeSequenceGap(t *testing.T) {
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{})
	t.Cleanup(h.Close)
	h.transportTokenIssuer = NewTransportTokenIssuer("transport-rejection-test-secret")

	connCtx, cancel := context.WithCancel(context.Background())
	conn := &agentConn{
		deviceID: "transport-rejection-device",
		ownerUID: "transport-rejection-owner",
		connID:   "transport-rejection-connection",
		ctx:      connCtx,
		cancel:   cancel,
	}
	h.mu.Lock()
	h.agents[conn.deviceID] = conn
	h.agentConnCountByOwner[conn.ownerUID] = 1
	h.mu.Unlock()

	h.handleAgentFrame(context.Background(), conn.deviceID, agentFrameJSON(t, map[string]any{
		"type":            "session.result",
		"session_id":      "transport-rejection-session",
		"handshake_id":    "transport_rejection_handshake",
		"message_id":      "transport-rejection-message",
		"transport_token": "not-a-valid-transport-token",
		"t_seq":           1,
		"encrypted":       true,
		"ciphertext":      "abc",
		"nonce":           "def",
		"tag":             "ghi",
		"seq":             1,
	}), conn)

	select {
	case <-connCtx.Done():
	default:
		t.Fatal("transport authentication failure left the consumed-sequence socket alive")
	}
	h.mu.RLock()
	installed := h.agents[conn.deviceID]
	_, ownerCountPresent := h.agentConnCountByOwner[conn.ownerUID]
	h.mu.RUnlock()
	if installed != nil || ownerCountPresent {
		t.Fatalf("rejected transport remained routable: installed=%p ownerCountPresent=%v", installed, ownerCountPresent)
	}
	if conn.lastTransportSeq != 0 {
		t.Fatalf("rejected transport advanced sequence to %d", conn.lastTransportSeq)
	}
}
