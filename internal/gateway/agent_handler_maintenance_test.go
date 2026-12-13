package gateway

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type countingAgentMaintenanceStore struct {
	StateStore
	renewCalls atomic.Int32
}

func (s *countingAgentMaintenanceStore) RenewAgentConnectionFenced(
	ctx context.Context,
	deviceID, expectedOwnerUID, nodeID, connID, fenceToken string,
	at time.Time,
	ownerTTL, presenceTTL time.Duration,
) error {
	s.renewCalls.Add(1)
	return s.StateStore.RenewAgentConnectionFenced(
		ctx, deviceID, expectedOwnerUID, nodeID, connID, fenceToken, at, ownerTTL, presenceTTL,
	)
}

func installOwnedMaintenanceAgent(
	t *testing.T,
	store StateStore,
	h *Handler,
	deviceID, ownerUID, nodeID, connID string,
) (*agentConn, context.Context) {
	t.Helper()
	if err := store.SaveDevice(context.Background(), deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ClaimAgentOwnership(context.Background(), deviceID, ownerUID, nodeID, connID, presenceTTL); err != nil {
		t.Fatal(err)
	}
	if err := store.SetDeviceOnline(context.Background(), deviceID, nodeID, connID, time.Now().UTC(), presenceTTL); err != nil {
		t.Fatal(err)
	}
	connCtx, cancel := context.WithCancel(context.Background())
	state := &agentConn{
		deviceID:            deviceID,
		ownerUID:            ownerUID,
		connID:              connID,
		ctx:                 connCtx,
		cancel:              cancel,
		enforceOwnership:    true,
		lastLivenessRenewAt: time.Now().UTC(),
		transportRenewAt:    time.Now().UTC().Add(time.Hour),
		transportExpiresAt:  time.Now().UTC().Add(2 * time.Hour),
	}
	state.ready.Store(true)
	h.mu.Lock()
	h.agents[deviceID] = state
	h.agentConnCountByOwner[ownerUID] = 1
	h.mu.Unlock()
	t.Cleanup(func() {
		cancel()
		h.mu.Lock()
		if h.agents[deviceID] == state {
			delete(h.agents, deviceID)
		}
		delete(h.agentConnCountByOwner, ownerUID)
		h.mu.Unlock()
		h.Close()
	})
	return state, connCtx
}

func TestProgressingTrafficRefreshesExactAgentGenerationAndDebounces(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &countingAgentMaintenanceStore{StateStore: base}
	const (
		deviceID = "traffic-renew-device"
		ownerUID = "traffic-renew-owner"
		nodeID   = "traffic-renew-node"
		connID   = "traffic-renew-conn"
	)
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	state, connCtx := installOwnedMaintenanceAgent(t, store, h, deviceID, ownerUID, nodeID, connID)
	state.lastLivenessRenewAt = time.Now().UTC().Add(-presenceRenewInterval)

	lease, valid, err := h.acquireAgentConnectionOwnershipFence(connCtx, deviceID, state)
	if err != nil || !valid {
		t.Fatalf("first traffic admission: valid=%v err=%v", valid, err)
	}
	if held, err := lease.Release(); err != nil || !held {
		t.Fatalf("first traffic release: held=%v err=%v", held, err)
	}
	if got := store.renewCalls.Load(); got != 1 {
		t.Fatalf("due traffic refresh calls = %d, want 1", got)
	}

	lease, valid, err = h.acquireAgentConnectionOwnershipFence(connCtx, deviceID, state)
	if err != nil || !valid {
		t.Fatalf("debounced traffic admission: valid=%v err=%v", valid, err)
	}
	if held, err := lease.Release(); err != nil || !held {
		t.Fatalf("debounced traffic release: held=%v err=%v", held, err)
	}
	if got := store.renewCalls.Load(); got != 1 {
		t.Fatalf("nearby traffic bypassed debounce: calls=%d", got)
	}
	device, found, err := store.GetDevice(context.Background(), deviceID)
	if err != nil || !found || device.PresenceExpiresAt <= time.Now().UTC().Unix() {
		t.Fatalf("traffic did not keep exact presence live: found=%v expires=%d err=%v", found, device.PresenceExpiresAt, err)
	}
}

func TestDueTransportRenewalPrecedesProtectedPayloadAndThenSkips(t *testing.T) {
	base := NewInMemoryStateStore()
	const (
		deviceID = "piggyback-token-device"
		ownerUID = "piggyback-token-owner"
		nodeID   = "piggyback-token-node"
		connID   = "piggyback-token-conn"
	)
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: base, NodeID: nodeID})
	state, connCtx := installOwnedMaintenanceAgent(t, base, h, deviceID, ownerUID, nodeID, connID)
	h.transportTokenIssuer = NewTransportTokenIssuer("piggyback-transport-secret")
	h.transportTokenTTL = 10 * time.Minute
	state.transportRenewAt = time.Now().UTC().Add(-time.Second)
	state.transportExpiresAt = time.Now().UTC().Add(time.Minute)

	var frames []map[string]any
	h.agentWriteFn = func(_ *agentConn, frame map[string]any) error {
		frames = append(frames, frame)
		return nil
	}
	lease, valid, err := h.acquireAgentConnectionOwnershipFence(connCtx, deviceID, state)
	if err != nil || !valid {
		t.Fatalf("transport admission: valid=%v err=%v", valid, err)
	}
	if err := h.writeAgentFrame(state, map[string]any{"type": "session.message"}, true); err != nil {
		t.Fatal(err)
	}
	if held, err := lease.Release(); err != nil || !held {
		t.Fatalf("transport release: held=%v err=%v", held, err)
	}
	if len(frames) != 2 || frames[0]["type"] != "transport.renew" || frames[1]["type"] != "session.message" {
		t.Fatalf("protected write order = %#v, want transport.renew then payload", frames)
	}

	lease, valid, err = h.acquireAgentConnectionOwnershipFence(connCtx, deviceID, state)
	if err != nil || !valid {
		t.Fatalf("post-renew admission: valid=%v err=%v", valid, err)
	}
	if held, err := lease.Release(); err != nil || !held {
		t.Fatalf("post-renew release: held=%v err=%v", held, err)
	}
	if len(frames) != 2 {
		t.Fatalf("fresh token emitted a redundant renewal: %#v", frames)
	}
}

func TestTransportTokenUsesFrameReceiptTime(t *testing.T) {
	issuer := NewTransportTokenIssuer("receipt-time-secret")
	issuedAt := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Second)
	token := issuer.IssueTokenAt("receipt-device", "receipt-conn", time.Second, issuedAt)
	receivedAt := issuedAt.Add(500 * time.Millisecond)
	if err := issuer.VerifyTokenAt(token, "receipt-device", "receipt-conn", receivedAt); err != nil {
		t.Fatalf("pre-expiry receipt was rejected: %v", err)
	}
	if err := issuer.VerifyToken(token, "receipt-device", "receipt-conn"); err == nil || err.Error() != "token_expired" {
		t.Fatalf("processing-time control should be expired, got %v", err)
	}

	h := newFollowupHandlerWithOptions(nil, HandlerOptions{})
	t.Cleanup(h.Close)
	h.transportTokenIssuer = issuer
	state := &agentConn{connID: "receipt-conn"}
	frame := map[string]any{"transport_token": token, "t_seq": 1}
	if violation := h.validateAndAdvanceTransportFrameAt("receipt-device", state, frame, receivedAt); violation != "" {
		t.Fatalf("queued pre-expiry frame rejected at processing time: %s", violation)
	}
}

type blockingPendingHandshakeStore struct {
	StateStore
	entered chan struct{}
	done    chan struct{}
	once    sync.Once
	endOnce sync.Once
}

type ambiguousLifecycleAppendStore struct {
	StateStore
	appended chan struct{}
	once     sync.Once
	mu       sync.Mutex
	token    string
	event    sessionEvent
}

type rejectedLifecycleAppendStore struct{ StateStore }

func (s *rejectedLifecycleAppendStore) AppendLifecycleSessionEventFenced(
	context.Context,
	string, string,
	[]byte,
	int,
	string, string, string, string, string,
) (sessionEvent, error) {
	return sessionEvent{}, ErrEventCapacityExceeded
}

func (s *rejectedLifecycleAppendStore) CheckAgentOwnership(context.Context, string, string, string, string) (bool, error) {
	return true, nil
}

func (s *ambiguousLifecycleAppendStore) AppendLifecycleSessionEventFenced(
	ctx context.Context,
	sessionID, _ string,
	payload []byte,
	maxBacklog int,
	_, _, _, _, attemptToken string,
) (sessionEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.token == attemptToken && s.event.ID != "" {
		if !bytes.Equal(s.event.Data, payload) {
			return sessionEvent{}, ErrIdempotencyAttemptMismatch
		}
		return s.event, nil
	}
	event, err := s.StateStore.AppendSessionEvent(ctx, sessionID, payload, maxBacklog)
	if err != nil {
		return sessionEvent{}, err
	}
	s.token = attemptToken
	s.event = event
	s.once.Do(func() { close(s.appended) })
	return sessionEvent{}, errors.New("ambiguous append reply")
}

func (s *blockingPendingHandshakeStore) ListSessionsByDevice(ctx context.Context, _ string) ([]*sessionState, error) {
	s.once.Do(func() { close(s.entered) })
	<-ctx.Done()
	s.endOnce.Do(func() { close(s.done) })
	return nil, ctx.Err()
}

func TestPendingHandshakeFlushIsAsyncCancellableAndShutdownTracked(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &blockingPendingHandshakeStore{
		StateStore: base,
		entered:    make(chan struct{}),
		done:       make(chan struct{}),
	}
	const (
		deviceID = "async-flush-device"
		ownerUID = "async-flush-owner"
		nodeID   = "async-flush-node"
	)
	if err := store.SaveDevice(context.Background(), deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	t.Cleanup(h.Close)
	_, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()
	conn := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, ownerUID, "owner@example.test")
	defer conn.Close()
	_ = mustReadWSJSONByType(t, conn, 2*time.Second, "gateway.connected")
	select {
	case <-store.entered:
	case <-time.After(time.Second):
		t.Fatal("pending-handshake worker did not start after ready")
	}

	mustWriteWSJSON(t, conn, map[string]any{"type": "ping"})
	_ = mustReadWSJSONByType(t, conn, time.Second, "heartbeat")

	closeDone := make(chan struct{})
	go func() {
		h.Close()
		close(closeDone)
	}()
	select {
	case <-store.done:
	case <-time.After(time.Second):
		t.Fatal("connection shutdown did not cancel the pending-handshake worker")
	}
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Handler.Close did not join the pending-handshake worker")
	}
}

func TestLifecycleAppendRetryDoesNotPublishAfterShortFenceLoss(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &ambiguousLifecycleAppendStore{StateStore: base, appended: make(chan struct{})}
	const sessionID = "lifecycle-retry-fence-session"
	if err := store.SaveSession(context.Background(), &sessionState{
		SessionID: sessionID,
		DeviceID:  "lifecycle-retry-fence-device",
		Status:    "pending_agent_ack",
		Version:   1,
	}); err != nil {
		t.Fatal(err)
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "lifecycle-retry-fence-node"})
	t.Cleanup(h.Close)
	sub, admitted := h.subscribe(sessionID, "lifecycle-retry-fence-user")
	if !admitted {
		t.Fatal("subscribe was not admitted")
	}
	defer h.unsubscribe(sessionID, sub)
	controlled := newControllableAgentOwnershipFenceLease()
	lease := &agentConnectionOwnershipFenceLease{storeLease: controlled}
	conn := &agentConn{
		deviceID:         "lifecycle-retry-fence-device",
		ownerUID:         "lifecycle-retry-fence-owner",
		connID:           "lifecycle-retry-fence-conn",
		enforceOwnership: true,
	}
	payload := []byte(`{"type":"session.cancelled"}`)
	type result struct {
		id  string
		err error
	}
	done := make(chan result, 1)
	go func() {
		id, err := h.appendLifecycleSessionEventForAgent(context.Background(), sessionID, payload, conn, lease)
		done <- result{id: id, err: err}
	}()
	select {
	case <-store.appended:
	case <-time.After(time.Second):
		t.Fatal("initial ambiguous lifecycle append did not commit")
	}
	controlled.lose(ErrAgentOwnershipFenceLost)
	select {
	case got := <-done:
		if got.id != "" || !errors.Is(got.err, ErrAgentOwnershipFenceLost) {
			t.Fatalf("lost-fence recovery result: id=%q err=%v", got.id, got.err)
		}
	case <-time.After(time.Second):
		t.Fatal("lost-fence lifecycle recovery did not settle")
	}
	select {
	case event := <-sub.ch:
		t.Fatalf("lost-fence lifecycle recovery published stale event: %#v", event)
	default:
	}
	events, err := store.ListSessionEvents(context.Background(), sessionID)
	if err != nil || len(events) != 1 || !bytes.Equal(events[0].Data, payload) {
		t.Fatalf("ambiguous append fixture did not retain exactly one matching event: events=%#v err=%v", events, err)
	}
}

func TestLifecycleAppendRetryDoesNotRecoverOlderEqualPayload(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &rejectedLifecycleAppendStore{StateStore: base}
	const sessionID = "lifecycle-retry-equal-session"
	if err := base.SaveSession(context.Background(), &sessionState{
		SessionID: sessionID,
		DeviceID:  "lifecycle-retry-equal-device",
		Status:    "agent_acknowledged",
		Version:   1,
	}); err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"type":"session.cancelled","reason":"idle_timeout"}`)
	oldEvent, err := base.AppendSessionEvent(context.Background(), sessionID, payload, maxEventBacklog)
	if err != nil {
		t.Fatal(err)
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "lifecycle-retry-equal-node"})
	t.Cleanup(h.Close)
	sub, admitted := h.subscribe(sessionID, "lifecycle-retry-equal-user")
	if !admitted {
		t.Fatal("subscribe was not admitted")
	}
	defer h.unsubscribe(sessionID, sub)
	controlled := newControllableAgentOwnershipFenceLease()
	lease := &agentConnectionOwnershipFenceLease{storeLease: controlled}
	conn := &agentConn{
		deviceID:         "lifecycle-retry-equal-device",
		ownerUID:         "lifecycle-retry-equal-owner",
		connID:           "lifecycle-retry-equal-conn",
		enforceOwnership: true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	id, appendErr := h.appendLifecycleSessionEventForAgent(ctx, sessionID, payload, conn, lease)
	if id != "" || !errors.Is(appendErr, ErrEventCapacityExceeded) {
		t.Fatalf("definitive rejection recovered older event %q: id=%q err=%v", oldEvent.ID, id, appendErr)
	}
	select {
	case event := <-sub.ch:
		t.Fatalf("definitive rejection republished older equal payload: %#v", event)
	default:
	}
	events, err := base.ListSessionEvents(context.Background(), sessionID)
	if err != nil || len(events) != 1 || events[0].ID != oldEvent.ID {
		t.Fatalf("definitive rejection changed backlog: events=%#v err=%v", events, err)
	}
}

type handshakeCommitFailureStore struct {
	StateStore
	err                error
	retirementErr      error
	invokeMutate       bool
	deleteBeforeReturn bool
}

func (s *handshakeCommitFailureStore) UpdateSessionFenced(
	ctx context.Context,
	sessionID, deviceID, expectedOwnerUID, nodeID, connID, fenceToken string,
	mutate SessionMutator,
) (*sessionState, error) {
	if s.retirementErr != nil {
		return nil, s.retirementErr
	}
	return s.StateStore.UpdateSessionFenced(
		ctx,
		sessionID,
		deviceID,
		expectedOwnerUID,
		nodeID,
		connID,
		fenceToken,
		mutate,
	)
}

func (s *handshakeCommitFailureStore) UpdateSessionAndAppendLifecycleEventFenced(
	ctx context.Context,
	sessionID, _ string,
	_ []byte,
	_ int,
	_, _, _, _, _ string,
	mutate SessionMutator,
) (*sessionState, sessionEvent, error) {
	if s.invokeMutate {
		current, found, err := s.StateStore.GetSession(ctx, sessionID)
		if err != nil || !found || current == nil {
			return nil, sessionEvent{}, err
		}
		working := cloneSessionState(current)
		if err := mutate(working); err != nil {
			return nil, sessionEvent{}, err
		}
	}
	if s.deleteBeforeReturn {
		if err := s.StateStore.DeleteSession(ctx, sessionID); err != nil {
			return nil, sessionEvent{}, err
		}
	}
	return nil, sessionEvent{}, s.err
}

func TestHandshakeCommitFailureClassificationPreservesSharedSocket(t *testing.T) {
	mutateRejected := errors.New("mutate_rejected")
	tests := []struct {
		name         string
		commitErr    error
		invokeMutate bool
		mutateErr    error
		wantRetired  bool
		wantMissing  bool
		wantPending  bool
	}{
		{name: "capacity", commitErr: ErrEventCapacityExceeded},
		{name: "version", commitErr: ErrSessionVersionConflict, wantPending: true},
		{name: "not found", commitErr: ErrSessionNotFound, wantMissing: true},
		{name: "session no longer live", commitErr: errSessionNotLive},
		{name: "mutator rejected", invokeMutate: true, mutateErr: mutateRejected},
		{name: "identity changed", commitErr: ErrDeviceIdentityMismatch, wantRetired: true},
		{name: "unknown store outcome", commitErr: errors.New("redis transport unavailable"), wantRetired: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			base := NewInMemoryStateStore()
			store := &handshakeCommitFailureStore{
				StateStore:         base,
				err:                tc.commitErr,
				invokeMutate:       tc.invokeMutate,
				deleteBeforeReturn: tc.wantMissing,
			}
			const (
				deviceID    = "handshake-classify-device"
				ownerUID    = "handshake-classify-owner"
				nodeID      = "handshake-classify-node"
				connID      = "handshake-classify-conn"
				sessionID   = "handshake-classify-session"
				handshakeID = "handshake-classify-id"
			)
			h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
			state, connCtx := installOwnedMaintenanceAgent(t, store, h, deviceID, ownerUID, nodeID, connID)
			session := &sessionState{
				SessionID:   sessionID,
				DeviceID:    deviceID,
				HandshakeID: handshakeID,
				Status:      "pending_agent_ack",
				OwnerUID:    ownerUID,
			}
			if err := store.SaveSession(context.Background(), session); err != nil {
				t.Fatal(err)
			}
			var frames []map[string]any
			h.agentWriteFn = func(_ *agentConn, frame map[string]any) error {
				frames = append(frames, frame)
				return nil
			}
			lease, valid, err := h.acquireAgentConnectionOwnershipFence(connCtx, deviceID, state)
			if err != nil || !valid {
				t.Fatalf("acquire: valid=%v err=%v", valid, err)
			}
			mutate := func(*sessionState) error { return tc.mutateErr }
			committed := h.commitAgentHandshakeAckFrame(
				connCtx,
				session,
				"identity-key",
				map[string]any{"type": "session.handshake.ack", "session_id": sessionID},
				state,
				lease,
				true,
				mutate,
			)
			if committed {
				t.Fatal("failed handshake commit reported success")
			}
			_, _ = lease.Release()

			h.mu.RLock()
			installed := h.agents[deviceID] == state
			h.mu.RUnlock()
			if tc.wantRetired && installed {
				t.Fatal("device-scoped or ambiguous commit failure left shared socket installed")
			}
			if !tc.wantRetired && !installed {
				t.Fatal("definitive session-scoped commit failure retired shared socket")
			}
			if !tc.wantRetired {
				current, found, err := store.GetSession(context.Background(), sessionID)
				if err != nil {
					t.Fatal(err)
				}
				if tc.wantMissing {
					if found {
						t.Fatalf("not-found commit failure recreated session: %#v", current)
					}
				} else if tc.wantPending {
					if !found || current == nil || current.Status != "pending_agent_ack" || len(frames) != 0 {
						t.Fatalf("retryable version churn changed pending session: found=%v state=%#v frames=%#v", found, current, frames)
					}
				} else if !found || current == nil || current.Status != sessionStatusCancelled {
					t.Fatalf("definitive commit failure did not durably retire session: found=%v state=%#v", found, current)
				}
				if !tc.wantPending && (len(frames) != 1 || frames[0]["type"] != "session.cancel" || frames[0]["session_id"] != sessionID) {
					t.Fatalf("definitive commit failure frames = %#v, want exact session.cancel", frames)
				}
			} else if len(frames) != 0 {
				t.Fatalf("socket-fatal commit failure emitted session-scoped frames: %#v", frames)
			}
		})
	}
}

func TestDefinitiveHandshakeRetirementWriteFailureFencesExactSocket(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &handshakeCommitFailureStore{StateStore: base, err: ErrEventCapacityExceeded}
	const (
		deviceID  = "handshake-retire-write-device"
		ownerUID  = "handshake-retire-write-owner"
		nodeID    = "handshake-retire-write-node"
		connID    = "handshake-retire-write-conn"
		sessionID = "handshake-retire-write-session"
	)
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	state, connCtx := installOwnedMaintenanceAgent(t, store, h, deviceID, ownerUID, nodeID, connID)
	session := &sessionState{
		SessionID:   sessionID,
		DeviceID:    deviceID,
		HandshakeID: "handshake-retire-write-id",
		Status:      "pending_agent_ack",
		OwnerUID:    ownerUID,
	}
	if err := store.SaveSession(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	h.agentWriteFn = func(_ *agentConn, frame map[string]any) error {
		if frame["type"] != "session.cancel" {
			t.Fatalf("unexpected retirement frame: %#v", frame)
		}
		return errors.New("injected cancel transport failure")
	}
	lease, valid, err := h.acquireAgentConnectionOwnershipFence(connCtx, deviceID, state)
	if err != nil || !valid {
		t.Fatalf("acquire: valid=%v err=%v", valid, err)
	}
	committed := h.commitAgentHandshakeAckFrame(
		connCtx,
		session,
		"identity-key",
		map[string]any{"type": "session.handshake.ack", "session_id": sessionID},
		state,
		lease,
		true,
		func(*sessionState) error { return nil },
	)
	if committed {
		t.Fatal("failed handshake commit reported success")
	}
	_, _ = lease.Release()

	select {
	case <-connCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("failed session.cancel write left exact device transport alive")
	}
	h.mu.RLock()
	installed := h.agents[deviceID]
	h.mu.RUnlock()
	if installed != nil {
		t.Fatal("failed session.cancel write left exact agent installed")
	}
	current, found, err := store.GetSession(context.Background(), sessionID)
	if err != nil || !found || current == nil || current.Status != sessionStatusCancelled {
		t.Fatalf("session was not durably retired before transport failure: found=%v state=%#v err=%v", found, current, err)
	}
}

func TestDefinitiveHandshakeRetirementPersistenceFailureFencesExactSocket(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &handshakeCommitFailureStore{
		StateStore:    base,
		err:           ErrEventCapacityExceeded,
		retirementErr: errors.New("injected retirement persistence failure"),
	}
	const (
		deviceID  = "handshake-retire-persist-device"
		ownerUID  = "handshake-retire-persist-owner"
		nodeID    = "handshake-retire-persist-node"
		connID    = "handshake-retire-persist-conn"
		sessionID = "handshake-retire-persist-session"
	)
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	state, connCtx := installOwnedMaintenanceAgent(t, store, h, deviceID, ownerUID, nodeID, connID)
	session := &sessionState{
		SessionID:   sessionID,
		DeviceID:    deviceID,
		HandshakeID: "handshake-retire-persist-id",
		Status:      "pending_agent_ack",
		OwnerUID:    ownerUID,
	}
	if err := store.SaveSession(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	h.agentWriteFn = func(*agentConn, map[string]any) error {
		t.Fatal("retirement persistence failure must not send an unbacked session.cancel")
		return nil
	}
	lease, valid, err := h.acquireAgentConnectionOwnershipFence(connCtx, deviceID, state)
	if err != nil || !valid {
		t.Fatalf("acquire: valid=%v err=%v", valid, err)
	}
	if h.commitAgentHandshakeAckFrame(
		connCtx,
		session,
		"identity-key",
		map[string]any{"type": "session.handshake.ack", "session_id": sessionID},
		state,
		lease,
		true,
		func(*sessionState) error { return nil },
	) {
		t.Fatal("failed handshake commit reported success")
	}
	_, _ = lease.Release()
	select {
	case <-connCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("unknown retirement persistence outcome left exact device transport alive")
	}
	h.mu.RLock()
	installed := h.agents[deviceID]
	h.mu.RUnlock()
	if installed != nil {
		t.Fatal("unknown retirement persistence outcome left exact agent installed")
	}
	current, found, err := store.GetSession(context.Background(), sessionID)
	if err != nil || !found || current == nil || current.Status != "pending_agent_ack" {
		t.Fatalf("injected failed retirement unexpectedly mutated session: found=%v state=%#v err=%v", found, current, err)
	}
}

func TestCancelledHandshakeRefusalWriteFailureFencesExactSocket(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &handshakeCommitFailureStore{StateStore: base, err: ErrSessionCancelled}
	const (
		deviceID  = "cancelled-handshake-write-device"
		ownerUID  = "cancelled-handshake-write-owner"
		nodeID    = "cancelled-handshake-write-node"
		connID    = "cancelled-handshake-write-conn"
		sessionID = "cancelled-handshake-write-session"
	)
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	state, connCtx := installOwnedMaintenanceAgent(t, store, h, deviceID, ownerUID, nodeID, connID)
	session := &sessionState{
		SessionID:   sessionID,
		DeviceID:    deviceID,
		HandshakeID: "cancelled-handshake-write-id",
		Status:      sessionStatusCancelled,
		OwnerUID:    ownerUID,
	}
	if err := store.SaveSession(context.Background(), session); err != nil {
		t.Fatal(err)
	}
	writeCalls := 0
	h.agentWriteFn = func(_ *agentConn, _ map[string]any) error {
		writeCalls++
		return errors.New("broken pipe")
	}
	lease, valid, err := h.acquireAgentConnectionOwnershipFence(connCtx, deviceID, state)
	if err != nil || !valid {
		t.Fatalf("acquire: valid=%v err=%v", valid, err)
	}
	if h.commitAgentHandshakeAckFrame(
		connCtx,
		session,
		"identity-key",
		map[string]any{"type": "session.handshake.ack", "session_id": sessionID},
		state,
		lease,
		true,
		func(*sessionState) error { return nil },
	) {
		t.Fatal("cancelled handshake ACK reported success")
	}
	_, _ = lease.Release()
	if writeCalls != 1 {
		t.Fatalf("cancelled handshake refusal writes=%d, want stop after first transport failure", writeCalls)
	}
	select {
	case <-connCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("broken cancelled-handshake refusal left exact transport alive")
	}
	h.mu.RLock()
	installed := h.agents[deviceID]
	h.mu.RUnlock()
	if installed != nil {
		t.Fatal("broken cancelled-handshake refusal left exact agent installed")
	}
}

func TestAgentFrameSequenceLossBoundariesRetireExactSocket(t *testing.T) {
	tests := []struct {
		name    string
		payload func(token string) []byte
	}{
		{
			name:    "malformed JSON",
			payload: func(string) []byte { return []byte("{") },
		},
		{
			name: "missing session id after transport authentication",
			payload: func(token string) []byte {
				return agentFrameJSON(t, map[string]any{
					"type": "session.result", "handshake_id": "frame-retire-handshake",
					"transport_token": token, "t_seq": 1,
					"encrypted": true, "ciphertext": "abc", "nonce": "def", "tag": "ghi", "seq": 1,
				})
			},
		},
		{
			name: "missing handshake id after transport authentication",
			payload: func(token string) []byte {
				return agentFrameJSON(t, map[string]any{
					"type": "session.result", "session_id": "frame-retire-session",
					"transport_token": token, "t_seq": 1,
					"encrypted": true, "ciphertext": "abc", "nonce": "def", "tag": "ghi", "seq": 1,
				})
			},
		},
		{
			name: "strict encrypted envelope violation",
			payload: func(token string) []byte {
				return agentFrameJSON(t, map[string]any{
					"type": "session.result", "session_id": "frame-retire-session", "handshake_id": "frame-retire-handshake",
					"transport_token": token, "t_seq": 1,
					"encrypted": true, "nonce": "def", "tag": "ghi", "seq": 1,
				})
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			base := NewInMemoryStateStore()
			const (
				deviceID = "frame-retire-device"
				ownerUID = "frame-retire-owner"
				nodeID   = "frame-retire-node"
				connID   = "frame-retire-conn"
			)
			h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: base, NodeID: nodeID})
			state, connCtx := installOwnedMaintenanceAgent(t, base, h, deviceID, ownerUID, nodeID, connID)
			if err := base.SaveSession(context.Background(), &sessionState{
				SessionID:   "frame-retire-session",
				DeviceID:    deviceID,
				HandshakeID: "frame-retire-handshake",
				Status:      "agent_acknowledged",
				OwnerUID:    ownerUID,
			}); err != nil {
				t.Fatal(err)
			}
			h.transportTokenIssuer = NewTransportTokenIssuer("frame-retire-secret")
			h.transportTokenTTL = 10 * time.Minute
			issuedAt := time.Now().UTC()
			state.transportIssuedAt = issuedAt
			state.transportRenewAt, state.transportExpiresAt = transportTokenSchedule(issuedAt, h.transportTokenTTL)
			token := h.transportTokenIssuer.IssueTokenAt(deviceID, connID, h.transportTokenTTL, issuedAt)
			before, _, err := base.GetSession(context.Background(), "frame-retire-session")
			if err != nil {
				t.Fatal(err)
			}

			h.handleAgentFrameAt(connCtx, deviceID, tc.payload(token), state, issuedAt.Add(time.Millisecond))
			select {
			case <-connCtx.Done():
			case <-time.After(time.Second):
				t.Fatal("sequence-loss boundary did not retire exact socket")
			}
			h.mu.RLock()
			installed := h.agents[deviceID]
			h.mu.RUnlock()
			if installed != nil {
				t.Fatal("retired frame transport remained routable")
			}
			if tc.name == "strict encrypted envelope violation" {
				after, found, err := base.GetSession(context.Background(), "frame-retire-session")
				if err != nil || !found || after == nil {
					t.Fatalf("strict rejection session read: found=%v state=%#v err=%v", found, after, err)
				}
				if after.Version != before.Version || after.UpdatedAt != before.UpdatedAt {
					t.Fatalf("strict rejection mutated session before retiring socket: before=%#v after=%#v", before, after)
				}
			}
		})
	}
}

func TestDrainingPredecessorFrameDoesNotConsumeSuccessorLimiter(t *testing.T) {
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{})
	t.Cleanup(h.Close)
	h.agentInboundRate = newAgentInboundLimiter(10)
	connCtx, cancel := context.WithCancel(context.Background())
	state := &agentConn{
		deviceID:         "draining-limiter-device",
		ownerUID:         "draining-limiter-owner",
		connID:           "draining-limiter-conn",
		ctx:              connCtx,
		cancel:           cancel,
		enforceOwnership: true,
	}
	state.ready.Store(true)
	state.draining.Store(true)
	h.mu.Lock()
	h.agents[state.deviceID] = state
	h.agentConnCountByOwner[state.ownerUID] = 1
	h.mu.Unlock()

	h.handleAgentFrame(context.Background(), state.deviceID, []byte(`{"type":"heartbeat"}`), state)
	select {
	case <-connCtx.Done():
	default:
		t.Fatal("draining predecessor was not retired at pre-limiter boundary")
	}
	h.agentInboundRate.mu.Lock()
	deviceScopes := len(h.agentInboundRate.devices)
	ownerScopes := len(h.agentInboundRate.owners)
	globalFrames := h.agentInboundRate.global.frames
	h.agentInboundRate.mu.Unlock()
	if deviceScopes != 0 || ownerScopes != 0 || globalFrames != 0 {
		t.Fatalf("draining predecessor consumed successor limiter: devices=%d owners=%d globalFrames=%d", deviceScopes, ownerScopes, globalFrames)
	}
}
