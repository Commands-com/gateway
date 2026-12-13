package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

type ambiguousHandshakeStateWriteStore struct {
	StateStore
	once sync.Once
}

func (s *ambiguousHandshakeStateWriteStore) UpdateSessionAndAppendLifecycleEventFenced(
	ctx context.Context,
	sessionID, deviceID string,
	payload []byte,
	maxBacklog int,
	expectedOwnerUID, expectedIdentityKey, nodeID, connID, fenceToken string,
	mutate SessionMutator,
) (*sessionState, sessionEvent, error) {
	updated, event, err := s.StateStore.UpdateSessionAndAppendLifecycleEventFenced(
		ctx,
		sessionID,
		deviceID,
		payload,
		maxBacklog,
		expectedOwnerUID,
		expectedIdentityKey,
		nodeID,
		connID,
		fenceToken,
		mutate,
	)
	if err != nil {
		return updated, event, err
	}
	ambiguous := false
	s.once.Do(func() { ambiguous = true })
	if ambiguous {
		// Model a committed Redis transaction whose response was lost after
		// atomically writing both the state and the lifecycle event.
		return nil, sessionEvent{}, errors.New("ambiguous committed handshake transaction")
	}
	return updated, event, nil
}

type rejectedAtomicHandshakeCommitStore struct{ StateStore }

func (s *rejectedAtomicHandshakeCommitStore) UpdateSessionAndAppendLifecycleEventFenced(
	context.Context,
	string, string,
	[]byte,
	int,
	string, string, string, string, string,
	SessionMutator,
) (*sessionState, sessionEvent, error) {
	return nil, sessionEvent{}, ErrAgentOwnershipFenceLost
}

type handshakePollVersionConflictStore struct {
	StateStore
	once sync.Once
}

func (s *handshakePollVersionConflictStore) UpdateSessionAndAppendLifecycleEventFenced(
	ctx context.Context,
	sessionID, deviceID string,
	payload []byte,
	maxBacklog int,
	expectedOwnerUID, expectedIdentityKey, nodeID, connID, fenceToken string,
	mutate SessionMutator,
) (*sessionState, sessionEvent, error) {
	conflicted := false
	s.once.Do(func() {
		conflicted = true
		// Model GetHandshake's benign pending→pending retry update winning
		// after the ACK path read its base version but before atomic commit.
		_, _ = s.StateStore.UpdateSession(ctx, sessionID, func(sess *sessionState) error {
			sess.Status = "pending_agent_ack"
			sess.UpdatedAt++
			return nil
		})
	})
	if conflicted {
		return nil, sessionEvent{}, ErrSessionVersionConflict
	}
	return s.StateStore.UpdateSessionAndAppendLifecycleEventFenced(
		ctx, sessionID, deviceID, payload, maxBacklog,
		expectedOwnerUID, expectedIdentityKey, nodeID, connID, fenceToken, mutate,
	)
}

func installHandshakeRecoveryFixture(
	t *testing.T,
	store StateStore,
	status string,
) (*Handler, *agentConn, context.Context) {
	t.Helper()
	ctx := context.Background()
	const (
		deviceID    = "handshake-recovery-device"
		sessionID   = "handshake-recovery-session"
		handshakeID = "handshake-recovery-id"
		ownerUID    = "handshake-recovery-owner"
		nodeID      = "handshake-recovery-node"
		connID      = "handshake-recovery-conn"
	)
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, ownerUID, nodeID, connID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := store.SetDeviceOnline(ctx, deviceID, nodeID, connID, time.Now().UTC(), presenceTTL); err != nil {
		t.Fatal(err)
	}
	if created, err := store.CreateSession(ctx, &sessionState{
		SessionID:                sessionID,
		DeviceID:                 deviceID,
		OwnerUID:                 ownerUID,
		HandshakeID:              handshakeID,
		ConversationID:           "handshake-recovery-conversation",
		ClientEphemeralPublicKey: "client-public-key",
		ClientSessionNonce:       "client-session-nonce",
		Status:                   status,
		Version:                  1,
	}); err != nil || !created {
		t.Fatalf("create session: created=%v err=%v", created, err)
	}

	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	t.Cleanup(h.Close)
	connCtx, cancelConn := context.WithCancel(context.Background())
	conn := &agentConn{
		deviceID:            deviceID,
		ownerUID:            ownerUID,
		connID:              connID,
		ctx:                 connCtx,
		cancel:              cancelConn,
		enforceOwnership:    true,
		lastLivenessRenewAt: time.Now().UTC(),
	}
	conn.ready.Store(true)
	h.mu.Lock()
	h.agents[deviceID] = conn
	h.agentConnCountByOwner[ownerUID] = 1
	h.mu.Unlock()
	return h, conn, connCtx
}

func TestAtomicHandshakeCommitPublishesExactlyOneEvent(t *testing.T) {
	store := NewInMemoryStateStore()
	h, conn, ctx := installHandshakeRecoveryFixture(t, store, "pending_agent_ack")

	h.handleAgentFrame(ctx, conn.deviceID, agentFrameJSON(t, map[string]any{
		"type":         "session.handshake.ack",
		"session_id":   "handshake-recovery-session",
		"handshake_id": "handshake-recovery-id",
		"status":       "error",
		"error":        "provider refused handshake",
	}), conn)

	state, found, err := store.GetSession(ctx, "handshake-recovery-session")
	if err != nil || !found || state.Status != "agent_error" {
		t.Fatalf("atomic handshake state=%+v found=%v err=%v", state, found, err)
	}
	events, err := store.ListSessionEvents(ctx, "handshake-recovery-session")
	if err != nil || len(events) != 1 {
		t.Fatalf("atomic handshake event count=%d err=%v", len(events), err)
	}
	var eventFrame map[string]any
	if err := json.Unmarshal(events[0].Data, &eventFrame); err != nil {
		t.Fatal(err)
	}
	if firstStringMap(eventFrame, "type") != "session.handshake.ack" || firstStringMap(eventFrame, "status") != "agent_error" {
		t.Fatalf("unexpected durable handshake event: %#v", eventFrame)
	}
}

func TestHandshakePollVersionBumpRetriesSamePendingHandshake(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &handshakePollVersionConflictStore{StateStore: base}
	h, conn, ctx := installHandshakeRecoveryFixture(t, store, "pending_agent_ack")

	h.handleAgentFrame(ctx, conn.deviceID, agentFrameJSON(t, map[string]any{
		"type":         "session.handshake.ack",
		"session_id":   "handshake-recovery-session",
		"handshake_id": "handshake-recovery-id",
		"status":       "error",
		"error":        "provider refused handshake",
	}), conn)

	state, found, err := base.GetSession(ctx, "handshake-recovery-session")
	if err != nil || !found || state.Status != "agent_error" || state.HandshakeAckEventID == "" {
		t.Fatalf("benign poll conflict retired/lost handshake: state=%+v found=%v err=%v", state, found, err)
	}
	events, err := base.ListSessionEvents(ctx, state.SessionID)
	if err != nil || len(events) != 1 {
		t.Fatalf("handshake retry event count=%d err=%v", len(events), err)
	}
}

func TestFencedAtomicHandshakeCommitLeavesStateAndEventsUnchanged(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &rejectedAtomicHandshakeCommitStore{StateStore: base}
	h, conn, ctx := installHandshakeRecoveryFixture(t, store, "pending_agent_ack")

	h.handleAgentFrame(ctx, conn.deviceID, agentFrameJSON(t, map[string]any{
		"type":         "session.handshake.ack",
		"session_id":   "handshake-recovery-session",
		"handshake_id": "handshake-recovery-id",
		"status":       "error",
		"error":        "must not persist",
	}), conn)

	state, found, err := base.GetSession(ctx, "handshake-recovery-session")
	if err != nil || !found || state.Status != "pending_agent_ack" || state.LastError != "" || state.Version != 1 {
		t.Fatalf("rejected fenced commit changed state: state=%+v found=%v err=%v", state, found, err)
	}
	if events, err := base.ListSessionEvents(ctx, "handshake-recovery-session"); err != nil || len(events) != 0 {
		t.Fatalf("rejected fenced commit appended an event: events=%d err=%v", len(events), err)
	}
}

func TestAmbiguousAtomicHandshakeCommitFansOutImmediatelyOnce(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &ambiguousHandshakeStateWriteStore{StateStore: base}
	h, conn, ctx := installHandshakeRecoveryFixture(t, store, "pending_agent_ack")
	sub := &sseSubscriber{
		ch:        make(chan sessionEvent, 2),
		sessionID: "handshake-recovery-session",
		uid:       "handshake-recovery-requester",
		evicted:   make(chan struct{}),
	}
	h.mu.Lock()
	h.subs["handshake-recovery-session"] = map[*sseSubscriber]struct{}{sub: {}}
	h.mu.Unlock()

	h.handleAgentFrame(ctx, conn.deviceID, agentFrameJSON(t, map[string]any{
		"type":         "session.handshake.ack",
		"session_id":   "handshake-recovery-session",
		"handshake_id": "handshake-recovery-id",
		"status":       "error",
		"error":        "provider refused handshake",
	}), conn)

	select {
	case event := <-sub.ch:
		if event.ID == "" || firstStringMap(mustDecodeEventFrame(t, event), "type") != "session.handshake.ack" {
			t.Fatalf("unexpected recovered fanout event: %+v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("committed ambiguous handshake event was not fanned out immediately")
	}
	select {
	case duplicate := <-sub.ch:
		t.Fatalf("committed ambiguous handshake event was fanned out twice: %+v", duplicate)
	default:
	}
	state, found, err := base.GetSession(context.Background(), "handshake-recovery-session")
	if err != nil || !found || state.Status != "agent_error" {
		t.Fatalf("fixture did not model a committed ambiguous state write: state=%+v found=%v err=%v", state, found, err)
	}
	if events, err := base.ListSessionEvents(context.Background(), "handshake-recovery-session"); err != nil || len(events) != 1 {
		t.Fatalf("fixture did not model a committed ambiguous atomic event: events=%d err=%v", len(events), err)
	}
}

func mustDecodeEventFrame(t *testing.T, event sessionEvent) map[string]any {
	t.Helper()
	var frame map[string]any
	if err := json.Unmarshal(event.Data, &frame); err != nil {
		t.Fatal(err)
	}
	return frame
}

func TestConflictingDuplicateHandshakeAckRetiresOnlySession(t *testing.T) {
	store := NewInMemoryStateStore()
	h, conn, ctx := installHandshakeRecoveryFixture(t, store, "pending_agent_ack")
	var retirementFrames []map[string]any
	h.agentWriteFn = func(_ *agentConn, frame map[string]any) error {
		retirementFrames = append(retirementFrames, frame)
		return nil
	}
	sendAck := func(lastErr string) {
		h.handleAgentFrame(ctx, conn.deviceID, agentFrameJSON(t, map[string]any{
			"type":         "session.handshake.ack",
			"session_id":   "handshake-recovery-session",
			"handshake_id": "handshake-recovery-id",
			"status":       "error",
			"error":        lastErr,
		}), conn)
	}

	sendAck("original handshake outcome")
	before, found, err := store.GetSession(ctx, "handshake-recovery-session")
	if err != nil || !found {
		t.Fatalf("first ACK state: found=%v err=%v", found, err)
	}
	beforeEvents, err := store.ListSessionEvents(ctx, "handshake-recovery-session")
	if err != nil || len(beforeEvents) != 1 {
		t.Fatalf("first ACK events=%d err=%v", len(beforeEvents), err)
	}

	sendAck("conflicting replacement outcome")
	after, found, err := store.GetSession(ctx, "handshake-recovery-session")
	if err != nil || !found {
		t.Fatalf("duplicate ACK state: found=%v err=%v", found, err)
	}
	afterEvents, err := store.ListSessionEvents(ctx, "handshake-recovery-session")
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != sessionStatusCancelled || after.LastError != "" ||
		after.Version != before.Version+1 || after.HandshakeAckEventID != before.HandshakeAckEventID {
		t.Fatalf("conflicting duplicate did not retire only the session: before=%+v after=%+v", before, after)
	}
	if len(afterEvents) != 1 || afterEvents[0].ID != beforeEvents[0].ID ||
		!bytes.Equal(afterEvents[0].Data, beforeEvents[0].Data) {
		t.Fatalf("conflicting duplicate changed events: before=%+v after=%+v", beforeEvents, afterEvents)
	}
	if len(retirementFrames) != 1 || retirementFrames[0]["type"] != "session.cancel" ||
		retirementFrames[0]["session_id"] != before.SessionID {
		t.Fatalf("conflicting duplicate retirement frames = %#v, want exact session.cancel", retirementFrames)
	}
	h.mu.RLock()
	installed := h.agents[conn.deviceID]
	h.mu.RUnlock()
	if installed != conn {
		t.Fatal("session-scoped conflicting duplicate retired shared device socket")
	}
}
