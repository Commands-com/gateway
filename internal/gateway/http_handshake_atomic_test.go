package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/gatewaycrypto"
)

type rejectedHTTPHandshakeAtomicStore struct{ StateStore }

func (s *rejectedHTTPHandshakeAtomicStore) UpdateSessionAndAppendLifecycleEvent(
	context.Context,
	string, string, string, string,
	[]byte,
	int,
	SessionMutator,
) (*sessionState, sessionEvent, error) {
	return nil, sessionEvent{}, errors.New("atomic HTTP handshake store unavailable")
}

type ambiguousHTTPHandshakeAtomicStore struct{ StateStore }

func (s *ambiguousHTTPHandshakeAtomicStore) UpdateSessionAndAppendLifecycleEvent(
	ctx context.Context,
	sessionID, deviceID, expectedOwnerUID, expectedIdentityKey string,
	payload []byte,
	maxBacklog int,
	mutate SessionMutator,
) (*sessionState, sessionEvent, error) {
	_, _, err := s.StateStore.UpdateSessionAndAppendLifecycleEvent(
		ctx, sessionID, deviceID, expectedOwnerUID, expectedIdentityKey, payload, maxBacklog, mutate,
	)
	if err != nil {
		return nil, sessionEvent{}, err
	}
	// Model an atomic commit whose Redis response was lost.
	return nil, sessionEvent{}, errors.New("ambiguous committed HTTP handshake transaction")
}

type rotateIdentityAtHTTPHandshakeCommitStore struct {
	StateStore
	once sync.Once
}

func (s *rotateIdentityAtHTTPHandshakeCommitStore) UpdateSessionAndAppendLifecycleEvent(
	ctx context.Context,
	sessionID, deviceID, expectedOwnerUID, expectedIdentityKey string,
	payload []byte,
	maxBacklog int,
	mutate SessionMutator,
) (*sessionState, sessionEvent, error) {
	s.once.Do(func() {
		_ = s.StateStore.UpdateDeviceIdentity(ctx, deviceID, func(device *deviceRecord) {
			device.IdentityKey, _ = testEd25519Identity("http-atomic-rotated-owner")
		})
	})
	return s.StateStore.UpdateSessionAndAppendLifecycleEvent(
		ctx, sessionID, deviceID, expectedOwnerUID, expectedIdentityKey, payload, maxBacklog, mutate,
	)
}

type httpHandshakeAtomicFixture struct {
	h               *Handler
	app             *fiber.App
	base            *InMemoryStateStore
	identityPrivate ed25519.PrivateKey
	clientPublic    string
	clientNonce     string
}

func newHTTPHandshakeAtomicFixture(t *testing.T, wrap func(StateStore) StateStore) *httpHandshakeAtomicFixture {
	t.Helper()
	const (
		deviceID    = "http-atomic-device"
		sessionID   = "http-atomic-session"
		handshakeID = "http-atomic-handshake"
		ownerUID    = "http-atomic-owner"
	)
	base := NewInMemoryStateStore()
	store := StateStore(base)
	if wrap != nil {
		store = wrap(base)
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	identityPublic, identityPrivate := testEd25519Identity("http-atomic-owner")
	if err := store.SaveDevice(context.Background(), deviceRecord{
		DeviceID:    deviceID,
		OwnerUID:    ownerUID,
		OwnerEmail:  "owner@example.com",
		IdentityKey: identityPublic,
	}); err != nil {
		t.Fatal(err)
	}
	clientPublic := testX25519Public("http-atomic-client")
	clientNonce := testNonce("http-atomic-client")
	if created, err := store.CreateSession(context.Background(), &sessionState{
		SessionID:                sessionID,
		DeviceID:                 deviceID,
		OwnerUID:                 ownerUID,
		HandshakeID:              handshakeID,
		ConversationID:           "http-atomic-conversation",
		ClientEphemeralPublicKey: clientPublic,
		ClientSessionNonce:       clientNonce,
		Status:                   "pending_agent_ack",
		Version:                  1,
	}); err != nil || !created {
		t.Fatalf("create HTTP handshake fixture: created=%v err=%v", created, err)
	}
	return &httpHandshakeAtomicFixture{
		h:               h,
		app:             newGatewayTestApp(h),
		base:            base,
		identityPrivate: identityPrivate,
		clientPublic:    clientPublic,
		clientNonce:     clientNonce,
	}
}

func (f *httpHandshakeAtomicFixture) ack(t *testing.T, agentSeed string) map[string]any {
	t.Helper()
	agentPublic := testX25519Public(agentSeed)
	transcript := gatewaycrypto.BuildTranscriptHash(
		"http-atomic-session",
		"http-atomic-handshake",
		f.clientPublic,
		f.clientNonce,
		agentPublic,
	)
	transcriptBytes, err := base64.StdEncoding.DecodeString(transcript)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"device_id":                  "http-atomic-device",
		"handshake_id":               "http-atomic-handshake",
		"status":                     "ok",
		"agent_ephemeral_public_key": agentPublic,
		"agent_identity_signature":   base64.StdEncoding.EncodeToString(ed25519.Sign(f.identityPrivate, transcriptBytes)),
		"transcript_hash":            transcript,
	}
}

func (f *httpHandshakeAtomicFixture) postAck(t *testing.T, ack map[string]any, expectedStatus int) map[string]any {
	t.Helper()
	return mustDoJSON(
		t,
		f.app,
		"POST",
		"/gateway/v1/sessions/http-atomic-session/handshake/agent-ack",
		ack,
		"http-atomic-owner",
		"owner@example.com",
		expectedStatus,
	)
}

func TestHTTPHandshakeAtomicFailureLeavesRetryableState(t *testing.T) {
	f := newHTTPHandshakeAtomicFixture(t, func(base StateStore) StateStore {
		return &rejectedHTTPHandshakeAtomicStore{StateStore: base}
	})
	resp := f.postAck(t, f.ack(t, "http-atomic-agent"), fiber.StatusServiceUnavailable)
	if resp["error"] != "handshake_ack_not_durable" {
		t.Fatalf("unexpected failure response: %v", resp)
	}
	state, found, err := f.base.GetSession(context.Background(), "http-atomic-session")
	if err != nil || !found || state.Status != "pending_agent_ack" || state.Version != 1 || state.HandshakeAckEventID != "" {
		t.Fatalf("failed atomic HTTP ACK changed state: state=%+v found=%v err=%v", state, found, err)
	}
	if events, err := f.base.ListSessionEvents(context.Background(), "http-atomic-session"); err != nil || len(events) != 0 {
		t.Fatalf("failed atomic HTTP ACK appended an event: events=%d err=%v", len(events), err)
	}
}

func TestHTTPHandshakeIdentityRotationIsDefinitive(t *testing.T) {
	f := newHTTPHandshakeAtomicFixture(t, func(base StateStore) StateStore {
		return &rotateIdentityAtHTTPHandshakeCommitStore{StateStore: base}
	})
	resp := f.postAck(t, f.ack(t, "http-atomic-agent"), fiber.StatusUnauthorized)
	if resp["error"] != "signature verification failed" {
		t.Fatalf("identity rotation was not reported as a definitive signature failure: %v", resp)
	}
	state, found, err := f.base.GetSession(context.Background(), "http-atomic-session")
	if err != nil || !found || state.Status != "pending_agent_ack" || state.Version != 1 || state.HandshakeAckEventID != "" {
		t.Fatalf("identity rotation changed handshake state: state=%+v found=%v err=%v", state, found, err)
	}
	if events, err := f.base.ListSessionEvents(context.Background(), "http-atomic-session"); err != nil || len(events) != 0 {
		t.Fatalf("identity rotation appended an event: events=%d err=%v", len(events), err)
	}
}

func TestHTTPHandshakeAmbiguousCommitReadbackFansOutAndSucceeds(t *testing.T) {
	f := newHTTPHandshakeAtomicFixture(t, func(base StateStore) StateStore {
		return &ambiguousHTTPHandshakeAtomicStore{StateStore: base}
	})
	sub := &sseSubscriber{
		ch:        make(chan sessionEvent, 2),
		sessionID: "http-atomic-session",
		uid:       "http-atomic-owner",
		evicted:   make(chan struct{}),
	}
	f.h.mu.Lock()
	f.h.subs["http-atomic-session"] = map[*sseSubscriber]struct{}{sub: {}}
	f.h.mu.Unlock()

	resp := f.postAck(t, f.ack(t, "http-atomic-agent"), fiber.StatusAccepted)
	if resp["status"] != "agent_acknowledged" {
		t.Fatalf("ambiguous committed ACK did not resolve successfully: %v", resp)
	}
	select {
	case event := <-sub.ch:
		if event.ID == "" || firstStringMap(mustDecodeEventFrame(t, event), "type") != "session.handshake.ack" {
			t.Fatalf("unexpected recovered HTTP ACK event: %+v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("ambiguous committed HTTP ACK was not fanned out immediately")
	}
	select {
	case duplicate := <-sub.ch:
		t.Fatalf("ambiguous committed HTTP ACK was fanned out twice: %+v", duplicate)
	default:
	}
}

func TestHTTPHandshakeExactDuplicateIsAcceptedWithoutSecondEvent(t *testing.T) {
	f := newHTTPHandshakeAtomicFixture(t, nil)
	ack := f.ack(t, "http-atomic-agent-exact")
	f.postAck(t, ack, fiber.StatusAccepted)
	f.postAck(t, ack, fiber.StatusAccepted)
	events, err := f.base.ListSessionEvents(context.Background(), "http-atomic-session")
	if err != nil || len(events) != 1 {
		t.Fatalf("exact duplicate events=%d err=%v", len(events), err)
	}
}

func TestLegacyHandshakeAckIsIdempotentAcrossWebSocketAndHTTP(t *testing.T) {
	f := newHTTPHandshakeAtomicFixture(t, nil)
	ctx := context.Background()
	if _, err := f.base.UpdateSession(ctx, "http-atomic-session", func(sess *sessionState) error {
		sess.ConversationID = ""
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	const connID = "http-atomic-ws-connection"
	if _, _, err := f.base.ClaimAgentOwnership(ctx, "http-atomic-device", "http-atomic-owner", f.h.nodeID, connID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := f.base.SetDeviceOnline(ctx, "http-atomic-device", f.h.nodeID, connID, time.Now(), time.Minute); err != nil {
		t.Fatal(err)
	}
	connCtx, cancelConn := context.WithCancel(ctx)
	defer cancelConn()
	conn := &agentConn{
		deviceID:         "http-atomic-device",
		ownerUID:         "http-atomic-owner",
		connID:           connID,
		ctx:              connCtx,
		cancel:           cancelConn,
		enforceOwnership: true,
	}
	conn.ready.Store(true)
	f.h.mu.Lock()
	f.h.agents[conn.deviceID] = conn
	f.h.agentConnCountByOwner[conn.ownerUID]++
	f.h.mu.Unlock()

	ack := f.ack(t, "http-atomic-cross-path-agent")
	ack["type"] = "session.handshake.ack"
	ack["session_id"] = "http-atomic-session"
	f.h.handleAgentFrame(connCtx, conn.deviceID, agentFrameJSON(t, ack), conn)
	state, found, err := f.base.GetSession(ctx, "http-atomic-session")
	if err != nil || !found || state.Status != "agent_acknowledged" || state.ConversationID != defaultConversationIDForSession(state.SessionID) {
		t.Fatalf("websocket ACK did not persist the canonical legacy conversation: state=%+v found=%v err=%v", state, found, err)
	}

	f.postAck(t, ack, fiber.StatusAccepted)
	events, err := f.base.ListSessionEvents(ctx, "http-atomic-session")
	if err != nil || len(events) != 1 {
		t.Fatalf("cross-path exact retry events=%d err=%v", len(events), err)
	}
}

func TestHTTPHandshakeConflictingDuplicateIsRejected(t *testing.T) {
	f := newHTTPHandshakeAtomicFixture(t, nil)
	f.postAck(t, f.ack(t, "http-atomic-agent-original"), fiber.StatusAccepted)
	before, found, err := f.base.GetSession(context.Background(), "http-atomic-session")
	if err != nil || !found {
		t.Fatalf("first HTTP ACK state: found=%v err=%v", found, err)
	}
	beforeEvents, err := f.base.ListSessionEvents(context.Background(), "http-atomic-session")
	if err != nil || len(beforeEvents) != 1 {
		t.Fatalf("first HTTP ACK events=%d err=%v", len(beforeEvents), err)
	}

	resp := f.postAck(t, f.ack(t, "http-atomic-agent-conflict"), fiber.StatusConflict)
	if resp["error"] != "handshake_ack_conflict" {
		t.Fatalf("unexpected conflicting ACK response: %v", resp)
	}
	after, found, err := f.base.GetSession(context.Background(), "http-atomic-session")
	if err != nil || !found {
		t.Fatalf("duplicate HTTP ACK state: found=%v err=%v", found, err)
	}
	afterEvents, err := f.base.ListSessionEvents(context.Background(), "http-atomic-session")
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != before.Status || after.AgentEphemeralPublicKey != before.AgentEphemeralPublicKey ||
		after.AgentIdentitySignature != before.AgentIdentitySignature || after.TranscriptHash != before.TranscriptHash ||
		after.Version != before.Version || after.HandshakeAckEventID != before.HandshakeAckEventID {
		t.Fatalf("conflicting HTTP duplicate changed state: before=%+v after=%+v", before, after)
	}
	if len(afterEvents) != 1 || afterEvents[0].ID != beforeEvents[0].ID ||
		!bytes.Equal(afterEvents[0].Data, beforeEvents[0].Data) {
		t.Fatalf("conflicting HTTP duplicate changed events: before=%+v after=%+v", beforeEvents, afterEvents)
	}
}
