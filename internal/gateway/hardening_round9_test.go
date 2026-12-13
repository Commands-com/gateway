package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/config"
)

type failAgentEventAppendStore struct {
	StateStore
}

type lifecycleEventAppendStore struct {
	StateStore
	failAll  atomic.Bool
	failNext atomic.Int32
}

type failingSessionReadStore struct {
	StateStore
	fail atomic.Bool
}

func (s *failingSessionReadStore) GetSession(ctx context.Context, sessionID string) (*sessionState, bool, error) {
	if s.fail.Load() {
		return nil, false, errors.New("session read unavailable")
	}
	return s.StateStore.GetSession(ctx, sessionID)
}

func (s *lifecycleEventAppendStore) AppendSessionEvent(ctx context.Context, sessionID string, payload []byte, maxBacklog int) (sessionEvent, error) {
	if s.failAll.Load() {
		return sessionEvent{}, errors.New("lifecycle event append unavailable")
	}
	for {
		remaining := s.failNext.Load()
		if remaining <= 0 {
			break
		}
		if s.failNext.CompareAndSwap(remaining, remaining-1) {
			return sessionEvent{}, errors.New("transient lifecycle event append unavailable")
		}
	}
	return s.StateStore.AppendSessionEvent(ctx, sessionID, payload, maxBacklog)
}

func (s *lifecycleEventAppendStore) AppendLifecycleSessionEvent(ctx context.Context, sessionID string, payload []byte, maxBacklog int, attemptToken string) (sessionEvent, error) {
	if s.failAll.Load() {
		return sessionEvent{}, errors.New("lifecycle event append unavailable")
	}
	for {
		remaining := s.failNext.Load()
		if remaining <= 0 {
			break
		}
		if s.failNext.CompareAndSwap(remaining, remaining-1) {
			return sessionEvent{}, errors.New("transient lifecycle event append unavailable")
		}
	}
	return s.StateStore.AppendLifecycleSessionEvent(ctx, sessionID, payload, maxBacklog, attemptToken)
}

func (s *lifecycleEventAppendStore) UpdateSessionAndAppendLifecycleEvent(
	ctx context.Context,
	sessionID, deviceID, expectedOwnerUID, expectedIdentityKey string,
	payload []byte,
	maxBacklog int,
	mutate SessionMutator,
) (*sessionState, sessionEvent, error) {
	if s.failAll.Load() {
		return nil, sessionEvent{}, errors.New("lifecycle event append unavailable")
	}
	return s.StateStore.UpdateSessionAndAppendLifecycleEvent(ctx, sessionID, deviceID, expectedOwnerUID, expectedIdentityKey, payload, maxBacklog, mutate)
}

func (s *failAgentEventAppendStore) AppendSessionEventAndAdvanceAgentSeq(
	ctx context.Context,
	sessionID, deviceID, handshakeID string,
	seq int,
	payload []byte,
	maxBacklog int,
	updatedAt int64,
) (sessionEvent, *sessionState, error) {
	return sessionEvent{}, nil, errors.New("agent event append unavailable")
}

// The device has already forgotten this session, so it cannot encrypt the
// recovery error. The gateway may relay this one exact plaintext shape only
// after proving the live device/session/handshake binding.
func TestPlaintextHandshakeNotEstablishedHasOneNarrowRelayException(t *testing.T) {
	var logOutput bytes.Buffer
	previousLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logOutput, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })

	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sess-prekey-1", "hs_prekey_1", "owner1", "owner@example.com")

	ctx := context.Background()
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-prekey"}
	countEvents := func() int { return len(h.replayEvents(ctx, "sess-prekey-1", "")) }
	base := countEvents()
	logOutput.Reset()

	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type":         "session.error",
		"session_id":   "sess-prekey-1",
		"handshake_id": "hs_prekey_1",
		"message_id":   "msg-prekey-1",
		"error":        "handshake_not_established",
		"rehandshake":  true,
	}), conn)
	if got := countEvents(); got != base+1 {
		t.Fatalf("exact pre-key recovery error must relay, events=%d base=%d", got, base)
	}
	if logs := logOutput.String(); !strings.Contains(logs, "plaintext lifecycle recovery accepted") || strings.Contains(logs, "encryption violation") {
		t.Fatalf("accepted lifecycle recovery must log at debug without an encryption warning, logs=%q", logs)
	}
	events := h.replayEvents(ctx, "sess-prekey-1", "")
	var relayed map[string]any
	if err := json.Unmarshal(events[len(events)-1].Data, &relayed); err != nil {
		t.Fatal(err)
	}
	if relayed["error"] != "handshake_not_established" || relayed["conversation_id"] == "" {
		t.Fatalf("expected correlated recovery error with gateway-stamped conversation, got %v", relayed)
	}

	rejected := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"missing handshake", func(f map[string]any) { delete(f, "handshake_id") }},
		{"wrong handshake", func(f map[string]any) { f["handshake_id"] = "hs_wrong_1" }},
		{"missing message", func(f map[string]any) { delete(f, "message_id") }},
		{"different error", func(f map[string]any) { f["error"] = "conversation_forbidden" }},
		{"false rehandshake", func(f map[string]any) { f["rehandshake"] = false }},
		{"arbitrary plaintext field", func(f map[string]any) { f["message"] = "plaintext bypass" }},
		{"crypto-shaped plaintext", func(f map[string]any) { f["aad"] = "attacker-controlled" }},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			logOutput.Reset()
			frame := map[string]any{
				"type":         "session.error",
				"session_id":   "sess-prekey-1",
				"handshake_id": "hs_prekey_1",
				"message_id":   "msg-prekey-rejected",
				"error":        "handshake_not_established",
				"rehandshake":  true,
			}
			tc.mutate(frame)
			before := countEvents()
			h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, frame), conn)
			if got := countEvents(); got != before {
				t.Fatalf("%s must not relay, events=%d before=%d", tc.name, got, before)
			}
			if tc.name == "arbitrary plaintext field" && !strings.Contains(logOutput.String(), "encryption violation") {
				t.Fatalf("malformed plaintext recovery must warn before it is dropped, logs=%q", logOutput.String())
			}
		})
	}

	before := countEvents()
	h.handleAgentFrame(ctx, "different-device", agentFrameJSON(t, map[string]any{
		"type":         "session.error",
		"session_id":   "sess-prekey-1",
		"handshake_id": "hs_prekey_1",
		"message_id":   "msg-prekey-owner",
		"error":        "handshake_not_established",
		"rehandshake":  true,
	}), &agentConn{deviceID: "different-device", ownerUID: "owner1", connID: "conn-wrong-device"})
	if got := countEvents(); got != before {
		t.Fatalf("wrong device must not relay a bound recovery error, events=%d before=%d", got, before)
	}
}

func TestLifecycleCancellationFramesRequireCurrentHandshakeBinding(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sess-lifecycle-1", "hs_lifecycle_1", "owner1", "owner@example.com")

	ctx := context.Background()
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-lifecycle"}
	countEvents := func() int { return len(h.replayEvents(ctx, "sess-lifecycle-1", "")) }

	for _, frame := range []map[string]any{
		{"type": "session.cancelled", "session_id": "sess-lifecycle-1", "reason": "idle_timeout"},
		{"type": "session.cancelled", "session_id": "sess-lifecycle-1", "handshake_id": "hs_wrong_1", "reason": "idle_timeout"},
	} {
		before := countEvents()
		h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, frame), conn)
		if got := countEvents(); got != before {
			t.Fatalf("missing/wrong handshake cancellation must not relay, frame=%v", frame)
		}
	}

	before := countEvents()
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type":         "session.cancelled",
		"session_id":   "sess-lifecycle-1",
		"handshake_id": "hs_lifecycle_1",
		"reason":       "idle_timeout",
	}), conn)
	if got := countEvents(); got != before+1 {
		t.Fatalf("first cancellation must append and relay under the current binding, events=%d before=%d", got, before)
	}
	before = countEvents()
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type":         "session.cancelled",
		"session_id":   "sess-lifecycle-1",
		"handshake_id": "hs_lifecycle_1",
		"reason":       "sequence_exhausted",
	}), conn)
	if got := countEvents(); got != before {
		t.Fatalf("duplicate cancellation must reuse the durable terminal event, events=%d before=%d", got, before)
	}

	state, found, err := h.store.GetSession(ctx, "sess-lifecycle-1")
	if err != nil || !found || state.Status != sessionStatusCancelled || state.CancelEventID == "" || state.CancelConfirmedAt <= 0 {
		t.Fatalf("device lifecycle cancellation must terminalize the gateway record, state=%+v found=%v err=%v", state, found, err)
	}
}

func TestExplicitCancelConfirmationRequiresCurrentHandshakeBinding(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sess-explicit-1", "hs_explicit_1", "owner1", "owner@example.com")
	mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sess-explicit-1/cancel", map[string]any{
		"reason": "new_conversation",
	}, "owner1", "owner@example.com", fiber.StatusAccepted)

	ctx := context.Background()
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-explicit"}
	countEvents := func() int { return len(h.replayEvents(ctx, "sess-explicit-1", "")) }
	base := countEvents()

	for _, frame := range []map[string]any{
		{"type": "session.cancelled", "session_id": "sess-explicit-1", "reason": "cancelled"},
		{"type": "session.cancelled", "session_id": "sess-explicit-1", "handshake_id": "hs_wrong_1", "reason": "cancelled"},
	} {
		h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, frame), conn)
	}
	if got := countEvents(); got != base {
		t.Fatalf("wrong/missing explicit-cancel confirmation must not relay, events=%d base=%d", got, base)
	}

	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type":         "session.cancelled",
		"session_id":   "sess-explicit-1",
		"handshake_id": "hs_explicit_1",
		"reason":       "cancelled",
	}), conn)
	if got := countEvents(); got != base+1 {
		t.Fatalf("current explicit-cancel confirmation must relay, events=%d base=%d", got, base)
	}
}

func TestAgentInboundAdmissionFailureFencesOnlyExactConnection(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	// A zero-scope limiter deterministically refuses the next authenticated
	// agent transport frame without relying on a wall-clock window.
	h.agentInboundRate = newAgentInboundLimiter(0)

	ctx, cancel := context.WithCancel(context.Background())
	conn := &agentConn{deviceID: "fenced-device", ownerUID: "owner1", connID: "fenced-conn", cancel: cancel}
	h.mu.Lock()
	h.agents[conn.deviceID] = conn
	h.agentConnCountByOwner[conn.ownerUID] = 1
	h.mu.Unlock()
	h.handleAgentFrame(context.Background(), conn.deviceID, []byte(`{"type":"heartbeat"}`), conn)

	select {
	case <-ctx.Done():
	default:
		t.Fatal("rate-limited authenticated agent connection was not cancelled")
	}
	h.mu.RLock()
	_, installed := h.agents[conn.deviceID]
	h.mu.RUnlock()
	if installed {
		t.Fatal("rate-limited authenticated agent connection remained routable")
	}

	// A stale reader may only fence itself. It must never evict the replacement
	// generation or cause normal teardown to mark that replacement offline.
	replacement := &agentConn{deviceID: conn.deviceID, ownerUID: conn.ownerUID, connID: "replacement-conn"}
	staleCtx, staleCancel := context.WithCancel(context.Background())
	stale := &agentConn{deviceID: conn.deviceID, ownerUID: conn.ownerUID, connID: "stale-conn", cancel: staleCancel}
	h.mu.Lock()
	h.agents[conn.deviceID] = replacement
	h.agentConnCountByOwner[conn.ownerUID] = 1
	h.mu.Unlock()
	h.handleAgentFrame(context.Background(), conn.deviceID, []byte(`{"type":"heartbeat"}`), stale)
	select {
	case <-staleCtx.Done():
	default:
		t.Fatal("stale rate-limited connection was not cancelled")
	}
	h.mu.RLock()
	current := h.agents[conn.deviceID]
	h.mu.RUnlock()
	if current != replacement {
		t.Fatal("stale connection fencing evicted the replacement generation")
	}
}

func TestUndurableAgentSequenceFencesConnectionInsteadOfHidingGap(t *testing.T) {
	for _, tc := range []struct {
		name      string
		seq       int
		failStore bool
	}{
		{name: "store failure on next sequence", seq: 1, failStore: true},
		{name: "unexpected sequence gap", seq: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := NewInMemoryStateStore()
			h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: base})
			t.Cleanup(h.Close)
			app := newGatewayTestApp(h)
			const sessionID = "sess-agent-durable"
			const handshakeID = "hs_agent_durable"
			establishAcknowledgedSession(t, h, app, sessionID, handshakeID, "owner1", "owner@example.com")
			if tc.failStore {
				h.store = &failAgentEventAppendStore{StateStore: base}
			}

			connCtx, cancel := context.WithCancel(context.Background())
			conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-agent-durable", cancel: cancel}
			h.mu.Lock()
			h.agents[conn.deviceID] = conn
			h.agentConnCountByOwner[conn.ownerUID] = 1
			h.mu.Unlock()

			h.handleAgentFrame(context.Background(), conn.deviceID, agentFrameJSON(t, map[string]any{
				"type":         "session.result",
				"session_id":   sessionID,
				"handshake_id": handshakeID,
				"message_id":   "msg-agent-durable",
				"encrypted":    true,
				"ciphertext":   "abc",
				"nonce":        "def",
				"tag":          "ghi",
				"seq":          tc.seq,
			}), conn)

			select {
			case <-connCtx.Done():
			default:
				t.Fatal("connection continued after a consumed sequence was not durably admitted")
			}
			h.mu.RLock()
			_, installed := h.agents[conn.deviceID]
			h.mu.RUnlock()
			if installed {
				t.Fatal("undurable sequence left the connection routable for the next frame")
			}
			state, found, err := base.GetSession(context.Background(), sessionID)
			if err != nil || !found || state.SeqAgentToClient != 0 {
				t.Fatalf("failed append advanced durable sequence: state=%+v found=%v err=%v", state, found, err)
			}
		})
	}
}

func TestLateAgentResultAfterCancelDoesNotFenceSharedDeviceConnection(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	const sessionID = "sess-late-after-cancel"
	const handshakeID = "hs_late_after_cancel"
	establishAcknowledgedSession(t, h, app, sessionID, handshakeID, "owner1", "owner@example.com")
	mustDoJSON(t, app, "POST", "/gateway/v1/sessions/"+sessionID+"/cancel", map[string]any{
		"reason": "collaborator_cancelled",
	}, "owner1", "owner@example.com", fiber.StatusAccepted)

	connCtx, cancel := context.WithCancel(context.Background())
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-shared-after-cancel", cancel: cancel}
	h.mu.Lock()
	h.agents[conn.deviceID] = conn
	h.agentConnCountByOwner[conn.ownerUID] = 1
	h.mu.Unlock()
	h.handleAgentFrame(context.Background(), conn.deviceID, agentFrameJSON(t, map[string]any{
		"type":         "session.result",
		"session_id":   sessionID,
		"handshake_id": handshakeID,
		"message_id":   "msg-late-after-cancel",
		"encrypted":    true,
		"ciphertext":   "abc",
		"nonce":        "def",
		"tag":          "ghi",
		"seq":          1,
	}), conn)

	select {
	case <-connCtx.Done():
		t.Fatal("late result for a cancelled session closed the shared device connection")
	default:
	}
	h.mu.RLock()
	current := h.agents[conn.deviceID]
	h.mu.RUnlock()
	if current != conn {
		t.Fatal("late result for a cancelled session removed the shared device connection")
	}
}

func TestConversationIDValidationMatchesDeviceStoreContract(t *testing.T) {
	valid := []string{
		"conv_a",
		"conv_a0._-z",
		"conv_index.json",
		"conv_a.corrupt-x",
		"conv_" + strings.Repeat("z", 123),
	}
	for _, value := range valid {
		if got, err := validateConversationID(value); err != nil || got != value {
			t.Errorf("valid device conversation id %q rejected: got=%q err=%v", value, got, err)
		}
	}

	invalid := []string{
		"conv_",
		"conv_..",
		"conv_a..b",
		"conv_a.corrupt-1",
		"conv_a.corrupt-000",
		"conv_a.CORRUPT-1",
		"conv_UPPER",
		"conv_a:stream",
		"conv_trailing.",
		"conv_.a",
		"conv_.corrupt-x",
		"conv_" + strings.Repeat("z", 124),
		"index.json",
		".writer.lock",
		".lock-recovery",
		".quarantine-audit-0123456789abcdef01234567.json",
	}
	for _, value := range invalid {
		if _, err := validateConversationID(value); err == nil {
			t.Errorf("device-rejected conversation id %q accepted by gateway", value)
		}
	}

	// The deterministic fallback must hash a legal session id whose direct
	// `conv_` form would violate the device's traversal guard.
	fallback := defaultConversationIDForSession("sess..with-dots")
	if fallback == "conv_sess..with-dots" {
		t.Fatal("default conversation id preserved a device-rejected traversal shape")
	}
	if _, err := validateConversationID(fallback); err != nil {
		t.Fatalf("hashed default conversation id is not device-valid: %q: %v", fallback, err)
	}
}

func TestEncryptedMessageRequiresClientBoundMessageIDBeforeAdmission(t *testing.T) {
	h := newFollowupHandler(func(cfg *config.Config) {
		cfg.SessionFramesPerSecond = 1
		cfg.AttachmentFramesPerSecond = 1
		cfg.AttachmentDailyByteLimit = 1 << 20
	})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sess-missing-message", "hs_missing_message", "owner1", "owner@example.com")
	ctx := context.Background()

	payload := encryptedMessage("placeholder", 1, nil)
	delete(payload, "message_id")
	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sess-missing-message/messages",
		payload, "owner1", "owner@example.com", fiber.StatusBadRequest,
		map[string]string{"X-Idempotency-Key": "missing-message-idempotency"})
	if resp["error"] != "invalid message_id" {
		t.Fatalf("missing encrypted message id returned %v", resp)
	}
	state, found, err := h.store.GetSession(ctx, "sess-missing-message")
	if err != nil || !found || state.SeqClientToAgent != 0 {
		t.Fatalf("missing message id mutated sequence: state=%+v found=%v err=%v", state, found, err)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != 0 {
		t.Fatalf("missing message id consumed message usage: %d", got)
	}
	if got := h.usage.readCurrentAttachmentBytes(ctx, "owner1"); got != 0 {
		t.Fatalf("missing message id consumed byte usage: %d", got)
	}

	// The same seq and idempotency key must remain usable. This also proves the
	// rejection happened before the one-frame-per-second limiter was consumed.
	valid := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sess-missing-message/messages",
		encryptedMessage("msg-now-bound", 1, nil), "owner1", "owner@example.com", fiber.StatusAccepted,
		map[string]string{"X-Idempotency-Key": "missing-message-idempotency"})
	if valid["status"] != "forwarded_to_agent" {
		t.Fatalf("valid retry was not admitted after missing-id rejection: %v", valid)
	}
}

func TestPlaintextLifecycleEventRetriesWithoutFencingSharedConnection(t *testing.T) {
	shortenCancelRetries(t)
	store := &lifecycleEventAppendStore{StateStore: NewInMemoryStateStore()}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sess-lifecycle-retry", "hs_lifecycle_retry", "owner1", "owner@example.com")

	store.failNext.Store(1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-lifecycle-retry", cancel: cancel}
	h.mu.Lock()
	h.agents[conn.deviceID] = conn
	h.mu.Unlock()
	before := len(h.replayEvents(ctx, "sess-lifecycle-retry", ""))
	h.handleAgentFrame(ctx, conn.deviceID, agentFrameJSON(t, map[string]any{
		"type":         "session.error",
		"session_id":   "sess-lifecycle-retry",
		"handshake_id": "hs_lifecycle_retry",
		"message_id":   "msg-lifecycle-retry",
		"error":        "handshake_not_established",
		"rehandshake":  true,
	}), conn)

	if got := len(h.replayEvents(ctx, "sess-lifecycle-retry", "")); got != before+1 {
		t.Fatalf("transient lifecycle append was not recovered: events=%d before=%d", got, before)
	}
	state, found, err := h.store.GetSession(ctx, "sess-lifecycle-retry")
	if err != nil || !found || state.Status != "agent_acknowledged" {
		t.Fatalf("recovered lifecycle append retired healthy session: state=%+v found=%v err=%v", state, found, err)
	}
	select {
	case <-ctx.Done():
		t.Fatal("transient plaintext lifecycle append fenced the shared device connection")
	default:
	}
}

func TestPersistentPlaintextLifecycleAppendRetiresOnlySession(t *testing.T) {
	shortenCancelRetries(t)
	store := &lifecycleEventAppendStore{StateStore: NewInMemoryStateStore()}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sess-lifecycle-fail", "hs_lifecycle_fail", "owner1", "owner@example.com")

	var relayed []map[string]any
	h.agentWriteFn = func(_ *agentConn, frame map[string]any) error {
		relayed = append(relayed, frame)
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-lifecycle-fail", cancel: cancel}
	h.mu.Lock()
	h.agents[conn.deviceID] = conn
	h.mu.Unlock()
	store.failAll.Store(true)
	h.handleAgentFrame(ctx, conn.deviceID, agentFrameJSON(t, map[string]any{
		"type":         "session.error",
		"session_id":   "sess-lifecycle-fail",
		"handshake_id": "hs_lifecycle_fail",
		"message_id":   "msg-lifecycle-fail",
		"error":        "handshake_not_established",
		"rehandshake":  true,
	}), conn)

	state, found, err := h.store.GetSession(ctx, "sess-lifecycle-fail")
	if err != nil || !found || state.Status != sessionStatusCancelled {
		t.Fatalf("undurable lifecycle signal did not retire exact session: state=%+v found=%v err=%v", state, found, err)
	}
	if len(relayed) == 0 || relayed[len(relayed)-1]["type"] != "session.cancel" {
		t.Fatalf("device did not receive canonical lifecycle retirement: %v", relayed)
	}
	select {
	case <-ctx.Done():
		t.Fatal("undurable plaintext lifecycle signal closed the shared device connection")
	default:
	}
}

func TestHTTPHandshakeAckAtomicFailureReturnsUnavailableWithoutPartialState(t *testing.T) {
	shortenCancelRetries(t)
	store := &lifecycleEventAppendStore{StateStore: NewInMemoryStateStore()}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)

	identityKey, identityPriv := testEd25519Identity("owner:http-lifecycle")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(identityKey), "owner1", "owner@example.com", fiber.StatusNoContent)
	var relayed []map[string]any
	h.mu.Lock()
	h.agents["devowner1"] = &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-http-lifecycle"}
	h.mu.Unlock()
	h.agentWriteFn = func(_ *agentConn, frame map[string]any) error {
		relayed = append(relayed, frame)
		return nil
	}

	const sessionID = "sess-http-lifecycle"
	const handshakeID = "hs_http_lifecycle"
	clientEphemeral := testX25519Public("client-ephemeral:" + sessionID)
	clientNonce := testNonce("client-nonce:" + sessionID)
	mustDoJSON(t, app, "POST", "/gateway/v1/sessions/"+sessionID+"/handshake/client-init", map[string]any{
		"device_id":                   "devowner1",
		"client_ephemeral_public_key": clientEphemeral,
		"client_session_nonce":        clientNonce,
		"handshake_id":                handshakeID,
	}, "owner1", "owner@example.com", fiber.StatusAccepted)

	ack := testSignedHandshakeAck(t, sessionID, handshakeID, clientEphemeral, clientNonce, identityPriv)
	ack["device_id"] = "devowner1"
	ack["handshake_id"] = handshakeID
	store.failAll.Store(true)
	resp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/"+sessionID+"/handshake/agent-ack", ack, "owner1", "owner@example.com", fiber.StatusServiceUnavailable)
	if resp["error"] != "handshake_ack_not_durable" {
		t.Fatalf("undurable handshake ACK returned %v", resp)
	}
	state, found, err := h.store.GetSession(context.Background(), sessionID)
	if err != nil || !found || state.Status != "pending_agent_ack" || state.HandshakeAckEventID != "" {
		t.Fatalf("failed atomic HTTP ACK partially changed the record: state=%+v found=%v err=%v", state, found, err)
	}
	for _, frame := range relayed {
		if frame["type"] == "session.cancel" {
			t.Fatalf("failed atomic HTTP ACK unnecessarily cancelled a retryable handshake: %v", relayed)
		}
	}
}

func TestLifecycleRetirementRelayFailureUsesCanonicalCleanupLifecycle(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	ctx := context.Background()
	const sessionID = "sess-lifecycle-offline"
	if _, err := h.store.CreateSession(ctx, &sessionState{
		SessionID: sessionID,
		DeviceID:  "dev-lifecycle-offline",
		Status:    "agent_acknowledged",
		Version:   1,
	}); err != nil {
		t.Fatal(err)
	}
	h.frameRate.allow(sessionID+"|"+frameClassAll, 10, time.Now())
	h.frameRate.allow(sessionID+"|"+frameClassAttachment, 10, time.Now())
	h.agentWriteFn = func(_ *agentConn, _ map[string]any) error {
		return errors.New("device write failed")
	}

	h.retireSessionAfterLifecycleEventFailure(sessionID, &agentConn{deviceID: "dev-lifecycle-offline"}, false)
	state, found, err := h.store.GetSession(ctx, sessionID)
	if err != nil || !found || state.Status != sessionStatusCancelled {
		t.Fatalf("lifecycle retirement was not durable: state=%+v found=%v err=%v", state, found, err)
	}
	if got := h.frameRate.len(); got != 0 {
		t.Fatalf("lifecycle retirement retained per-session rate state: %d", got)
	}
	h.cancelScheduleMu.Lock()
	scheduled := h.cancelScheduleBySession[sessionID]
	h.cancelScheduleMu.Unlock()
	if scheduled == nil || !scheduled.delete {
		t.Fatalf("failed terminal relay did not schedule deduplicated cleanup: %+v", scheduled)
	}
}

func TestHTTPHandshakeAckUsesDeviceSafeConversationFallback(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	identityKey, identityPriv := testEd25519Identity("owner:http-conversation-fallback")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(identityKey), "owner1", "owner@example.com", fiber.StatusNoContent)

	for _, sessionID := range []string{
		"sess..reserved-shape",
		"sess" + strings.Repeat("x", 124),
	} {
		t.Run(sessionID[:8], func(t *testing.T) {
			handshakeID := "hs_" + defaultConversationIDForSession(sessionID)[5:21]
			clientEphemeral := testX25519Public("client-ephemeral:" + sessionID)
			clientNonce := testNonce("client-nonce:" + sessionID)
			if _, err := h.store.CreateSession(context.Background(), &sessionState{
				SessionID:                sessionID,
				HandshakeID:              handshakeID,
				DeviceID:                 "devowner1",
				OwnerUID:                 "owner1",
				RequesterUID:             "owner1",
				RequesterEmail:           "owner@example.com",
				Status:                   "pending_agent_ack",
				ClientEphemeralPublicKey: clientEphemeral,
				ClientSessionNonce:       clientNonce,
				CreatedAt:                time.Now().Unix(),
				UpdatedAt:                time.Now().Unix(),
			}); err != nil {
				t.Fatal(err)
			}
			ack := testSignedHandshakeAck(t, sessionID, handshakeID, clientEphemeral, clientNonce, identityPriv)
			ack["device_id"] = "devowner1"
			ack["handshake_id"] = handshakeID
			resp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/"+sessionID+"/handshake/agent-ack", ack, "owner1", "owner@example.com", fiber.StatusAccepted)
			conversationID, _ := resp["conversation_id"].(string)
			if conversationID != defaultConversationIDForSession(sessionID) {
				t.Fatalf("HTTP ACK fallback mismatch: got=%q want=%q", conversationID, defaultConversationIDForSession(sessionID))
			}
			if _, err := validateConversationID(conversationID); err != nil {
				t.Fatalf("HTTP ACK emitted device-invalid conversation id %q: %v", conversationID, err)
			}
		})
	}
}

func TestPlaintextLifecycleBindingReadFailureDoesNotFenceSharedConnection(t *testing.T) {
	store := &failingSessionReadStore{StateStore: NewInMemoryStateStore()}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sess-lifecycle-read", "hs_lifecycle_read", "owner1", "owner@example.com")

	connCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-lifecycle-read", cancel: cancel}
	h.mu.Lock()
	h.agents[conn.deviceID] = conn
	h.mu.Unlock()
	store.fail.Store(true)
	h.handleAgentFrame(context.Background(), conn.deviceID, agentFrameJSON(t, map[string]any{
		"type":         "session.cancelled",
		"session_id":   "sess-lifecycle-read",
		"handshake_id": "hs_lifecycle_read",
		"reason":       "idle_timeout",
	}), conn)

	select {
	case <-connCtx.Done():
		t.Fatal("plaintext lifecycle read failure fenced the shared device connection")
	default:
	}
	h.mu.RLock()
	current := h.agents[conn.deviceID]
	h.mu.RUnlock()
	if current != conn {
		t.Fatal("plaintext lifecycle read failure removed the shared device connection")
	}
}
