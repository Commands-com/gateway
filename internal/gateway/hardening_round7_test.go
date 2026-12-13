package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/config"
)

// Spec 57 review hardening round 7 regressions.

type deviceLookupFailStore struct {
	StateStore
	err error
}

func (s *deviceLookupFailStore) GetDevice(context.Context, string) (deviceRecord, bool, error) {
	return deviceRecord{}, false, s.err
}

type agentOwnerLookupFailStore struct {
	StateStore
	err error
}

func (s *agentOwnerLookupFailStore) GetAgentOwner(context.Context, string) (string, string, bool, error) {
	return "", "", false, s.err
}

type agentRenewFailStore struct {
	StateStore
	err error
}

func (s *agentRenewFailStore) RenewAgentOwnership(context.Context, string, string, string, time.Duration) (bool, error) {
	return false, s.err
}

func (s *agentRenewFailStore) RenewAgentConnectionFenced(context.Context, string, string, string, string, string, time.Time, time.Duration, time.Duration) error {
	return s.err
}

func (s *agentRenewFailStore) CheckAgentOwnership(context.Context, string, string, string, string) (bool, error) {
	return true, nil
}

type cancelCleanupObserveStore struct {
	StateStore
	readAttempt   chan struct{}
	deleteAttempt chan struct{}
}

func (s *cancelCleanupObserveStore) GetSession(ctx context.Context, sessionID string) (*sessionState, bool, error) {
	state, found, err := s.StateStore.GetSession(ctx, sessionID)
	select {
	case s.readAttempt <- struct{}{}:
	default:
	}
	return state, found, err
}

func (s *cancelCleanupObserveStore) DeleteSessionIfUnchanged(ctx context.Context, sessionID, expectedStatus string, expectedVersion, expectedUpdatedAt int64) (bool, error) {
	select {
	case s.deleteAttempt <- struct{}{}:
	default:
	}
	return s.StateStore.DeleteSessionIfUnchanged(ctx, sessionID, expectedStatus, expectedVersion, expectedUpdatedAt)
}

func TestLiteralUnknownAuthenticatedUIDIsBilledAndLimited(t *testing.T) {
	h := newFollowupHandler(func(cfg *config.Config) {
		cfg.FreeDailyMessageLimit = 1
		cfg.EnforceUsageEntitlements = true
	})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	ctx := context.Background()
	if err := h.store.SaveDevice(ctx, deviceRecord{DeviceID: "unknown-owner-device", OwnerUID: "unknown"}); err != nil {
		t.Fatal(err)
	}
	if err := h.store.SaveSession(ctx, &sessionState{
		SessionID: "unknown-owner-session", HandshakeID: "unknown-owner-handshake",
		DeviceID: "unknown-owner-device", OwnerUID: "unknown", RequesterUID: "unknown",
		ConversationID: "conv_unknown_owner", Status: "agent_acknowledged", Version: 1,
	}); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.agents["unknown-owner-device"] = &agentConn{deviceID: "unknown-owner-device", ownerUID: "unknown", connID: "synthetic"}
	h.mu.Unlock()
	h.agentWriteFn = func(*agentConn, map[string]any) error { return nil }

	mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/unknown-owner-session/messages",
		encryptedMessage("unknown-msg-1", 1, nil), "unknown", "unknown@example.com", fiber.StatusAccepted,
		map[string]string{"X-Idempotency-Key": "unknown-idem-1"})
	if got := h.usage.readCurrentMessageUsage(ctx, "unknown").MessagesToday; got != 1 {
		t.Fatalf("literal authenticated UID must be billed, got %d", got)
	}
	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/unknown-owner-session/messages",
		encryptedMessage("unknown-msg-2", 2, nil), "unknown", "unknown@example.com", fiber.StatusPaymentRequired,
		map[string]string{"X-Idempotency-Key": "unknown-idem-2"})
	if resp["error"] != "daily_message_limit_exceeded" {
		t.Fatalf("expected billed UID to hit limit, got %v", resp)
	}
}

func TestSessionMembershipIsRequesterScopedAndDeviceLookupFailsClosed(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	ctx := context.Background()
	const deviceID = "shared-device"
	if err := h.store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Unix()
	for _, uid := range []string{"grantee-a", "grantee-b"} {
		if err := h.store.SaveShareGrant(ctx, &shareGrant{
			GrantID: "grant-" + uid, DeviceID: deviceID, OwnerUID: "owner",
			GranteeUID: uid, GranteeEmail: uid + "@example.com", Status: "active",
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	state := &sessionState{
		SessionID: "private-session", HandshakeID: "private-handshake", DeviceID: deviceID,
		OwnerUID: "owner", RequesterUID: "grantee-a", ConversationID: "conv_private_session",
		ClientEphemeralPublicKey: testX25519Public("private-client-key"),
		ClientSessionNonce:       testNonce("private-client-nonce"),
		Status:                   "agent_acknowledged", Version: 1, UpdatedAt: now,
	}
	if err := h.store.SaveSession(ctx, state); err != nil {
		t.Fatal(err)
	}
	mustDoJSON(t, app, "POST", "/gateway/v1/sessions/private-session/handshake/client-init", map[string]any{
		"device_id": deviceID, "handshake_id": "private-handshake", "conversation_id": "conv_private_session",
		"client_ephemeral_public_key": state.ClientEphemeralPublicKey, "client_session_nonce": state.ClientSessionNonce,
	}, "grantee-b", "grantee-b@example.com", fiber.StatusForbidden)
	// The current owner remains an explicit override even though the session
	// was created by a grantee.
	mustDoJSON(t, app, "GET", "/gateway/v1/sessions/private-session/handshake/private-handshake", nil,
		"owner", "owner@example.com", fiber.StatusOK)

	mustDoJSON(t, app, "GET", "/gateway/v1/sessions/private-session/handshake/private-handshake", nil,
		"grantee-b", "grantee-b@example.com", fiber.StatusForbidden)
	mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/private-session/messages",
		encryptedMessage("cross-grantee", 1, nil), "grantee-b", "grantee-b@example.com", fiber.StatusForbidden,
		map[string]string{"X-Idempotency-Key": "cross-grantee-idem"})
	mustDoJSON(t, app, "POST", "/gateway/v1/sessions/private-session/cancel", map[string]any{},
		"grantee-b", "grantee-b@example.com", fiber.StatusForbidden)
	mustDoJSON(t, app, "GET", "/gateway/v1/sessions/private-session/events", nil,
		"grantee-b", "grantee-b@example.com", fiber.StatusForbidden)

	// A stale OwnerUID on the session must never authorize when the live
	// device record is unavailable.
	failing := &deviceLookupFailStore{StateStore: h.store, err: errors.New("device store unavailable")}
	h.store = failing
	mustDoJSON(t, app, "GET", "/gateway/v1/sessions/private-session/handshake/private-handshake", nil,
		"owner", "owner@example.com", fiber.StatusServiceUnavailable)
	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/private-session/messages",
		encryptedMessage("ownership-unavailable-message", 1, nil), "owner", "owner@example.com", fiber.StatusServiceUnavailable,
		map[string]string{"X-Idempotency-Key": "ownership-unavailable-idem"})
	if resp["error"] != "device_ownership_unavailable" {
		t.Fatalf("unexpected fail-closed message response: %v", resp)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner").MessagesToday; got != 0 {
		t.Fatalf("ownership lookup failure billed stale owner: messages=%d", got)
	}
}

func TestCreateSessionRequesterLimitIsAtomic(t *testing.T) {
	runForEachStore(t, "RequesterSessionLimit", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const contenders = 40
		const limit = 5
		var created atomic.Int32
		var limitErrors atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < contenders; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				ok, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
					SessionID: fmt.Sprintf("limit-session-%d", i), DeviceID: "limit-device",
					RequesterUID: "limit-requester", Status: "pending_agent_connection",
				}, limit)
				if ok {
					created.Add(1)
				} else if errors.Is(err, ErrSessionLimitExceeded) {
					limitErrors.Add(1)
				} else if err != nil {
					t.Errorf("create %d: %v", i, err)
				}
			}(i)
		}
		wg.Wait()
		if got := created.Load(); got != limit {
			t.Fatalf("atomic limit admitted %d, want %d (limit errors=%d)", got, limit, limitErrors.Load())
		}
	})
}

func TestAgentEventAppendAndSequenceAreAtomicAndIdempotent(t *testing.T) {
	runForEachStore(t, "AgentEventSeqAtomic", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const sessionID = "atomic-agent-event"
		if _, err := store.CreateSession(ctx, &sessionState{
			SessionID: sessionID, DeviceID: "atomic-device", HandshakeID: "atomic-handshake",
			Status: "agent_acknowledged", Version: 1,
		}); err != nil {
			t.Fatal(err)
		}
		firstPayload := []byte(`{"type":"session.result","seq":1}`)
		first, state, err := store.AppendSessionEventAndAdvanceAgentSeq(ctx, sessionID, "atomic-device", "atomic-handshake", 1, firstPayload, 10, 100)
		if err != nil || state == nil || state.SeqAgentToClient != 1 || first.ID == "" {
			t.Fatalf("first atomic append: event=%+v state=%+v err=%v", first, state, err)
		}
		retry, retryState, err := store.AppendSessionEventAndAdvanceAgentSeq(ctx, sessionID, "atomic-device", "atomic-handshake", 1, firstPayload, 10, 200)
		if err != nil || retry.ID != first.ID || string(retry.Data) != string(firstPayload) || retryState.SeqAgentToClient != 1 {
			t.Fatalf("idempotent retry mismatch: first=%+v retry=%+v state=%+v err=%v", first, retry, retryState, err)
		}
		if _, _, err := store.AppendSessionEventAndAdvanceAgentSeq(ctx, sessionID, "atomic-device", "atomic-handshake", 1, []byte(`{"changed":true}`), 10, 200); !errors.Is(err, errSeqConflict) {
			t.Fatalf("conflicting retry error=%v, want %v", err, errSeqConflict)
		}
		events, err := store.ListSessionEvents(ctx, sessionID)
		if err != nil || len(events) != 1 {
			t.Fatalf("expected one durable event, got %d err=%v", len(events), err)
		}
	})
}

func TestConditionalSessionDeleteCannotRaceEventAppend(t *testing.T) {
	runForEachStore(t, "ConditionalSessionDelete", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const sessionID = "conditional-delete"
		if _, err := store.CreateSession(ctx, &sessionState{
			SessionID: sessionID, DeviceID: "conditional-device", HandshakeID: "conditional-handshake",
			Status: "agent_acknowledged", Version: 1, UpdatedAt: 10,
		}); err != nil {
			t.Fatal(err)
		}
		stale, _, _ := store.GetSession(ctx, sessionID)
		if _, _, err := store.AppendSessionEventAndAdvanceAgentSeq(ctx, sessionID, "conditional-device", "conditional-handshake", 1, []byte(`{"seq":1}`), 10, 11); err != nil {
			t.Fatal(err)
		}
		deleted, err := store.DeleteSessionIfUnchanged(ctx, sessionID, stale.Status, stale.Version, stale.UpdatedAt)
		if err != nil || deleted {
			t.Fatalf("stale cleanup must lose to append: deleted=%v err=%v", deleted, err)
		}
		fresh, found, err := store.GetSession(ctx, sessionID)
		if err != nil || !found {
			t.Fatalf("refreshed session disappeared: found=%v err=%v", found, err)
		}
		deleted, err = store.DeleteSessionIfUnchanged(ctx, sessionID, fresh.Status, fresh.Version, fresh.UpdatedAt)
		if err != nil || !deleted {
			t.Fatalf("fresh cleanup must win: deleted=%v err=%v", deleted, err)
		}
		if _, found, _ := store.GetSession(ctx, sessionID); found {
			t.Fatal("record survived successful atomic cleanup")
		}
		if events, err := store.ListSessionEvents(ctx, sessionID); err != nil || len(events) != 0 {
			t.Fatalf("event backlog survived atomic cleanup: events=%d err=%v", len(events), err)
		}
		if _, _, err := store.AppendSessionEventAndAdvanceAgentSeq(ctx, sessionID, "conditional-device", "conditional-handshake", 2, []byte(`{"seq":2}`), 10, 12); !errors.Is(err, ErrSessionNotFound) {
			t.Fatalf("append after cleanup must lose without orphaning, got %v", err)
		}
		if _, err := store.AppendSessionEvent(ctx, sessionID, []byte(`{"type":"legacy-control"}`), 10); !errors.Is(err, ErrSessionNotFound) {
			t.Fatalf("generic append after cleanup must lose without orphaning, got %v", err)
		}
		if events, err := store.ListSessionEvents(ctx, sessionID); err != nil || len(events) != 0 {
			t.Fatalf("generic append recreated orphan backlog: events=%d err=%v", len(events), err)
		}
	})
}

func TestAgentOwnershipLookupFailsClosedForLocalWriteAndStaleInbound(t *testing.T) {
	base := NewInMemoryStateStore()
	ctx := context.Background()
	if err := base.SaveDevice(ctx, deviceRecord{DeviceID: "ownership-device", OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := base.CreateSession(ctx, &sessionState{
		SessionID: "ownership-session", DeviceID: "ownership-device", HandshakeID: "ownership-handshake",
		Status: "agent_acknowledged", Version: 1,
	}); err != nil {
		t.Fatal(err)
	}
	failing := &agentOwnerLookupFailStore{StateStore: base, err: errors.New("ownership unavailable")}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: failing})
	t.Cleanup(h.Close)
	conn := &agentConn{deviceID: "ownership-device", ownerUID: "owner", connID: "ownership-conn", enforceOwnership: true}
	conn.ready.Store(true)
	h.mu.Lock()
	h.agents["ownership-device"] = conn
	h.mu.Unlock()
	writes := atomic.Int32{}
	h.agentWriteFn = func(*agentConn, map[string]any) error { writes.Add(1); return nil }
	if err := h.sendToAgentForSession(ctx, "ownership-session", map[string]any{"type": "session.message"}); relayFailureCode(err) != relayCodeOwnerUnknown {
		t.Fatalf("owner lookup failure must refuse local write, got %v", err)
	}
	if writes.Load() != 0 {
		t.Fatal("local frame was written without verified ownership")
	}
	h.mu.RLock()
	_, stillInstalled := h.agents["ownership-device"]
	h.mu.RUnlock()
	if stillInstalled {
		t.Fatal("ownership lookup failure left an unverifiable local connection installed")
	}
	h.store = base
	missingConn := &agentConn{deviceID: "ownership-device", ownerUID: "owner", connID: "missing-owner-conn", enforceOwnership: true}
	missingConn.ready.Store(true)
	h.mu.Lock()
	h.agents["ownership-device"] = missingConn
	h.mu.Unlock()
	if err := h.sendToAgentForSession(ctx, "ownership-session", map[string]any{"type": "session.message"}); relayFailureCode(err) != relayCodeOwnerUnknown {
		t.Fatalf("missing owner record must refuse local write, got %v", err)
	}
	if _, _, err := base.ClaimAgentOwnership(ctx, "ownership-device", "owner", "other-node", "replacement-conn", time.Minute); err != nil {
		t.Fatal(err)
	}

	// A stale socket is fenced before transport/session state changes.
	staleConn := &agentConn{deviceID: "ownership-device", ownerUID: "owner", connID: "stale-conn", enforceOwnership: true}
	staleConn.ready.Store(true)
	h.mu.Lock()
	h.agents["ownership-device"] = staleConn
	h.mu.Unlock()
	h.handleAgentFrame(ctx, "ownership-device", agentFrameJSON(t, map[string]any{
		"type": "session.result", "session_id": "ownership-session", "handshake_id": "ownership-handshake",
		"encrypted": true, "ciphertext": "abc", "nonce": "def", "tag": "ghi", "seq": 1,
	}), staleConn)
	state, _, _ := base.GetSession(ctx, "ownership-session")
	if state.SeqAgentToClient != 0 {
		t.Fatalf("stale inbound frame advanced seq to %d", state.SeqAgentToClient)
	}
	if events, _ := base.ListSessionEvents(ctx, "ownership-session"); len(events) != 0 {
		t.Fatalf("stale inbound frame appended %d events", len(events))
	}

	// An unknown renewal outcome is also fail-closed, not merely logged.
	renewConn := &agentConn{deviceID: "ownership-device", ownerUID: "owner", connID: "renew-error-conn", enforceOwnership: true}
	renewConn.ready.Store(true)
	if _, _, err := base.ClaimAgentOwnership(ctx, "ownership-device", "owner", h.nodeID, renewConn.connID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := base.SetDeviceOnline(ctx, "ownership-device", h.nodeID, renewConn.connID, time.Now().UTC(), time.Minute); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.agents["ownership-device"] = renewConn
	h.mu.Unlock()
	h.store = &agentRenewFailStore{StateStore: base, err: errors.New("renew unavailable")}
	if h.renewAgentOwnershipOrFence(ctx, "ownership-device", renewConn.connID, renewConn) {
		t.Fatal("ambiguous ownership renewal kept the connection usable")
	}
	h.mu.RLock()
	_, stillInstalled = h.agents["ownership-device"]
	h.mu.RUnlock()
	if stillInstalled {
		t.Fatal("ambiguous ownership renewal left the connection installed")
	}
}

func TestAgentOwnershipClaimChecksCurrentDeviceOwnerAtomically(t *testing.T) {
	runForEachStore(t, "AgentOwnershipClaimOwnerFence", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const deviceID = "ownership-transfer-device"
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "new-owner"}); err != nil {
			t.Fatal(err)
		}

		if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "old-owner", "stale-node", "stale-conn", time.Minute); err == nil {
			t.Fatal("stale account owner claimed the transferred device")
		}
		if nodeID, connID, ok, err := store.GetAgentOwner(ctx, deviceID); err != nil || ok {
			t.Fatalf("failed claim installed ownership: node=%q conn=%q ok=%v err=%v", nodeID, connID, ok, err)
		}

		if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "new-owner", "fresh-node", "fresh-conn", time.Minute); err != nil {
			t.Fatalf("current account owner claim failed: %v", err)
		}
		nodeID, connID, ok, err := store.GetAgentOwner(ctx, deviceID)
		if err != nil || !ok || nodeID != "fresh-node" || connID != "fresh-conn" {
			t.Fatalf("current ownership mismatch: node=%q conn=%q ok=%v err=%v", nodeID, connID, ok, err)
		}
		valid, err := store.CheckAgentOwnership(ctx, deviceID, "new-owner", "fresh-node", "fresh-conn")
		if err != nil || !valid {
			t.Fatalf("exact owner/account claim did not validate: valid=%v err=%v", valid, err)
		}

		// A device ownership transfer fences the existing socket even while its
		// node+connection lease would otherwise still match.
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "transferred-owner"}); err != nil {
			t.Fatal(err)
		}
		valid, err = store.CheckAgentOwnership(ctx, deviceID, "new-owner", "fresh-node", "fresh-conn")
		if err != nil || valid {
			t.Fatalf("stale account owner survived transfer: valid=%v err=%v", valid, err)
		}
	})
}

func TestPresenceHeartbeatLocalWriteContentionDoesNotFenceHealthySocket(t *testing.T) {
	ctx := context.Background()
	store := NewInMemoryStateStore()
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	const (
		deviceID = "heartbeat-write-contention-device"
		ownerUID = "heartbeat-write-contention-owner"
		connID   = "heartbeat-write-contention-conn"
	)
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, ownerUID, h.nodeID, connID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := store.SetDeviceOnline(ctx, deviceID, h.nodeID, connID, time.Now().UTC(), time.Minute); err != nil {
		t.Fatal(err)
	}
	state := &agentConn{deviceID: deviceID, ownerUID: ownerUID, connID: connID, enforceOwnership: true}
	state.ready.Store(true)
	h.mu.Lock()
	h.agents[deviceID] = state
	h.agentConnCountByOwner[ownerUID] = 1
	h.mu.Unlock()

	// Model a heartbeat whose caller is cancelled while it waits behind an
	// otherwise ordinary slow WebSocket write. It may skip this tick, but it
	// must not interpret local mutex contention as distributed ownership loss.
	state.sendMu.Lock()
	waitCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	result := make(chan bool, 1)
	go func() { result <- h.renewAgentOwnershipOrFence(waitCtx, deviceID, connID, state) }()
	time.Sleep(50 * time.Millisecond)
	state.sendMu.Unlock()
	cancel()
	if renewed := <-result; renewed {
		t.Fatal("cancelled heartbeat unexpectedly renewed")
	}
	h.mu.RLock()
	installed := h.agents[deviceID] == state
	h.mu.RUnlock()
	if !installed {
		t.Fatal("local write contention fenced a healthy agent socket")
	}

	// The production heartbeat passes the connection lifetime (without a
	// two-second pre-lock deadline), so the following tick can wait for sendMu
	// and then apply the atomic generation-fenced renewal normally.
	if !h.renewAgentOwnershipOrFence(ctx, deviceID, connID, state) {
		t.Fatal("healthy heartbeat did not renew after local write completed")
	}
}

func TestDuplicateCancelConfirmationKeepsOriginalPayloadAndSingleLiveEvent(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	ctx := context.Background()
	const sessionID = "duplicate-cancel-session"
	if _, err := h.store.CreateSession(ctx, &sessionState{
		SessionID: sessionID, DeviceID: "duplicate-cancel-device", HandshakeID: "duplicate-cancel-handshake",
		Status: sessionStatusCancelled, Version: 1, CancelledAt: time.Now().UTC().Unix(), UpdatedAt: time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	conn := &agentConn{deviceID: "duplicate-cancel-device", ownerUID: "owner", connID: "synthetic"}
	sub, ok := h.subscribe(sessionID, "owner")
	if !ok {
		t.Fatal("subscribe rejected")
	}
	defer h.unsubscribe(sessionID, sub)
	first := map[string]any{
		"type": "session.cancelled", "session_id": sessionID, "handshake_id": "duplicate-cancel-handshake", "reason": "first",
	}
	second := map[string]any{
		"type": "session.cancelled", "session_id": sessionID, "handshake_id": "duplicate-cancel-handshake", "reason": "changed-retry",
	}
	h.handleAgentFrame(ctx, "duplicate-cancel-device", agentFrameJSON(t, first), conn)
	select {
	case <-sub.ch:
	case <-time.After(time.Second):
		t.Fatal("first terminal event was not published")
	}
	h.handleAgentFrame(ctx, "duplicate-cancel-device", agentFrameJSON(t, second), conn)
	select {
	case evt := <-sub.ch:
		t.Fatalf("duplicate terminal frame was republished: %+v", evt)
	default:
	}
	events, err := h.store.ListSessionEvents(ctx, sessionID)
	if err != nil || len(events) != 1 {
		t.Fatalf("durable terminal events=%d err=%v", len(events), err)
	}
	if strings.Contains(string(events[0].Data), "changed-retry") || !strings.Contains(string(events[0].Data), `"reason":"first"`) {
		t.Fatalf("durable payload changed on retry: %s", events[0].Data)
	}
}

func TestOfflineCancelTimerYieldsToLaterConfirmationDeadline(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &cancelCleanupObserveStore{
		StateStore:    base,
		readAttempt:   make(chan struct{}, 1),
		deleteAttempt: make(chan struct{}, 1),
	}
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.SessionCancelGrace = 3 * time.Second
		cfg.CancelConfirmCapExtraSeconds = 1
	}, HandlerOptions{Store: store})
	t.Cleanup(h.Close)

	now := time.Now().UTC().Unix()
	if _, err := base.CreateSession(context.Background(), &sessionState{
		SessionID: "cancel-deadline-session", DeviceID: "cancel-deadline-device",
		Status: sessionStatusCancelled, CancelledAt: now, CancelConfirmedAt: now,
		UpdatedAt: now, Version: 1,
	}); err != nil {
		t.Fatal(err)
	}

	// Model the earlier offline-path timer firing immediately after a device
	// confirmation extended the cleanup deadline.
	h.scheduleCancelledSessionCleanupAfter("cancel-deadline-session", 0)
	select {
	case <-store.readAttempt:
	case <-time.After(time.Second):
		t.Fatal("cleanup timer did not inspect the confirmed session")
	}
	select {
	case <-store.deleteAttempt:
		t.Fatal("earlier offline timer ignored confirmation+grace deadline")
	case <-time.After(100 * time.Millisecond):
	}
	if _, found, err := base.GetSession(context.Background(), "cancel-deadline-session"); err != nil || !found {
		t.Fatalf("confirmed session was deleted before catch-up grace: found=%v err=%v", found, err)
	}
}

func TestAgentFrameIDsAndRetainedBacklogAreBounded(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	ctx := context.Background()
	if _, err := h.store.CreateSession(ctx, &sessionState{
		SessionID: "bounded-agent-session", DeviceID: "bounded-agent-device", HandshakeID: "bounded-agent-handshake",
		Status: "agent_acknowledged", Version: 1,
	}); err != nil {
		t.Fatal(err)
	}
	conn := &agentConn{deviceID: "bounded-agent-device", ownerUID: "owner", connID: "synthetic"}
	h.handleAgentFrame(ctx, "bounded-agent-device", agentFrameJSON(t, map[string]any{
		"type": "session.result", "session_id": strings.Repeat("s", 129), "handshake_id": "bounded-agent-handshake",
		"encrypted": true, "ciphertext": "abc", "nonce": "def", "tag": "ghi", "seq": 1,
	}), conn)
	state, _, _ := h.store.GetSession(ctx, "bounded-agent-session")
	if state.SeqAgentToClient != 0 {
		t.Fatal("oversized agent session id reached session state")
	}

	// Input is below the WebSocket cap, but JSON normalization expands '<'
	// into \\u003c. The post-normalization cap must reject it without burning seq.
	h.handleAgentFrame(ctx, "bounded-agent-device", agentFrameJSON(t, map[string]any{
		"type": "session.result", "session_id": "bounded-agent-session", "handshake_id": "bounded-agent-handshake",
		"encrypted": true, "ciphertext": strings.Repeat("<", maxAgentFrameBytes/5), "nonce": "def", "tag": "ghi", "seq": 1,
	}), conn)
	state, _, _ = h.store.GetSession(ctx, "bounded-agent-session")
	if state.SeqAgentToClient != 0 {
		t.Fatal("normalized oversized event burned agent seq")
	}

	for seq := 1; seq <= maxEventBacklog+10; seq++ {
		h.handleAgentFrame(ctx, "bounded-agent-device", agentFrameJSON(t, map[string]any{
			"type": "session.result", "session_id": "bounded-agent-session", "handshake_id": "bounded-agent-handshake",
			"encrypted": true, "ciphertext": "abc", "nonce": "def", "tag": "ghi", "seq": seq,
		}), conn)
	}
	events, err := h.store.ListSessionEvents(ctx, "bounded-agent-session")
	if err != nil || len(events) != maxEventBacklog {
		t.Fatalf("retained event count=%d want=%d err=%v", len(events), maxEventBacklog, err)
	}
	retainedBytes := 0
	for _, event := range events {
		retainedBytes += len(event.Data)
	}
	if retainedBytes > maxRetainedAgentEventBytes {
		t.Fatalf("retained event bytes=%d exceed hard ceiling=%d", retainedBytes, maxRetainedAgentEventBytes)
	}
	if maxRetainedAgentEventBytes != 32*1024*1024 {
		t.Fatalf("unexpected configured retained-event ceiling: %d", maxRetainedAgentEventBytes)
	}
}
