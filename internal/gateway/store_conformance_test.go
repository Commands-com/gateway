package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

type rejectRenewBeforeExecutionHook struct {
	mu       sync.Mutex
	rejected bool
}

func (h *rejectRenewBeforeExecutionHook) DialHook(next redis.DialHook) redis.DialHook {
	return next
}

func (h *rejectRenewBeforeExecutionHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (h *rejectRenewBeforeExecutionHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		args := cmd.Args()
		if len(args) >= 2 {
			script := fmt.Sprint(args[1])
			isRenew := script == luaRenewRouteActivationLease.Hash() || strings.Contains(script, "lease.RenewalAttempt = renewalAttempt")
			if isRenew {
				h.mu.Lock()
				if !h.rejected {
					h.rejected = true
					h.mu.Unlock()
					return errors.New("injected renew command loss before execution")
				}
				h.mu.Unlock()
			}
		}
		return next(ctx, cmd)
	}
}

// storeFactory creates a fresh StateStore for a single test.
type storeFactory func(t *testing.T) StateStore

func memoryFactory(t *testing.T) StateStore {
	t.Helper()
	return NewInMemoryStateStore()
}

func redisFactory(t *testing.T) StateStore {
	t.Helper()
	store := NewRedisStateStore(newTestRedisClient(t))
	t.Cleanup(func() {
		_ = store.Close()
	})
	return store
}

func runForEachStore(t *testing.T, name string, fn func(t *testing.T, store StateStore)) {
	t.Run("memory/"+name, func(t *testing.T) {
		fn(t, memoryFactory(t))
	})
	t.Run("redis/"+name, func(t *testing.T) {
		fn(t, redisFactory(t))
	})
}

func TestFencedStoreMethodsRejectIncompleteGeneration(t *testing.T) {
	runForEachStore(t, "IncompleteFencedGeneration", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const (
			deviceID  = "fenced-generation-device"
			ownerUID  = "fenced-generation-owner"
			nodeID    = "fenced-generation-node"
			connID    = "fenced-generation-connection"
			sessionID = "fenced-generation-session"
		)
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, &sessionState{
			SessionID: sessionID,
			DeviceID:  deviceID,
			OwnerUID:  ownerUID,
			Status:    "agent_acknowledged",
			Version:   1,
		}); err != nil || !created {
			t.Fatalf("CreateSession: created=%v err=%v", created, err)
		}
		if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, ownerUID, nodeID, connID, time.Minute); err != nil {
			t.Fatal(err)
		}
		lease, valid, err := store.AcquireAgentOwnershipFence(ctx, deviceID, ownerUID, nodeID, connID)
		if err != nil || !valid || lease == nil {
			t.Fatalf("AcquireAgentOwnershipFence: valid=%v lease=%v err=%v", valid, lease, err)
		}
		defer func() { _, _ = lease.Release() }()

		type generation struct {
			deviceID, ownerUID, nodeID, connID, fenceToken string
		}
		validGeneration := generation{deviceID, ownerUID, nodeID, connID, lease.Token()}
		methods := map[string]func(generation) error{
			"SetDeviceOnlineFenced": func(g generation) error {
				return store.SetDeviceOnlineFenced(ctx, g.deviceID, g.ownerUID, g.nodeID, g.connID, g.fenceToken, time.Now(), time.Minute)
			},
			"RenewAgentConnectionFenced": func(g generation) error {
				return store.RenewAgentConnectionFenced(ctx, g.deviceID, g.ownerUID, g.nodeID, g.connID, g.fenceToken, time.Now(), time.Minute, time.Minute)
			},
			"UpdateSessionFenced": func(g generation) error {
				_, err := store.UpdateSessionFenced(ctx, sessionID, g.deviceID, g.ownerUID, g.nodeID, g.connID, g.fenceToken, func(*sessionState) error { return nil })
				return err
			},
			"AppendLifecycleSessionEventFenced": func(g generation) error {
				_, err := store.AppendLifecycleSessionEventFenced(ctx, sessionID, g.deviceID, []byte("event"), 10, g.ownerUID, g.nodeID, g.connID, g.fenceToken, "attempt-token")
				return err
			},
			"UpdateSessionAndAppendLifecycleEventFenced": func(g generation) error {
				_, _, err := store.UpdateSessionAndAppendLifecycleEventFenced(ctx, sessionID, g.deviceID, []byte("event"), 10, g.ownerUID, "", g.nodeID, g.connID, g.fenceToken, func(*sessionState) error { return nil })
				return err
			},
			"AppendSessionEventAndAdvanceAgentSeqFenced": func(g generation) error {
				_, _, err := store.AppendSessionEventAndAdvanceAgentSeqFenced(ctx, sessionID, g.deviceID, "", 1, []byte("event"), 10, time.Now().Unix(), g.ownerUID, g.nodeID, g.connID, g.fenceToken)
				return err
			},
			"AppendSessionCancelEventFenced": func(g generation) error {
				_, _, err := store.AppendSessionCancelEventFenced(ctx, sessionID, g.deviceID, []byte("event"), 10, time.Now().Unix(), g.ownerUID, g.nodeID, g.connID, g.fenceToken)
				return err
			},
		}
		invalid := map[string]struct {
			mutate func(*generation)
			want   error
		}{
			"device": {func(g *generation) { g.deviceID = "" }, ErrAgentOwnershipLost},
			"owner":  {func(g *generation) { g.ownerUID = "" }, ErrAgentOwnershipLost},
			"node":   {func(g *generation) { g.nodeID = "" }, ErrAgentOwnershipLost},
			"conn":   {func(g *generation) { g.connID = "" }, ErrAgentOwnershipLost},
			"fence":  {func(g *generation) { g.fenceToken = "" }, ErrAgentOwnershipFenceLost},
		}
		for methodName, call := range methods {
			for fieldName, tc := range invalid {
				t.Run(methodName+"/blank-"+fieldName, func(t *testing.T) {
					g := validGeneration
					tc.mutate(&g)
					if err := call(g); !errors.Is(err, tc.want) {
						t.Fatalf("error = %v, want %v", err, tc.want)
					}
				})
			}
		}
	})
}

func TestSessionEventPayloadsAreOwnedByStore(t *testing.T) {
	runForEachStore(t, "SessionEventPayloadOwnership", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: "event-copy-device", OwnerUID: "event-copy-owner"}); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, &sessionState{SessionID: "event-copy-session", DeviceID: "event-copy-device", OwnerUID: "event-copy-owner", Version: 1}); err != nil || !created {
			t.Fatalf("CreateSession: created=%v err=%v", created, err)
		}
		payload := []byte("alpha")
		event, err := store.AppendLifecycleSessionEvent(ctx, "event-copy-session", payload, 10, "event-copy-attempt")
		if err != nil {
			t.Fatal(err)
		}
		copy(payload, "bravo")
		copy(event.Data, "cello")
		events, err := store.ListSessionEvents(ctx, "event-copy-session")
		if err != nil || len(events) != 1 || string(events[0].Data) != "alpha" {
			t.Fatalf("stored payload changed through input/result alias: events=%+v err=%v", events, err)
		}
		copy(events[0].Data, "delta")
		events, err = store.ListSessionEvents(ctx, "event-copy-session")
		if err != nil || len(events) != 1 || string(events[0].Data) != "alpha" {
			t.Fatalf("stored payload changed through list alias: events=%+v err=%v", events, err)
		}
		if _, err := store.AppendLifecycleSessionEvent(ctx, "event-copy-session", []byte("alpha"), 10, "event-copy-attempt"); err != nil {
			t.Fatalf("exact retry was corrupted by an escaped payload alias: %v", err)
		}
	})
}

func TestAgentSequenceRetryRequiresIdenticalPayload(t *testing.T) {
	runForEachStore(t, "AgentSequencePayloadConflict", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const (
			deviceID    = "seq-conflict-device"
			sessionID   = "seq-conflict-session"
			handshakeID = "seq-conflict-handshake"
		)
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "seq-conflict-owner"}); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, &sessionState{
			SessionID:   sessionID,
			DeviceID:    deviceID,
			OwnerUID:    "seq-conflict-owner",
			HandshakeID: handshakeID,
			Status:      "agent_acknowledged",
			Version:     1,
		}); err != nil || !created {
			t.Fatalf("CreateSession: created=%v err=%v", created, err)
		}
		first, _, err := store.AppendSessionEventAndAdvanceAgentSeq(ctx, sessionID, deviceID, handshakeID, 1, []byte("original"), 10, time.Now().Unix())
		if err != nil || first.ID == "" {
			t.Fatalf("first append: event=%+v err=%v", first, err)
		}
		if _, _, err := store.AppendSessionEventAndAdvanceAgentSeq(ctx, sessionID, deviceID, handshakeID, 1, []byte("conflict"), 10, time.Now().Unix()); !errors.Is(err, errSeqConflict) {
			t.Fatalf("conflicting exact-sequence payload error=%v, want %v", err, errSeqConflict)
		}
		events, err := store.ListSessionEvents(ctx, sessionID)
		if err != nil || len(events) != 1 || events[0].ID != first.ID || string(events[0].Data) != "original" {
			t.Fatalf("conflicting retry changed event log: events=%+v err=%v", events, err)
		}
		state, found, err := store.GetSession(ctx, sessionID)
		if err != nil || !found || state.SeqAgentToClient != 1 || state.LastAgentEventID != first.ID {
			t.Fatalf("conflicting retry changed sequence state: state=%+v found=%v err=%v", state, found, err)
		}
	})
}

func TestLifecycleAttemptIdempotencySurvivesBacklogTrim(t *testing.T) {
	runForEachStore(t, "LifecycleAttemptAfterTrim", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const sessionID = "lifecycle-trim-session"
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: "lifecycle-trim-device", OwnerUID: "lifecycle-trim-owner"}); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, &sessionState{SessionID: sessionID, DeviceID: "lifecycle-trim-device", OwnerUID: "lifecycle-trim-owner", Version: 1}); err != nil || !created {
			t.Fatalf("CreateSession: created=%v err=%v", created, err)
		}
		first, err := store.AppendLifecycleSessionEvent(ctx, sessionID, []byte("first"), 1, "trim-attempt")
		if err != nil || first.ID == "" {
			t.Fatalf("first lifecycle append: event=%+v err=%v", first, err)
		}
		second, err := store.AppendSessionEvent(ctx, sessionID, []byte("second"), 1)
		if err != nil || second.ID == "" {
			t.Fatalf("trimming append: event=%+v err=%v", second, err)
		}
		recovered, err := store.AppendLifecycleSessionEvent(ctx, sessionID, []byte("first"), 1, "trim-attempt")
		if err != nil || recovered.ID != first.ID {
			t.Fatalf("trimmed lifecycle retry: recovered=%+v first=%+v err=%v", recovered, first, err)
		}
		if _, err := store.AppendLifecycleSessionEvent(ctx, sessionID, []byte("conflict"), 1, "trim-attempt"); !errors.Is(err, ErrIdempotencyAttemptMismatch) {
			t.Fatalf("trimmed conflicting retry error=%v, want %v", err, ErrIdempotencyAttemptMismatch)
		}
		events, err := store.ListSessionEvents(ctx, sessionID)
		if err != nil || len(events) != 1 || events[0].ID != second.ID || string(events[0].Data) != "second" {
			t.Fatalf("retry after trim changed retained backlog: events=%+v err=%v", events, err)
		}
	})
}

func TestLegacyEmptyConversationHandshakeOutcomeIsCanonical(t *testing.T) {
	runForEachStore(t, "LegacyHandshakeConversationCanonicalization", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const (
			deviceID    = "legacy-handshake-device"
			sessionID   = "legacy-handshake-session"
			handshakeID = "legacy-handshake-id"
			ownerUID    = "legacy-handshake-owner"
		)
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, &sessionState{
			SessionID:   sessionID,
			DeviceID:    deviceID,
			OwnerUID:    ownerUID,
			HandshakeID: handshakeID,
			Status:      "pending_agent_ack",
			Version:     1,
		}); err != nil || !created {
			t.Fatalf("CreateSession: created=%v err=%v", created, err)
		}
		applyOutcome := func(setCanonicalConversation bool) SessionMutator {
			return func(sess *sessionState) error {
				if setCanonicalConversation {
					sess.ConversationID = defaultConversationIDForSession(sessionID)
				}
				sess.AgentEphemeralPublicKey = "agent-public"
				sess.AgentIdentitySignature = "agent-signature"
				sess.TranscriptHash = "transcript"
				sess.Status = "agent_acknowledged"
				sess.UpdatedAt = 1234
				return nil
			}
		}
		firstState, firstEvent, err := store.UpdateSessionAndAppendLifecycleEvent(ctx, sessionID, deviceID, ownerUID, "", []byte("ack"), 10, applyOutcome(false))
		if err != nil || firstState == nil || firstEvent.ID == "" {
			t.Fatalf("legacy ACK commit: state=%+v event=%+v err=%v", firstState, firstEvent, err)
		}
		secondState, secondEvent, err := store.UpdateSessionAndAppendLifecycleEvent(ctx, sessionID, deviceID, ownerUID, "", []byte("ack"), 10, applyOutcome(true))
		if err != nil || secondState == nil || secondEvent.ID != firstEvent.ID {
			t.Fatalf("canonical retry: state=%+v event=%+v first=%+v err=%v", secondState, secondEvent, firstEvent, err)
		}
		events, err := store.ListSessionEvents(ctx, sessionID)
		if err != nil || len(events) != 1 || events[0].ID != firstEvent.ID {
			t.Fatalf("canonical retry appended a second event: events=%+v err=%v", events, err)
		}
	})
}

// ── Device Tests ─────────────────────────────────────────────────────

func TestStoreSaveAndGetDevice(t *testing.T) {
	runForEachStore(t, "SaveAndGetDevice", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		dev := deviceRecord{
			DeviceID:    "dev1",
			DisplayName: "My Device",
			OwnerUID:    "owner1",
			OwnerEmail:  "owner@example.com",
		}
		if err := store.SaveDevice(ctx, dev); err != nil {
			t.Fatalf("SaveDevice: %v", err)
		}
		got, ok, err := store.GetDevice(ctx, "dev1")
		if err != nil || !ok {
			t.Fatalf("GetDevice: ok=%v err=%v", ok, err)
		}
		if got.DisplayName != "My Device" || got.OwnerUID != "owner1" {
			t.Fatalf("unexpected device: %+v", got)
		}
	})
}

func TestStoreListDevicesByOwner(t *testing.T) {
	runForEachStore(t, "ListDevicesByOwner", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		store.SaveDevice(ctx, deviceRecord{DeviceID: "d1", OwnerUID: "alice"})
		store.SaveDevice(ctx, deviceRecord{DeviceID: "d2", OwnerUID: "alice"})
		store.SaveDevice(ctx, deviceRecord{DeviceID: "d3", OwnerUID: "bob"})

		devs, err := store.ListDevicesByOwner(ctx, "alice")
		if err != nil {
			t.Fatalf("ListDevicesByOwner: %v", err)
		}
		if len(devs) != 2 {
			t.Fatalf("expected 2 devices, got %d", len(devs))
		}
		count, err := store.CountDevicesByOwner(ctx, "alice")
		if err != nil {
			t.Fatalf("CountDevicesByOwner: %v", err)
		}
		if count != 2 {
			t.Fatalf("expected count 2, got %d", count)
		}
	})
}

func TestStoreDevicePresence(t *testing.T) {
	runForEachStore(t, "DevicePresence", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		store.SaveDevice(ctx, deviceRecord{DeviceID: "d1", OwnerUID: "alice"})
		now := time.Now().UTC()
		if _, _, err := store.ClaimAgentOwnership(ctx, "d1", "alice", "node-1", "conn-1", 60*time.Second); err != nil {
			t.Fatalf("ClaimAgentOwnership: %v", err)
		}

		if err := store.SetDeviceOnline(ctx, "d1", "node-1", "conn-1", now, 60*time.Second); err != nil {
			t.Fatalf("SetDeviceOnline: %v", err)
		}
		dev, ok, _ := store.GetDevice(ctx, "d1")
		if !ok || !dev.Connected || dev.ConnectedNodeID != "node-1" {
			t.Fatalf("expected device online on node-1: %+v", dev)
		}

		store.TouchDevicePresence(ctx, "d1", "node-1", "conn-1", now.Add(10*time.Second), 60*time.Second)
		dev, _, _ = store.GetDevice(ctx, "d1")
		if dev.LastSeenAt != now.Add(10*time.Second).Unix() {
			t.Fatalf("expected LastSeenAt updated")
		}

		// Wrong node should not take device offline
		store.SetDeviceOffline(ctx, "d1", "node-2", "conn-1")
		dev, _, _ = store.GetDevice(ctx, "d1")
		if !dev.Connected {
			t.Fatal("wrong node should not disconnect device")
		}

		store.SetDeviceOffline(ctx, "d1", "node-1", "conn-1")
		dev, _, _ = store.GetDevice(ctx, "d1")
		if dev.Connected {
			t.Fatal("expected device offline")
		}
	})
}

func TestStoreUpdateDeviceIdentityPreservesPresence(t *testing.T) {
	runForEachStore(t, "UpdateDeviceIdentityPreservesPresence", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		store.SaveDevice(ctx, deviceRecord{DeviceID: "d1", OwnerUID: "alice", IdentityKey: "key-old"})
		now := time.Now().UTC()

		// Bring the device online.
		if _, _, err := store.ClaimAgentOwnership(ctx, "d1", "alice", "node-1", "conn-1", 60*time.Second); err != nil {
			t.Fatalf("ClaimAgentOwnership: %v", err)
		}
		if err := store.SetDeviceOnline(ctx, "d1", "node-1", "conn-1", now, 60*time.Second); err != nil {
			t.Fatalf("SetDeviceOnline: %v", err)
		}
		dev, _, _ := store.GetDevice(ctx, "d1")
		if !dev.Connected {
			t.Fatal("expected device online before identity update")
		}

		// Update only identity fields.
		if err := store.UpdateDeviceIdentity(ctx, "d1", func(d *deviceRecord) {
			d.IdentityKey = "key-new"
			d.DisplayName = "Alice's Device"
			d.UpdatedAt = now.Unix() + 5
		}); err != nil {
			t.Fatalf("UpdateDeviceIdentity: %v", err)
		}

		// Verify identity fields were updated.
		dev, ok, _ := store.GetDevice(ctx, "d1")
		if !ok {
			t.Fatal("device not found after identity update")
		}
		if dev.IdentityKey != "key-new" {
			t.Fatalf("expected IdentityKey=key-new, got %q", dev.IdentityKey)
		}
		if dev.DisplayName != "Alice's Device" {
			t.Fatalf("expected DisplayName updated, got %q", dev.DisplayName)
		}

		// Verify presence state was NOT clobbered.
		if !dev.Connected {
			t.Fatal("UpdateDeviceIdentity clobbered Connected=true → false")
		}
		if dev.ConnectedNodeID != "node-1" {
			t.Fatalf("expected ConnectedNodeID=node-1, got %q", dev.ConnectedNodeID)
		}
		if dev.ConnectedAt != now.Unix() {
			t.Fatalf("expected ConnectedAt preserved, got %d", dev.ConnectedAt)
		}
		if dev.LastSeenAt != now.Unix() {
			t.Fatalf("expected LastSeenAt preserved, got %d", dev.LastSeenAt)
		}
	})
}

// ── Session Tests ────────────────────────────────────────────────────

func TestStoreCreateSessionOnlyOnce(t *testing.T) {
	runForEachStore(t, "CreateSessionOnlyOnce", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		created, err := store.CreateSession(ctx, &sessionState{SessionID: "s1", Status: "pending", DeviceID: "d1"})
		if err != nil || !created {
			t.Fatalf("first create: created=%v err=%v", created, err)
		}
		created, err = store.CreateSession(ctx, &sessionState{SessionID: "s1", Status: "other"})
		if err != nil {
			t.Fatalf("second create err: %v", err)
		}
		if created {
			t.Fatal("expected second create to return false")
		}
		sess, ok, _ := store.GetSession(ctx, "s1")
		if !ok || sess.Status != "pending" {
			t.Fatalf("expected original status preserved: %+v", sess)
		}
	})
}

func TestStoreSaveSessionVersionConflict(t *testing.T) {
	runForEachStore(t, "SaveSessionVersionConflict", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		store.SaveSession(ctx, &sessionState{SessionID: "s1", Status: "pending"})

		first, _, _ := store.GetSession(ctx, "s1")
		second, _, _ := store.GetSession(ctx, "s1")

		first.Status = "acknowledged"
		if err := store.SaveSession(ctx, first); err != nil {
			t.Fatalf("save first: %v", err)
		}
		second.Status = "error"
		if err := store.SaveSession(ctx, second); !errors.Is(err, ErrSessionVersionConflict) {
			t.Fatalf("expected version conflict, got %v", err)
		}
	})
}

func TestStoreUpdateSessionIncrementsVersion(t *testing.T) {
	runForEachStore(t, "UpdateSessionIncrementsVersion", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		store.SaveSession(ctx, &sessionState{SessionID: "s1", Status: "pending"})
		before, _, _ := store.GetSession(ctx, "s1")

		updated, err := store.UpdateSession(ctx, "s1", func(sess *sessionState) error {
			sess.Status = "acknowledged"
			return nil
		})
		if err != nil {
			t.Fatalf("update: %v", err)
		}
		if updated.Status != "acknowledged" {
			t.Fatalf("expected acknowledged, got %s", updated.Status)
		}
		if updated.Version <= before.Version {
			t.Fatalf("version not incremented: %d <= %d", updated.Version, before.Version)
		}
	})
}

func TestStoreUpdateSessionCancelledIsTerminal(t *testing.T) {
	runForEachStore(t, "UpdateSessionCancelledIsTerminal", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		sess := &sessionState{SessionID: "sess-cancel-term", DeviceID: "dev1", Status: "pending_agent_ack"}
		if _, err := store.CreateSession(ctx, sess); err != nil {
			t.Fatalf("create: %v", err)
		}
		if _, err := store.UpdateSession(ctx, "sess-cancel-term", func(s *sessionState) error {
			s.Status = sessionStatusCancelled
			return nil
		}); err != nil {
			t.Fatalf("cancel: %v", err)
		}
		for _, next := range []string{"agent_acknowledged", "pending_agent_ack", "pending_agent_connection", "agent_error"} {
			_, err := store.UpdateSession(ctx, "sess-cancel-term", func(s *sessionState) error {
				s.Status = next
				s.AgentEphemeralPublicKey = "should-not-persist"
				return nil
			})
			if !errors.Is(err, ErrSessionCancelled) {
				t.Fatalf("transition cancelled -> %s: expected ErrSessionCancelled, got %v", next, err)
			}
		}
		got, found, err := store.GetSession(ctx, "sess-cancel-term")
		if err != nil || !found {
			t.Fatalf("get: %v found=%v", err, found)
		}
		if got.Status != sessionStatusCancelled || got.AgentEphemeralPublicKey != "" {
			t.Fatalf("cancelled record was mutated: %+v", got)
		}
		// Mutations that keep the status cancelled are still allowed.
		if _, err := store.UpdateSession(ctx, "sess-cancel-term", func(s *sessionState) error {
			s.UpdatedAt = 42
			return nil
		}); err != nil {
			t.Fatalf("touch cancelled: %v", err)
		}
	})
}

// SaveSession must honour the same terminality rule as UpdateSession
// (hardening round 2: a full-record save could otherwise revive a cancelled
// session).
func TestStoreSaveSessionCancelledIsTerminal(t *testing.T) {
	runForEachStore(t, "SaveSessionCancelledIsTerminal", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		sess := &sessionState{SessionID: "sess-save-term", DeviceID: "dev1", Status: "agent_acknowledged"}
		if _, err := store.CreateSession(ctx, sess); err != nil {
			t.Fatalf("create: %v", err)
		}
		if _, err := store.UpdateSession(ctx, "sess-save-term", func(s *sessionState) error {
			s.Status = sessionStatusCancelled
			return nil
		}); err != nil {
			t.Fatalf("cancel: %v", err)
		}
		current, found, err := store.GetSession(ctx, "sess-save-term")
		if err != nil || !found {
			t.Fatalf("get: %v found=%v", err, found)
		}
		for _, next := range []string{"agent_acknowledged", "pending_agent_ack", "pending_agent_connection"} {
			revived := cloneSessionState(current) // correct Version: only terminality can refuse it
			revived.Status = next
			revived.AgentEphemeralPublicKey = "should-not-persist"
			if err := store.SaveSession(ctx, revived); !errors.Is(err, ErrSessionCancelled) {
				t.Fatalf("SaveSession cancelled -> %s: expected ErrSessionCancelled, got %v", next, err)
			}
		}
		got, found, err := store.GetSession(ctx, "sess-save-term")
		if err != nil || !found {
			t.Fatalf("get after save: %v found=%v", err, found)
		}
		if got.Status != sessionStatusCancelled || got.AgentEphemeralPublicKey != "" || got.Version != current.Version {
			t.Fatalf("cancelled record was mutated by SaveSession: %+v", got)
		}
		// A save that keeps the record cancelled is still allowed.
		touch := cloneSessionState(current)
		touch.UpdatedAt = 42
		if err := store.SaveSession(ctx, touch); err != nil {
			t.Fatalf("touch cancelled via SaveSession: %v", err)
		}
		got, _, _ = store.GetSession(ctx, "sess-save-term")
		if got.Status != sessionStatusCancelled || got.UpdatedAt != 42 || got.Version != current.Version+1 {
			t.Fatalf("expected the cancelled touch to persist, got %+v", got)
		}
	})
}

func TestStoreListSessionsByDevice(t *testing.T) {
	runForEachStore(t, "ListSessionsByDevice", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		store.CreateSession(ctx, &sessionState{SessionID: "s1", DeviceID: "d1"})
		store.CreateSession(ctx, &sessionState{SessionID: "s2", DeviceID: "d1"})
		store.CreateSession(ctx, &sessionState{SessionID: "s3", DeviceID: "d2"})

		sessions, err := store.ListSessionsByDevice(ctx, "d1")
		if err != nil {
			t.Fatalf("ListSessionsByDevice: %v", err)
		}
		if len(sessions) != 2 {
			t.Fatalf("expected 2 sessions for d1, got %d", len(sessions))
		}
	})
}

func TestStoreSaveSessionDeviceIDChange(t *testing.T) {
	runForEachStore(t, "SaveSessionDeviceIDChange", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		store.CreateSession(ctx, &sessionState{SessionID: "s1", DeviceID: "d1"})

		// Move session from d1 to d2
		sess, _, _ := store.GetSession(ctx, "s1")
		sess.DeviceID = "d2"
		if err := store.SaveSession(ctx, sess); err != nil {
			t.Fatalf("save with new device: %v", err)
		}

		// Old device should no longer list this session
		d1Sessions, _ := store.ListSessionsByDevice(ctx, "d1")
		for _, s := range d1Sessions {
			if s.SessionID == "s1" {
				t.Fatal("session should no longer be in d1's device index")
			}
		}

		// New device should list this session
		d2Sessions, _ := store.ListSessionsByDevice(ctx, "d2")
		found := false
		for _, s := range d2Sessions {
			if s.SessionID == "s1" {
				found = true
			}
		}
		if !found {
			t.Fatal("session should be in d2's device index")
		}
	})
}

func TestStoreDeleteSession(t *testing.T) {
	runForEachStore(t, "DeleteSession", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		store.CreateSession(ctx, &sessionState{SessionID: "s1", DeviceID: "d1"})
		store.DeleteSession(ctx, "s1")
		_, ok, _ := store.GetSession(ctx, "s1")
		if ok {
			t.Fatal("expected session to be deleted")
		}
	})
}

// ── Share Grant Tests ────────────────────────────────────────────────

func TestStoreShareGrantDeviceIndex(t *testing.T) {
	runForEachStore(t, "ShareGrantDeviceIndex", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		grant := &shareGrant{
			GrantID:      "gr1",
			DeviceID:     "d1",
			OwnerUID:     "alice",
			GranteeEmail: "bob@example.com",
			Status:       "pending",
		}
		store.SaveShareGrant(ctx, grant)

		grants, err := store.ListShareGrantsByDevice(ctx, "d1")
		if err != nil {
			t.Fatalf("ListShareGrantsByDevice: %v", err)
		}
		if len(grants) != 1 || grants[0].GrantID != "gr1" {
			t.Fatalf("unexpected grants: %+v", grants)
		}

		// Move to different device
		grant.DeviceID = "d2"
		store.SaveShareGrant(ctx, grant)

		grants, _ = store.ListShareGrantsByDevice(ctx, "d1")
		if len(grants) != 0 {
			t.Fatalf("expected d1 index empty after move, got %d", len(grants))
		}
		grants, _ = store.ListShareGrantsByDevice(ctx, "d2")
		if len(grants) != 1 {
			t.Fatalf("expected d2 index to have 1, got %d", len(grants))
		}
	})
}

func TestStoreAcceptShareInviteAtomic(t *testing.T) {
	runForEachStore(t, "AcceptShareInviteAtomic", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		now := int64(1_700_000_000)
		grant := &shareGrant{
			GrantID:              "gr_inv",
			DeviceID:             "d1",
			OwnerUID:             "alice",
			GranteeEmail:         "bob@example.com",
			Status:               "pending",
			InviteTokenHash:      "hash1",
			InviteTokenExpiresAt: now + 300,
			CreatedAt:            now,
			UpdatedAt:            now,
		}
		store.SaveShareGrant(ctx, grant)
		store.SaveInviteGrantMapping(ctx, "hash1", "gr_inv")

		accepted, err := store.AcceptShareInviteAtomic(ctx, "hash1", "bob-uid", "bob@example.com", "bob-dev", now+1)
		if err != nil {
			t.Fatalf("accept: %v", err)
		}
		if accepted.Status != "active" || accepted.GranteeUID != "bob-uid" {
			t.Fatalf("unexpected accepted grant: %+v", accepted)
		}

		// Second accept should fail
		_, err = store.AcceptShareInviteAtomic(ctx, "hash1", "bob-uid", "bob@example.com", "", now+2)
		if !errors.Is(err, ErrInviteNotFound) {
			t.Fatalf("expected ErrInviteNotFound, got %v", err)
		}
	})
}

func TestStoreAcceptShareInviteEmailMismatch(t *testing.T) {
	runForEachStore(t, "AcceptShareInviteEmailMismatch", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		now := int64(1_700_000_000)
		grant := &shareGrant{
			GrantID:              "gr_em",
			DeviceID:             "d1",
			OwnerUID:             "alice",
			GranteeEmail:         "bob@example.com",
			Status:               "pending",
			InviteTokenHash:      "hash_em",
			InviteTokenExpiresAt: now + 300,
			CreatedAt:            now,
			UpdatedAt:            now,
		}
		store.SaveShareGrant(ctx, grant)
		store.SaveInviteGrantMapping(ctx, "hash_em", "gr_em")

		_, err := store.AcceptShareInviteAtomic(ctx, "hash_em", "eve-uid", "eve@example.com", "", now+1)
		if !errors.Is(err, ErrInviteEmailMismatch) {
			t.Fatalf("expected ErrInviteEmailMismatch, got %v", err)
		}
	})
}

func TestStoreAcceptShareInviteExpired(t *testing.T) {
	runForEachStore(t, "AcceptShareInviteExpired", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		now := int64(1_700_000_000)
		grant := &shareGrant{
			GrantID:              "gr_exp",
			DeviceID:             "d1",
			OwnerUID:             "alice",
			GranteeEmail:         "bob@example.com",
			Status:               "pending",
			InviteTokenHash:      "hash_exp",
			InviteTokenExpiresAt: now - 1, // already expired
			CreatedAt:            now - 100,
			UpdatedAt:            now - 100,
		}
		store.SaveShareGrant(ctx, grant)
		store.SaveInviteGrantMapping(ctx, "hash_exp", "gr_exp")

		_, err := store.AcceptShareInviteAtomic(ctx, "hash_exp", "bob-uid", "bob@example.com", "", now)
		if !errors.Is(err, ErrInviteExpired) {
			t.Fatalf("expected ErrInviteExpired, got %v", err)
		}
	})
}

// ── Integration Route Tests ──────────────────────────────────────────

func TestStoreIntegrationRouteVersionConflict(t *testing.T) {
	runForEachStore(t, "IntegrationRouteVersionConflict", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		route := &integrationRoute{
			RouteID:       "rt1",
			OwnerUID:      "alice",
			InterfaceType: "slack",
			Status:        "provisioned",
		}
		store.SaveIntegrationRoute(ctx, route)

		loaded, _, _ := store.GetIntegrationRoute(ctx, "rt1")
		loaded.Status = "active"
		store.SaveIntegrationRoute(ctx, loaded)

		// Stale version
		loaded2, _, _ := store.GetIntegrationRoute(ctx, "rt1")
		loaded2.Version = 1 // stale
		loaded2.Status = "conflict"
		err := store.SaveIntegrationRoute(ctx, loaded2)
		if !errors.Is(err, ErrRouteVersionConflict) {
			t.Fatalf("expected version conflict, got %v", err)
		}
	})
}

func TestStoreUpdateIntegrationRoute(t *testing.T) {
	runForEachStore(t, "UpdateIntegrationRoute", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		store.SaveIntegrationRoute(ctx, &integrationRoute{
			RouteID:       "rt1",
			OwnerUID:      "alice",
			InterfaceType: "slack",
			Status:        "provisioned",
		})

		updated, err := store.UpdateIntegrationRoute(ctx, "rt1", func(r *integrationRoute) error {
			r.Status = "active"
			return nil
		})
		if err != nil {
			t.Fatalf("update: %v", err)
		}
		if updated.Status != "active" {
			t.Fatalf("expected active, got %s", updated.Status)
		}
	})
}

func TestStoreDeleteIntegrationRoute(t *testing.T) {
	runForEachStore(t, "DeleteIntegrationRoute", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		store.SaveIntegrationRoute(ctx, &integrationRoute{RouteID: "rt1", OwnerUID: "alice"})
		store.SetActiveRouteDevice(ctx, "rt1", "d1")
		store.DeleteIntegrationRoute(ctx, "rt1")

		_, ok, _ := store.GetIntegrationRoute(ctx, "rt1")
		if ok {
			t.Fatal("expected route deleted")
		}
		_, ok, _ = store.GetActiveRouteDevice(ctx, "rt1")
		if ok {
			t.Fatal("expected active route cleaned up")
		}
	})
}

func TestStoreActiveRouteDevice(t *testing.T) {
	runForEachStore(t, "ActiveRouteDevice", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		store.SetActiveRouteDevice(ctx, "rt1", "d1")
		dev, ok, err := store.GetActiveRouteDevice(ctx, "rt1")
		if err != nil || !ok || dev != "d1" {
			t.Fatalf("expected d1, got %s ok=%v err=%v", dev, ok, err)
		}
		store.DeleteActiveRoute(ctx, "rt1")
		_, ok, _ = store.GetActiveRouteDevice(ctx, "rt1")
		if ok {
			t.Fatal("expected deleted")
		}
	})
}

// ── Session Events Tests ─────────────────────────────────────────────

func TestStoreSessionEvents(t *testing.T) {
	runForEachStore(t, "SessionEvents", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		if _, err := store.CreateSession(ctx, &sessionState{SessionID: "s1", Status: "agent_acknowledged"}); err != nil {
			t.Fatalf("create session: %v", err)
		}
		e1, err := store.AppendSessionEvent(ctx, "s1", []byte(`{"type":"msg1"}`), 100)
		if err != nil {
			t.Fatalf("append e1: %v", err)
		}
		e2, err := store.AppendSessionEvent(ctx, "s1", []byte(`{"type":"msg2"}`), 100)
		if err != nil {
			t.Fatalf("append e2: %v", err)
		}
		if e1.ID == "" || e2.ID == "" {
			t.Fatalf("expected non-empty IDs: e1=%q e2=%q", e1.ID, e2.ID)
		}
		if e1.ID == e2.ID {
			t.Fatalf("expected different IDs")
		}

		events, err := store.ListSessionEvents(ctx, "s1")
		if err != nil {
			t.Fatalf("list: %v", err)
		}
		if len(events) != 2 {
			t.Fatalf("expected 2 events, got %d", len(events))
		}
		if string(events[0].Data) != `{"type":"msg1"}` {
			t.Fatalf("unexpected first event data: %s", string(events[0].Data))
		}

		store.DeleteSessionEvents(ctx, "s1")
		events, _ = store.ListSessionEvents(ctx, "s1")
		if len(events) != 0 {
			t.Fatalf("expected 0 events after delete, got %d", len(events))
		}
	})
}

// ── Route Lease Tests ────────────────────────────────────────────────

func TestStoreRouteLeaseClaimAndRelease(t *testing.T) {
	runForEachStore(t, "RouteLeaseClaimAndRelease", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		lease, claimed, err := store.ClaimRouteLease(ctx, "rt1", "node-1", 30*time.Second)
		if err != nil || !claimed {
			t.Fatalf("claim: claimed=%v err=%v", claimed, err)
		}
		if lease.NodeID != "node-1" {
			t.Fatalf("expected node-1, got %s", lease.NodeID)
		}

		// Different node should not steal
		_, claimed, err = store.ClaimRouteLease(ctx, "rt1", "node-2", 30*time.Second)
		if err != nil {
			t.Fatalf("claim by node-2: %v", err)
		}
		if claimed {
			t.Fatal("expected node-2 claim to fail")
		}

		// Same node can reclaim
		_, claimed, _ = store.ClaimRouteLease(ctx, "rt1", "node-1", 30*time.Second)
		if !claimed {
			t.Fatal("expected same-node reclaim to succeed")
		}

		// Renew
		_, renewed, _ := store.RenewRouteLease(ctx, "rt1", "node-1", 30*time.Second)
		if !renewed {
			t.Fatal("expected renew to succeed")
		}
		_, renewed, _ = store.RenewRouteLease(ctx, "rt1", "node-2", 30*time.Second)
		if renewed {
			t.Fatal("expected renew by wrong node to fail")
		}

		// Release
		store.ReleaseRouteLease(ctx, "rt1", "node-1")
		_, ok, _ := store.GetRouteLease(ctx, "rt1")
		if ok {
			t.Fatal("expected lease released")
		}
	})
}

func TestStoreRouteActivationSameNodeSupersessionAndConditionalCleanup(t *testing.T) {
	runForEachStore(t, "RouteActivationSameNodeSupersession", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		now := time.Now().UTC().Format(time.RFC3339)
		if err := store.SaveIntegrationRoute(ctx, &integrationRoute{
			RouteID: "rt-activation", OwnerUID: "owner", DeviceID: "device-b",
			InterfaceType: "test", TokenAuthMode: "path", Status: "active",
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if _, previous, claimed, err := store.ClaimRouteActivation(ctx, "rt-activation", "node-1", "device-b", "conn-a", 30*time.Second); err != nil || !claimed || previous != "" {
			t.Fatalf("first claim: previous=%q claimed=%v err=%v", previous, claimed, err)
		}
		pending, found, err := store.GetIntegrationRoute(ctx, "rt-activation")
		if err != nil || !found || pending == nil || pending.Status == "active" {
			t.Fatalf("claim exposed route as active before subscription readiness: route=%+v found=%v err=%v", pending, found, err)
		}
		if lease, previous, claimed, err := store.ClaimRouteActivation(ctx, "rt-activation", "node-1", "device-b", "conn-a", 30*time.Second); err != nil || !claimed || previous != "" || lease.OwnerToken != "conn-a" {
			t.Fatalf("idempotent first claim: lease=%+v previous=%q claimed=%v err=%v", lease, previous, claimed, err)
		}
		lease, previous, claimed, err := store.ClaimRouteActivation(ctx, "rt-activation", "node-1", "device-b", "conn-b", 30*time.Second)
		if err != nil || !claimed || previous != "device-b" || lease.OwnerToken != "conn-b" {
			t.Fatalf("same-node supersession: lease=%+v previous=%q claimed=%v err=%v", lease, previous, claimed, err)
		}
		if updated, err := store.SetRouteActivationStatus(ctx, "rt-activation", "node-1", "device-b", "conn-a", "stale-status", now); err != nil || updated {
			t.Fatalf("stale status update: updated=%v err=%v", updated, err)
		}
		if removed, err := store.DeactivateRouteActivation(ctx, "rt-activation", "node-1", "device-b", "conn-a", "inactive", now); err != nil || removed {
			t.Fatalf("stale cleanup: removed=%v err=%v", removed, err)
		}
		if device, active, err := store.GetActiveRouteDevice(ctx, "rt-activation"); err != nil || !active || device != "device-b" {
			t.Fatalf("successor binding: device=%q active=%v err=%v", device, active, err)
		}
		activationAt := time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)
		if updated, err := store.SetRouteActivationStatus(ctx, "rt-activation", "node-1", "device-b", "conn-b", "active", activationAt); err != nil || !updated {
			t.Fatalf("current status update: updated=%v err=%v", updated, err)
		}
		afterStatus, found, err := store.GetIntegrationRoute(ctx, "rt-activation")
		if err != nil || !found || afterStatus == nil {
			t.Fatalf("load after status: route=%+v found=%v err=%v", afterStatus, found, err)
		}
		if updated, err := store.SetRouteActivationStatus(ctx, "rt-activation", "node-1", "device-b", "conn-b", "active", activationAt); err != nil || !updated {
			t.Fatalf("idempotent status update: updated=%v err=%v", updated, err)
		}
		afterStatusRetry, _, err := store.GetIntegrationRoute(ctx, "rt-activation")
		if err != nil || afterStatusRetry.Version != afterStatus.Version {
			t.Fatalf("idempotent status changed version: before=%d after=%d err=%v", afterStatus.Version, afterStatusRetry.Version, err)
		}
		stale, found, err := store.GetIntegrationRoute(ctx, "rt-activation")
		if err != nil || !found || stale == nil {
			t.Fatalf("load stale route: route=%+v found=%v err=%v", stale, found, err)
		}
		if removed, err := store.DeactivateRouteActivation(ctx, "rt-activation", "node-1", "device-b", "conn-b", "provisioned", now); err != nil || !removed {
			t.Fatalf("current cleanup: removed=%v err=%v", removed, err)
		}
		afterDeactivate, _, err := store.GetIntegrationRoute(ctx, "rt-activation")
		if err != nil {
			t.Fatal(err)
		}
		if removed, err := store.DeactivateRouteActivation(ctx, "rt-activation", "node-1", "device-b", "conn-b", "provisioned", now); err != nil || !removed {
			t.Fatalf("idempotent current cleanup: removed=%v err=%v", removed, err)
		}
		afterDeactivateRetry, _, err := store.GetIntegrationRoute(ctx, "rt-activation")
		if err != nil || afterDeactivateRetry.Version != afterDeactivate.Version {
			t.Fatalf("idempotent cleanup changed version: before=%d after=%d err=%v", afterDeactivate.Version, afterDeactivateRetry.Version, err)
		}
		// A still-open tunnel may reactivate the same route after deactivating
		// it. The generation token is unchanged, but the status tuple is a new
		// durable outcome and must not be mistaken for a retry of the first
		// activation.
		if _, _, claimed, err := store.ClaimRouteActivation(ctx, "rt-activation", "node-1", "device-b", "conn-b", 30*time.Second); err != nil || !claimed {
			t.Fatalf("same-generation reclaim: claimed=%v err=%v", claimed, err)
		}
		reclaimed, _, err := store.GetIntegrationRoute(ctx, "rt-activation")
		if err != nil || reclaimed.Version != afterDeactivate.Version+1 || reclaimed.Status == "active" || reclaimed.ActivationStatusToken != "conn-b" {
			t.Fatalf("same-generation reclaim did not persist pending activation: before=%+v pending=%+v err=%v", afterDeactivate, reclaimed, err)
		}
		reactivationAt := time.Now().UTC().Add(2 * time.Second).Format(time.RFC3339Nano)
		if updated, err := store.SetRouteActivationStatus(ctx, "rt-activation", "node-1", "device-b", "conn-b", "active", reactivationAt); err != nil || !updated {
			t.Fatalf("same-generation reactivation: updated=%v err=%v", updated, err)
		}
		reactivated, _, err := store.GetIntegrationRoute(ctx, "rt-activation")
		if err != nil || reactivated.Status != "active" || reactivated.UpdatedAt != reactivationAt || reactivated.Version != afterDeactivate.Version+2 {
			t.Fatalf("same-generation reactivation was not persisted exactly: before=%+v after=%+v err=%v", afterDeactivate, reactivated, err)
		}
		finalDeactivateAt := time.Now().UTC().Add(3 * time.Second).Format(time.RFC3339Nano)
		if removed, err := store.DeactivateRouteActivation(ctx, "rt-activation", "node-1", "device-b", "conn-b", "provisioned", finalDeactivateAt); err != nil || !removed {
			t.Fatalf("final cleanup: removed=%v err=%v", removed, err)
		}
		stale.Status = "active"
		if err := store.SaveIntegrationRoute(ctx, stale); !errors.Is(err, ErrRouteVersionConflict) {
			t.Fatalf("stale route save: want version conflict, got %v", err)
		}
		if _, active, err := store.GetActiveRouteDevice(ctx, "rt-activation"); err != nil || active {
			t.Fatalf("binding survived current cleanup: active=%v err=%v", active, err)
		}
		if _, leased, err := store.GetRouteLease(ctx, "rt-activation"); err != nil || leased {
			t.Fatalf("lease survived current cleanup: leased=%v err=%v", leased, err)
		}
		route, found, err := store.GetIntegrationRoute(ctx, "rt-activation")
		if err != nil || !found || route == nil || route.Status != "provisioned" {
			t.Fatalf("route status after cleanup: route=%+v found=%v err=%v", route, found, err)
		}
	})
}

func TestStoreRouteActivationExpiredExactClaimRefreshes(t *testing.T) {
	runForEachStore(t, "RouteActivationExpiredExactClaim", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		now := time.Now().UTC().Format(time.RFC3339Nano)
		if err := store.SaveIntegrationRoute(ctx, &integrationRoute{
			RouteID: "rt-expired-activation", OwnerUID: "owner", DeviceID: "device",
			InterfaceType: "test", TokenAuthMode: "path", Status: "provisioned",
			CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
		if _, _, claimed, err := store.ClaimRouteActivation(ctx, "rt-expired-activation", "node", "device", "tun:old-epoch:1", 10*time.Millisecond); err != nil || !claimed {
			t.Fatalf("initial claim: claimed=%v err=%v", claimed, err)
		}
		time.Sleep(25 * time.Millisecond)
		if updated, err := store.SetRouteActivationStatus(ctx, "rt-expired-activation", "node", "device", "tun:old-epoch:1", "active", now); err != nil || updated {
			t.Fatalf("expired lease authorized status: updated=%v err=%v", updated, err)
		}
		lease, _, claimed, err := store.ClaimRouteActivation(ctx, "rt-expired-activation", "node", "device", "tun:new-epoch:1", time.Second)
		if err != nil || !claimed || lease.OwnerToken != "tun:new-epoch:1" || time.Until(lease.ExpiresAt) < 500*time.Millisecond {
			t.Fatalf("fresh epoch did not replace expired generation: lease=%+v claimed=%v err=%v", lease, claimed, err)
		}
	})
}

func TestRedisRouteRenewReadbackRequiresExactAttempt(t *testing.T) {
	store, ok := redisFactory(t).(*RedisStateStore)
	if !ok {
		t.Fatal("redis factory did not return RedisStateStore")
	}
	ctx := context.Background()
	lease, _, claimed, err := store.ClaimRouteActivation(ctx, "rt-renew-attempt", "node", "device", "tun:epoch:1", 5*time.Second)
	if err != nil || !claimed {
		t.Fatalf("claim: lease=%+v claimed=%v err=%v", lease, claimed, err)
	}
	store.agentFenceRDB.AddHook(&rejectRenewBeforeExecutionHook{})
	renewedLease, renewed, err := store.RenewRouteActivationLease(ctx, "rt-renew-attempt", "node", "tun:epoch:1", 30*time.Second)
	if err == nil || renewed {
		t.Fatalf("unexecuted renew was recovered as success: lease=%+v renewed=%v err=%v", renewedLease, renewed, err)
	}
	current, found, getErr := store.GetRouteLease(ctx, "rt-renew-attempt")
	if getErr != nil || !found || current.RenewalAttempt != "" || current.ExpiresAt.Sub(lease.ExpiresAt) > time.Second {
		t.Fatalf("unexecuted renew changed lease: before=%+v after=%+v found=%v err=%v", lease, current, found, getErr)
	}
}

func TestTunnelConnectionIDIncludesProcessEpoch(t *testing.T) {
	if oldID, newID := tunnelConnectionID("old-epoch", 1), tunnelConnectionID("new-epoch", 1); oldID == newID {
		t.Fatalf("process epochs reused a tunnel generation: %q", oldID)
	}
}

// ── Idempotency Key Tests ────────────────────────────────────────────

func TestStoreIdempotencyKey(t *testing.T) {
	runForEachStore(t, "IdempotencyKey", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		ok, err := store.CheckAndReserveIdempotencyKey(ctx, "k1", 5*time.Minute)
		if err != nil || !ok {
			t.Fatalf("first reserve: ok=%v err=%v", ok, err)
		}
		ok, err = store.CheckAndReserveIdempotencyKey(ctx, "k1", 5*time.Minute)
		if err != nil {
			t.Fatalf("second reserve err: %v", err)
		}
		if ok {
			t.Fatal("expected second reserve to return false (duplicate)")
		}
		_, _ = store.ReleaseIdempotencyKey(ctx, "k1", "1")
		ok, _ = store.CheckAndReserveIdempotencyKey(ctx, "k1", 5*time.Minute)
		if !ok {
			t.Fatal("expected reserve after release to succeed")
		}
	})
}

// ── IDs with colons ──────────────────────────────────────────────────

func TestStoreIDsWithColons(t *testing.T) {
	runForEachStore(t, "IDsWithColons", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		// IDs with colons are valid per validateID
		store.SaveDevice(ctx, deviceRecord{DeviceID: "dev:abc:123", OwnerUID: "alice"})
		dev, ok, err := store.GetDevice(ctx, "dev:abc:123")
		if err != nil || !ok {
			t.Fatalf("GetDevice with colon ID: ok=%v err=%v", ok, err)
		}
		if dev.DeviceID != "dev:abc:123" {
			t.Fatalf("expected dev:abc:123, got %s", dev.DeviceID)
		}

		// List should include it
		all, err := store.ListDevices(ctx)
		if err != nil {
			t.Fatalf("ListDevices: %v", err)
		}
		if len(all) != 1 {
			t.Fatalf("expected 1 device in list, got %d", len(all))
		}

		// Count should include it
		count, err := store.CountDevices(ctx)
		if err != nil {
			t.Fatalf("CountDevices: %v", err)
		}
		if count != 1 {
			t.Fatalf("expected count 1, got %d", count)
		}

		// Session with colon ID
		store.CreateSession(ctx, &sessionState{SessionID: "sess:x:y", DeviceID: "dev:abc:123"})
		sess, ok, _ := store.GetSession(ctx, "sess:x:y")
		if !ok || sess.SessionID != "sess:x:y" {
			t.Fatalf("session with colon ID not found")
		}
		sessions, _ := store.ListSessions(ctx)
		if len(sessions) != 1 {
			t.Fatalf("expected 1 session, got %d", len(sessions))
		}
		sc, _ := store.CountSessions(ctx)
		if sc != 1 {
			t.Fatalf("expected session count 1, got %d", sc)
		}
	})
}

// ── Count Tests ──────────────────────────────────────────────────────

func TestStoreCounts(t *testing.T) {
	runForEachStore(t, "Counts", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		store.SaveDevice(ctx, deviceRecord{DeviceID: "d1", OwnerUID: "alice"})
		store.SaveDevice(ctx, deviceRecord{DeviceID: "d2", OwnerUID: "bob"})
		store.CreateSession(ctx, &sessionState{SessionID: "s1"})
		store.SaveShareGrant(ctx, &shareGrant{GrantID: "g1", DeviceID: "d1", OwnerUID: "alice"})
		store.SaveIntegrationRoute(ctx, &integrationRoute{RouteID: "rt1", OwnerUID: "alice"})

		dc, _ := store.CountDevices(ctx)
		sc, _ := store.CountSessions(ctx)
		gc, _ := store.CountShareGrants(ctx)
		rc, _ := store.CountIntegrationRoutes(ctx)
		if dc != 2 {
			t.Fatalf("expected 2 devices, got %d", dc)
		}
		if sc != 1 {
			t.Fatalf("expected 1 session, got %d", sc)
		}
		if gc != 1 {
			t.Fatalf("expected 1 grant, got %d", gc)
		}
		if rc != 1 {
			t.Fatalf("expected 1 route, got %d", rc)
		}
	})
}
