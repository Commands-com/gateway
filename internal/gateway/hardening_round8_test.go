package gateway

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
)

// Spec 57 final gateway resource/race hardening regressions.

type cancelDeleteInterleaveStore struct {
	StateStore
	entered chan struct{}
	proceed chan struct{}
	done    chan bool
}

func (s *cancelDeleteInterleaveStore) DeleteSessionIfUnchanged(ctx context.Context, sessionID, expectedStatus string, expectedVersion, expectedUpdatedAt int64) (bool, error) {
	close(s.entered)
	<-s.proceed
	deleted, err := s.StateStore.DeleteSessionIfUnchanged(ctx, sessionID, expectedStatus, expectedVersion, expectedUpdatedAt)
	s.done <- deleted
	return deleted, err
}

func TestPresenceGenerationPreventsOldSameNodeTeardown(t *testing.T) {
	first := newAgentConnectionID()
	second := newAgentConnectionID()
	if first == second || !strings.Contains(first, ":"+relayNonce+":") || !strings.Contains(second, ":"+relayNonce+":") {
		t.Fatalf("agent connection ids lack a unique process epoch: %q %q", first, second)
	}
	runForEachStore(t, "PresenceGeneration", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: "presence-device", OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		if _, _, err := store.ClaimAgentOwnership(ctx, "presence-device", "owner", "same-node", "old-conn", time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := store.SetDeviceOnline(ctx, "presence-device", "same-node", "old-conn", now, time.Minute); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.ClaimAgentOwnership(ctx, "presence-device", "owner", "same-node", "new-conn", time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := store.SetDeviceOnline(ctx, "presence-device", "same-node", "new-conn", now.Add(10*time.Second), time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := store.TouchDevicePresence(ctx, "presence-device", "same-node", "old-conn", now.Add(20*time.Second), time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := store.SetDeviceOffline(ctx, "presence-device", "same-node", "old-conn"); err != nil {
			t.Fatal(err)
		}
		got, found, err := store.GetDevice(ctx, "presence-device")
		if err != nil || !found {
			t.Fatalf("GetDevice: found=%v err=%v", found, err)
		}
		if !got.Connected || got.ConnectedConnID != "new-conn" || got.LastSeenAt != now.Add(10*time.Second).Unix() {
			t.Fatalf("old generation changed replacement presence: %+v", got)
		}
	})
}

func TestTerminalSessionsReleaseRequesterLimitWhileRemainingRetained(t *testing.T) {
	runForEachStore(t, "TerminalRequesterLimit", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: "cancel-cap-device", OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		makeSession := func(id, status string) *sessionState {
			return &sessionState{SessionID: id, DeviceID: "cancel-cap-device", RequesterUID: "requester", OwnerUID: "owner", Status: status, Version: 1}
		}
		for _, id := range []string{"cancel-cap-1", "cancel-cap-2"} {
			created, err := store.CreateSessionWithRequesterLimit(ctx, makeSession(id, "pending_agent_ack"), 2)
			if err != nil || !created {
				t.Fatalf("create %s: created=%v err=%v", id, created, err)
			}
		}
		if created, err := store.CreateSessionWithRequesterLimit(ctx, makeSession("cancel-cap-blocked", "pending_agent_ack"), 2); created || !errors.Is(err, ErrSessionLimitExceeded) {
			t.Fatalf("live sessions escaped requester cap: created=%v err=%v", created, err)
		}
		if _, err := store.UpdateSession(ctx, "cancel-cap-1", func(sess *sessionState) error {
			sess.Status = sessionStatusCancelled
			sess.UpdatedAt++
			return nil
		}); err != nil {
			t.Fatalf("cancel live session: %v", err)
		}
		if created, err := store.CreateSessionWithRequesterLimit(ctx, makeSession("cancel-cap-3", "pending_agent_ack"), 2); err != nil || !created {
			t.Fatalf("terminal transition did not release requester slot: created=%v err=%v", created, err)
		}
		if _, found, err := store.GetSession(ctx, "cancel-cap-1"); err != nil || !found {
			t.Fatalf("slot release deleted retained cancel record: found=%v err=%v", found, err)
		}
		// Handshake errors are terminal for requester capacity too, even though
		// the durable record remains available to the client.
		if _, err := store.UpdateSession(ctx, "cancel-cap-2", func(sess *sessionState) error {
			sess.Status = "agent_error"
			sess.UpdatedAt++
			return nil
		}); err != nil {
			t.Fatalf("record agent error: %v", err)
		}
		if created, err := store.CreateSessionWithRequesterLimit(ctx, makeSession("cancel-cap-4", "pending_agent_connection"), 2); err != nil || !created {
			t.Fatalf("agent_error did not release requester slot: created=%v err=%v", created, err)
		}
	})
}

func TestRetainedSessionsHaveHardPerDeviceCap(t *testing.T) {
	runForEachStore(t, "RetainedDeviceCap", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: "retained-cap-device", OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < maxRetainedSessionsPerDevice; i++ {
			created, err := store.CreateSession(ctx, &sessionState{
				SessionID: fmt.Sprintf("retained-cap-session-%d", i), DeviceID: "retained-cap-device",
				RequesterUID: fmt.Sprintf("requester-%d", i), OwnerUID: "owner", Status: sessionStatusCancelled, Version: 1,
			})
			if err != nil || !created {
				t.Fatalf("create retained session %d: created=%v err=%v", i, created, err)
			}
		}
		over := &sessionState{
			SessionID: "retained-cap-session-over", DeviceID: "retained-cap-device",
			RequesterUID: "requester-over", OwnerUID: "owner", Status: sessionStatusCancelled, Version: 1,
		}
		if created, err := store.CreateSession(ctx, over); created || !errors.Is(err, ErrDeviceRetainedSessionLimitExceeded) {
			t.Fatalf("per-device retained cap bypassed: created=%v err=%v", created, err)
		}
		if err := store.DeleteSession(ctx, "retained-cap-session-0"); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, over); err != nil || !created {
			t.Fatalf("deletion did not release retained device slot: created=%v err=%v", created, err)
		}
	})
}

func TestDuplicateCancelIsVersionStableAndDeadlineCoalesced(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	ctx := context.Background()
	if err := h.store.SaveSession(ctx, &sessionState{
		SessionID: "duplicate-cancel", DeviceID: "cancel-device", RequesterUID: "requester",
		Status: sessionStatusCancelled, Version: 7, UpdatedAt: 123, CancelledAt: 123,
	}); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		already, err := h.markSessionCancelled(ctx, "duplicate-cancel")
		if err != nil || !already {
			t.Fatalf("duplicate cancel: already=%v err=%v", already, err)
		}
		h.enqueueCancelDeadline("duplicate-cancel", time.Now().Add(time.Hour), true)
	}
	state, _, err := h.store.GetSession(ctx, "duplicate-cancel")
	if err != nil {
		t.Fatal(err)
	}
	if state.Version != 7 || state.UpdatedAt != 123 {
		t.Fatalf("duplicate cancel churned record: %+v", state)
	}
	h.cancelScheduleMu.Lock()
	queued := len(h.cancelScheduleBySession)
	heapLen := len(h.cancelScheduleHeap)
	h.cancelScheduleMu.Unlock()
	if queued != 1 || heapLen != 1 {
		t.Fatalf("cancel deadlines not coalesced: map=%d heap=%d", queued, heapLen)
	}
}

func TestDuplicateCancelCannotStrandCleanupAfterTimerSnapshot(t *testing.T) {
	base := NewInMemoryStateStore()
	store := &cancelDeleteInterleaveStore{
		StateStore: base,
		entered:    make(chan struct{}),
		proceed:    make(chan struct{}),
		done:       make(chan bool, 1),
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	ctx := context.Background()
	if err := base.SaveSession(ctx, &sessionState{
		SessionID: "cancel-delete-race", DeviceID: "cancel-device", RequesterUID: "requester",
		Status: sessionStatusCancelled, Version: 4, UpdatedAt: 100, CancelledAt: 100,
	}); err != nil {
		t.Fatal(err)
	}
	h.scheduleCancelledSessionCleanupAfter("cancel-delete-race", 0)
	select {
	case <-store.entered:
	case <-time.After(time.Second):
		t.Fatal("cleanup did not reach conditional delete")
	}
	// This lands after the cleanup worker captured version 4 but before the
	// conditional delete. It must be a true no-op, so the old snapshot remains
	// valid and no 24-hour sweep is needed to recover the tombstone.
	if already, err := h.markSessionCancelled(ctx, "cancel-delete-race"); err != nil || !already {
		t.Fatalf("interleaved duplicate cancel: already=%v err=%v", already, err)
	}
	close(store.proceed)
	select {
	case deleted := <-store.done:
		if !deleted {
			t.Fatal("duplicate cancel invalidated cleanup snapshot")
		}
	case <-time.After(time.Second):
		t.Fatal("conditional cleanup did not finish")
	}
	if _, found, err := base.GetSession(ctx, "cancel-delete-race"); err != nil || found {
		t.Fatalf("cancel tombstone was stranded: found=%v err=%v", found, err)
	}
}

func TestAgentOwnershipFenceSerializesReplacementAndRejectsStaleAppend(t *testing.T) {
	runForEachStore(t, "AgentOwnershipFence", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: "fence-device", OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.ClaimAgentOwnership(ctx, "fence-device", "owner", "node", "old", time.Minute); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, &sessionState{
			SessionID: "fence-session", DeviceID: "fence-device", OwnerUID: "owner", HandshakeID: "fence-handshake",
			Status: "agent_acknowledged", Version: 1,
		}); err != nil || !created {
			t.Fatalf("create session: created=%v err=%v", created, err)
		}
		lease, valid, err := store.AcquireAgentOwnershipFence(ctx, "fence-device", "owner", "node", "old")
		if err != nil || !valid {
			t.Fatalf("acquire old fence: valid=%v err=%v", valid, err)
		}
		claimDone := make(chan error, 1)
		go func() {
			_, _, claimErr := store.ClaimAgentOwnership(context.Background(), "fence-device", "owner", "node", "new", time.Minute)
			claimDone <- claimErr
		}()
		select {
		case claimErr := <-claimDone:
			_, _ = lease.Release()
			t.Fatalf("replacement crossed held fence: %v", claimErr)
		case <-time.After(30 * time.Millisecond):
		}
		if held, err := lease.Release(); err != nil || !held {
			t.Fatalf("release old fence: held=%v err=%v", held, err)
		}
		staleFenceToken := lease.Token()
		select {
		case claimErr := <-claimDone:
			if claimErr != nil {
				t.Fatalf("replacement claim: %v", claimErr)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("replacement claim did not resume after fence release")
		}

		fenced := store.(AgentFencedEventStore)
		if _, _, err := fenced.AppendSessionEventAndAdvanceAgentSeqFenced(ctx,
			"fence-session", "fence-device", "fence-handshake", 1, []byte("stale"), 64, 1,
			"owner", "node", "old", staleFenceToken); !errors.Is(err, ErrAgentOwnershipFenceLost) {
			t.Fatalf("stale generation appended after replacement: %v", err)
		}
		newLease, valid, err := store.AcquireAgentOwnershipFence(ctx, "fence-device", "owner", "node", "new")
		if err != nil || !valid {
			t.Fatalf("acquire replacement fence: valid=%v err=%v", valid, err)
		}
		defer func() { _, _ = newLease.Release() }()
		if _, _, err := fenced.AppendSessionEventAndAdvanceAgentSeqFenced(ctx,
			"fence-session", "fence-device", "fence-handshake", 1, []byte("fresh"), 64, 1,
			"owner", "node", "new", newLease.Token()); err != nil {
			t.Fatalf("replacement generation append: %v", err)
		}
	})
}

func TestOutboundWriteHoldsExactGenerationFence(t *testing.T) {
	runForEachStore(t, "OutboundGenerationFence", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: "outbound-device", OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.ClaimAgentOwnership(ctx, "outbound-device", "owner", "outbound-node", "old", time.Minute); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, &sessionState{
			SessionID: "outbound-session", DeviceID: "outbound-device", OwnerUID: "owner", Status: "agent_acknowledged", Version: 1,
		}); err != nil || !created {
			t.Fatalf("create session: created=%v err=%v", created, err)
		}
		h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "outbound-node"})
		t.Cleanup(h.Close)
		conn := &agentConn{
			deviceID: "outbound-device", ownerUID: "owner", connID: "old",
			enforceOwnership: true, lastLivenessRenewAt: time.Now().UTC(),
		}
		conn.ready.Store(true)
		h.mu.Lock()
		h.agents["outbound-device"] = conn
		h.mu.Unlock()
		writeEntered := make(chan struct{})
		allowWrite := make(chan struct{})
		writeCount := 0
		h.agentWriteFn = func(*agentConn, map[string]any) error {
			writeCount++
			close(writeEntered)
			<-allowWrite
			return nil
		}
		sendDone := make(chan error, 1)
		go func() {
			sendDone <- h.sendToAgentForSession(context.Background(), "outbound-session", map[string]any{"type": "session.message"})
		}()
		select {
		case <-writeEntered:
		case <-time.After(time.Second):
			t.Fatal("outbound write did not start")
		}
		claimDone := make(chan error, 1)
		go func() {
			_, _, err := store.ClaimAgentOwnership(context.Background(), "outbound-device", "owner", "outbound-node", "new", time.Minute)
			claimDone <- err
		}()
		select {
		case err := <-claimDone:
			t.Fatalf("replacement crossed active outbound write fence: %v", err)
		case <-time.After(30 * time.Millisecond):
		}
		close(allowWrite)
		if err := <-sendDone; err != nil {
			t.Fatalf("fenced outbound write failed: %v", err)
		}
		select {
		case err := <-claimDone:
			if err != nil {
				t.Fatalf("replacement claim failed: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("replacement claim did not resume")
		}
		if err := h.sendToAgentForSession(ctx, "outbound-session", map[string]any{"type": "session.message"}); err == nil {
			t.Fatal("stale outbound socket delivered after replacement")
		}
		if writeCount != 1 {
			t.Fatalf("stale outbound socket was written %d times", writeCount)
		}
	})
}

func TestSSESubscriberCapsAndRelease(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	var subs []*sseSubscriber
	for i := 0; i < maxSSESubscribersPerSession; i++ {
		sub, ok := h.subscribe("subscriber-cap-session", "subscriber-owner")
		if !ok {
			t.Fatalf("subscriber %d rejected before session cap", i)
		}
		subs = append(subs, sub)
	}
	if sub, ok := h.subscribe("subscriber-cap-session", "other-owner"); ok || sub != nil {
		t.Fatal("per-session subscriber cap was bypassed")
	}
	for _, sub := range subs {
		h.unsubscribe("subscriber-cap-session", sub)
	}
	h.mu.RLock()
	remaining := h.subscriberCountTotal
	_, uidRemaining := h.subscriberCountByUID["subscriber-owner"]
	h.mu.RUnlock()
	if remaining != 0 || uidRemaining {
		t.Fatalf("unsubscribe leaked subscriber accounting: total=%d uid=%v", remaining, uidRemaining)
	}

	h.mu.Lock()
	h.subscriberCountByUID["uid-at-cap"] = maxSSESubscribersPerUID
	h.subscriberCountTotal = maxSSESubscribersPerUID
	h.mu.Unlock()
	if _, ok := h.subscribe("uid-cap-session", "uid-at-cap"); ok {
		t.Fatal("per-UID subscriber cap was bypassed")
	}
	h.mu.Lock()
	delete(h.subscriberCountByUID, "uid-at-cap")
	h.subscriberCountTotal = maxSSESubscribersGlobal
	h.mu.Unlock()
	if _, ok := h.subscribe("global-cap-session", "fresh-uid"); ok {
		t.Fatal("global subscriber cap was bypassed")
	}
}

func TestMemoryIdempotencyAndPoisonCapsFailClosedAndExpire(t *testing.T) {
	ctx := context.Background()
	store := NewInMemoryStateStore()
	store.maxIdempotencyGlobal = 3
	store.maxIdempotencyPerRequester = 2
	store.maxIdempotencyPerSession = 2
	reserve := func(key, session, requester string) error {
		_, _, err := store.ReserveIdempotencyAttemptScoped(ctx, key, "attempt", session, requester, time.Hour)
		return err
	}
	if err := reserve("k1", "s1", "u1"); err != nil {
		t.Fatal(err)
	}
	if err := reserve("k2", "s1", "u1"); err != nil {
		t.Fatal(err)
	}
	if err := reserve("k3", "s2", "u1"); !errors.Is(err, ErrStateCapacityExceeded) {
		t.Fatalf("requester cap did not fail closed: %v", err)
	}
	if err := reserve("k3", "s1", "u2"); !errors.Is(err, ErrStateCapacityExceeded) {
		t.Fatalf("session cap did not fail closed: %v", err)
	}
	if err := reserve("k3", "s2", "u2"); err != nil {
		t.Fatal(err)
	}
	if err := reserve("k4", "s3", "u3"); !errors.Is(err, ErrStateCapacityExceeded) {
		t.Fatalf("global cap did not fail closed: %v", err)
	}
	store.mu.Lock()
	for key, entry := range store.idempotencyKeys {
		entry.expiry = time.Now().Add(-time.Second)
		store.idempotencyKeys[key] = entry
	}
	store.mu.Unlock()
	if err := store.SweepExpiredIdempotencyKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if err := reserve("k4", "s3", "u3"); err != nil {
		t.Fatalf("expired idempotency keys did not release capacity: %v", err)
	}

	poison := NewInMemoryStateStore()
	poison.maxPoisonedSeqGlobal = 2
	if err := poison.PoisonSeq(ctx, "poison-session", 1, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := poison.PoisonSeq(ctx, "poison-session", 2, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := poison.PoisonSeq(ctx, "poison-session", 3, time.Hour); !errors.Is(err, ErrStateCapacityExceeded) {
		t.Fatalf("poison cap did not fail closed: %v", err)
	}
	poison.mu.Lock()
	for key := range poison.poisonedSeqs {
		poison.poisonedSeqs[key] = time.Now().Add(-time.Second)
	}
	poison.mu.Unlock()
	if err := poison.SweepExpiredIdempotencyKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if err := poison.PoisonSeq(ctx, "poison-session", 3, time.Hour); err != nil {
		t.Fatalf("expired poison guards did not release capacity: %v", err)
	}
}

func TestAgentInboundLimiterIsSharedAndBounded(t *testing.T) {
	now := time.Unix(100, 0)
	cardinality := newAgentInboundLimiter(3)
	if !cardinality.allow("cardinality-device-1", "cardinality-owner-1", 1, now) {
		t.Fatal("initial cardinality admission rejected")
	}
	if cardinality.allow("cardinality-device-2", "cardinality-owner-2", 1, now) {
		t.Fatal("two new scopes crossed hard limiter cardinality")
	}
	if got := len(cardinality.devices) + len(cardinality.owners); got != 2 {
		t.Fatalf("failed cardinality admission mutated scope maps: %d", got)
	}
	local := newAgentInboundLimiter(2)
	if !local.allow("old-device", "old-owner", 1, now) {
		t.Fatal("initial local admission rejected")
	}
	if !local.allow("new-device", "new-owner", 1, now.Add(time.Second)) {
		t.Fatal("expired scopes were not pruned at the hard map bound")
	}
	if local.allow("new-device", "new-owner", agentInboundBytesPerDevice+1, now.Add(time.Second)) {
		t.Fatal("device inbound byte cap was bypassed")
	}

	ownerFrames := newAgentInboundLimiter(1_000)
	for device := 0; device < agentInboundFramesPerOwner/agentInboundFramesPerDevice; device++ {
		for frame := 0; frame < agentInboundFramesPerDevice; frame++ {
			if !ownerFrames.allow(fmt.Sprintf("owner-frame-device-%d", device), "owner-frame-cap", 1, now) {
				t.Fatalf("owner frame admission rejected early at device=%d frame=%d", device, frame)
			}
		}
	}
	if ownerFrames.allow("owner-frame-device-over", "owner-frame-cap", 1, now) {
		t.Fatal("owner inbound frame cap was bypassed")
	}

	globalFrames := newAgentInboundLimiter(1_000)
	for owner := 0; owner < agentInboundFramesGlobal/agentInboundFramesPerOwner; owner++ {
		for device := 0; device < agentInboundFramesPerOwner/agentInboundFramesPerDevice; device++ {
			for frame := 0; frame < agentInboundFramesPerDevice; frame++ {
				if !globalFrames.allow(
					fmt.Sprintf("global-frame-device-%d-%d", owner, device), fmt.Sprintf("global-frame-owner-%d", owner), 1, now,
				) {
					t.Fatalf("global frame admission rejected early at owner=%d device=%d frame=%d", owner, device, frame)
				}
			}
		}
	}
	if globalFrames.allow("global-frame-device-over", "global-frame-owner-over", 1, now) {
		t.Fatal("global inbound frame cap was bypassed")
	}

	ownerBytes := newAgentInboundLimiter(1_000)
	for device := 0; device < int(agentInboundBytesPerOwner/agentInboundBytesPerDevice); device++ {
		if !ownerBytes.allow(fmt.Sprintf("owner-byte-device-%d", device), "owner-byte-cap", agentInboundBytesPerDevice, now) {
			t.Fatalf("owner byte admission rejected early at device=%d", device)
		}
	}
	if ownerBytes.allow("owner-byte-device-over", "owner-byte-cap", 1, now) {
		t.Fatal("owner inbound byte cap was bypassed")
	}

	globalBytes := newAgentInboundLimiter(1_000)
	ownerCount := int(agentInboundBytesGlobal / agentInboundBytesPerOwner)
	devicesPerOwner := int(agentInboundBytesPerOwner / agentInboundBytesPerDevice)
	for owner := 0; owner < ownerCount; owner++ {
		for device := 0; device < devicesPerOwner; device++ {
			if !globalBytes.allow(
				fmt.Sprintf("global-byte-device-%d-%d", owner, device), fmt.Sprintf("global-byte-owner-%d", owner), agentInboundBytesPerDevice, now,
			) {
				t.Fatalf("global byte admission rejected early at owner=%d device=%d", owner, device)
			}
		}
	}
	if globalBytes.allow("global-byte-device-over", "global-byte-owner-over", 1, now) {
		t.Fatal("global inbound byte cap was bypassed")
	}

	rdb := newTestRedisClient(t)
	hA := newFollowupHandlerWithOptions(nil, HandlerOptions{RedisClient: rdb, NodeID: "inbound-a"})
	hB := newFollowupHandlerWithOptions(nil, HandlerOptions{RedisClient: rdb, NodeID: "inbound-b"})
	t.Cleanup(hA.Close)
	t.Cleanup(hB.Close)
	waitForFreshSecond()
	for i := 0; i < agentInboundFramesPerDevice; i++ {
		h := hA
		if i%2 == 1 {
			h = hB
		}
		if !h.allowAgentInboundFrame(context.Background(), "shared-device", "shared-owner", 1) {
			t.Fatalf("shared frame %d rejected before cap", i)
		}
	}
	if hA.allowAgentInboundFrame(context.Background(), "shared-device", "shared-owner", 1) {
		t.Fatal("cross-node device frame cap was bypassed")
	}
}

func setEventByteLimits(t *testing.T, store StateStore, device, owner, global int64) {
	t.Helper()
	switch concrete := store.(type) {
	case *InMemoryStateStore:
		concrete.maxEventBytesDevice = device
		concrete.maxEventBytesOwner = owner
		concrete.maxEventBytesGlobal = global
	case *RedisStateStore:
		concrete.maxEventBytesDevice = device
		concrete.maxEventBytesOwner = owner
		concrete.maxEventBytesGlobal = global
	default:
		t.Fatalf("unexpected store type %T", store)
	}
}

func TestRetainedEventAggregateAdmissionAndRelease(t *testing.T) {
	runForEachStore(t, "RetainedEventAggregate", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		setEventByteLimits(t, store, 10, 100, 100)
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: "event-device", OwnerUID: "event-owner"}); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"event-session-1", "event-session-2"} {
			if created, err := store.CreateSession(ctx, &sessionState{SessionID: id, DeviceID: "event-device", OwnerUID: "event-owner", Version: 1}); err != nil || !created {
				t.Fatalf("create %s: created=%v err=%v", id, created, err)
			}
		}
		if _, err := store.AppendSessionEvent(ctx, "event-session-1", []byte("123456"), 64); err != nil {
			t.Fatal(err)
		}
		if _, err := store.AppendSessionEvent(ctx, "event-session-2", []byte("12345"), 64); !errors.Is(err, ErrEventCapacityExceeded) {
			t.Fatalf("aggregate device byte cap bypassed: %v", err)
		}
		if err := store.DeleteSessionEvents(ctx, "event-session-1"); err != nil {
			t.Fatal(err)
		}
		if _, err := store.AppendSessionEvent(ctx, "event-session-2", []byte("12345"), 64); err != nil {
			t.Fatalf("cleanup did not release retained-byte accounting: %v", err)
		}
	})
}

func TestRetainedEventOwnerAndGlobalAdmission(t *testing.T) {
	runForEachStore(t, "RetainedEventOwnerGlobal", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		setEventByteLimits(t, store, 100, 10, 12)
		devices := []deviceRecord{
			{DeviceID: "owner-event-device-1", OwnerUID: "event-owner-a"},
			{DeviceID: "owner-event-device-2", OwnerUID: "event-owner-a"},
			{DeviceID: "owner-event-device-3", OwnerUID: "event-owner-b"},
		}
		for i, device := range devices {
			if err := store.SaveDevice(ctx, device); err != nil {
				t.Fatal(err)
			}
			if created, err := store.CreateSession(ctx, &sessionState{
				SessionID: fmt.Sprintf("owner-event-session-%d", i+1), DeviceID: device.DeviceID,
				OwnerUID: device.OwnerUID, Version: 1,
			}); err != nil || !created {
				t.Fatalf("create session %d: created=%v err=%v", i+1, created, err)
			}
		}
		if _, err := store.AppendSessionEvent(ctx, "owner-event-session-1", []byte("123456"), 64); err != nil {
			t.Fatal(err)
		}
		if _, err := store.AppendSessionEvent(ctx, "owner-event-session-2", []byte("12345"), 64); !errors.Is(err, ErrEventCapacityExceeded) {
			t.Fatalf("aggregate owner byte cap bypassed: %v", err)
		}
		if _, err := store.AppendSessionEvent(ctx, "owner-event-session-3", []byte("123456"), 64); err != nil {
			t.Fatalf("append at exact global cap: %v", err)
		}
		if _, err := store.AppendSessionEvent(ctx, "owner-event-session-3", []byte("x"), 64); !errors.Is(err, ErrEventCapacityExceeded) {
			t.Fatalf("aggregate global byte cap bypassed: %v", err)
		}
		if err := store.DeleteSessionEvents(ctx, "owner-event-session-1"); err != nil {
			t.Fatal(err)
		}
		if _, err := store.AppendSessionEvent(ctx, "owner-event-session-2", []byte("12345"), 64); err != nil {
			t.Fatalf("owner/global accounting was not released by cleanup: %v", err)
		}
	})
}

func TestRedisRetainedEventAccountingAdoptsLegacyStream(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	setEventByteLimits(t, store, 10, 100, 100)
	ctx := context.Background()
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: "legacy-event-device", OwnerUID: "legacy-owner"}); err != nil {
		t.Fatal(err)
	}
	if created, err := store.CreateSession(ctx, &sessionState{SessionID: "legacy-event-session", DeviceID: "legacy-event-device", OwnerUID: "legacy-owner", Version: 1}); err != nil || !created {
		t.Fatalf("create: created=%v err=%v", created, err)
	}
	if err := rdb.XAdd(ctx, &redis.XAddArgs{Stream: rKeyEvents + "legacy-event-session", Values: map[string]any{"data": "123456"}}).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendSessionEvent(ctx, "legacy-event-session", []byte("12345"), 64); !errors.Is(err, ErrEventCapacityExceeded) {
		t.Fatalf("legacy retained bytes were not adopted into aggregate cap: %v", err)
	}
	if _, err := store.AppendSessionEvent(ctx, "legacy-event-session", []byte("12345"), 1); err != nil {
		t.Fatalf("trimmed legacy stream could not be adopted: %v", err)
	}
	got, err := rdb.Get(ctx, rKeyEventBytesSession+"legacy-event-session").Int64()
	if err != nil || got != 5 {
		t.Fatalf("adopted session counter=%d err=%v, want 5", got, err)
	}
}

func TestHandshakeFieldsAndAgentErrorsAreBounded(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	ctx := context.Background()
	if err := h.store.SaveDevice(ctx, deviceRecord{DeviceID: "nonce-device", OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{
		"device_id": "nonce-device", "handshake_id": "nonce-handshake",
		"client_ephemeral_public_key": testX25519Public("nonce-key"),
		"client_session_nonce":        "not canonical base64",
	}
	mustDoJSON(t, app, "POST", "/gateway/v1/sessions/nonce-session/handshake/client-init", body, "owner", "owner@example.com", fiber.StatusBadRequest)
	body["client_session_nonce"] = base64.StdEncoding.EncodeToString(make([]byte, handshakeNonceBytes+1))
	mustDoJSON(t, app, "POST", "/gateway/v1/sessions/nonce-session/handshake/client-init", body, "owner", "owner@example.com", fiber.StatusBadRequest)
	if _, found, err := h.store.GetSession(ctx, "nonce-session"); err != nil || found {
		t.Fatalf("invalid nonce persisted a session: found=%v err=%v", found, err)
	}

	if err := h.store.SaveSession(ctx, &sessionState{
		SessionID: "agent-error-session", DeviceID: "nonce-device", HandshakeID: "agent-error-handshake",
		Status: "pending_agent_ack", Version: 1,
	}); err != nil {
		t.Fatal(err)
	}
	frame := map[string]any{"status": "error", "details": strings.Repeat("x", maxHandshakeErrorBytes*4)}
	if !h.processAgentHandshakeAckFrame(ctx, "nonce-device", "agent-error-session", "agent-error-handshake", frame,
		&agentConn{deviceID: "nonce-device", ownerUID: "owner", connID: "error-conn"}, nil, false) {
		t.Fatal("bounded agent error frame was not persisted")
	}
	state, _, err := h.store.GetSession(ctx, "agent-error-session")
	if err != nil {
		t.Fatal(err)
	}
	if len(state.LastError) > maxHandshakeErrorBytes || frame["error"] != state.LastError {
		t.Fatalf("unbounded or divergent agent error: record=%d frame=%v", len(state.LastError), frame["error"])
	}
	if _, present := frame["details"]; present {
		t.Fatal("unbounded details field survived canonicalization")
	}
}

func TestMalformedUsageRepliesAndTokensFailClosed(t *testing.T) {
	badTokens := []string{
		"0:1:1:1", "-2:0:0:0", "99:1:1:1", "1:-1:1:1", "1:2:1:1",
		"1:1:1:9000000000000001", "7:1", "1:-1",
	}
	for _, raw := range badTokens {
		if _, ok := parseReservationToken(raw); ok {
			t.Fatalf("malformed reservation token accepted: %q", raw)
		}
	}

	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{}, rdb, nil)
	t.Cleanup(svc.Close)
	svc.usageScript = &messageUsageScript{script: redis.NewScript(`return {0, 1, 1, 1}`)}
	if _, _, err := svc.tryConsumeMessage(context.Background(), "usage-user", 1, 100, ""); !errors.Is(err, ErrUsageUnavailable) || !isAmbiguousUsageError(err) {
		t.Fatalf("SKIPPED direct reserve did not fail closed: %v", err)
	}
	svc.usageScript = &messageUsageScript{script: redis.NewScript(`return {99, 1, 1, 1}`)}
	if _, _, err := svc.tryConsumeMessage(context.Background(), "usage-user", 1, 100, ""); !errors.Is(err, ErrUsageUnavailable) || !isAmbiguousUsageError(err) {
		t.Fatalf("unknown direct reserve code did not fail closed: %v", err)
	}
	svc.attachmentScript = redis.NewScript(`return {7, 1}`)
	if _, _, err := svc.tryConsumeAttachmentBytes(context.Background(), "usage-user", 1, 100, ""); !errors.Is(err, ErrUsageUnavailable) || !isAmbiguousUsageError(err) {
		t.Fatalf("unknown attachment reserve code did not fail closed: %v", err)
	}
	svc.refundScript = redis.NewScript(`return {1, 1, 1, 0, 99}`)
	if err := svc.refundUsage(context.Background(), &usageReservation{
		UserID: "usage-user", Day: "2026-08-28", Delta: 1, Token: "refund-token",
	}, nil); !errors.Is(err, ErrUsageUnavailable) || !isAmbiguousUsageError(err) {
		t.Fatalf("malformed refund reply did not fail closed: %v", err)
	}
}

func TestRelayAdmissionAndBusPayloadAreHardBounded(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	release, ok := h.tryAcquireSessionRelayGate("relay-session", "relay-device", "relay-owner", 1)
	if !ok {
		t.Fatal("initial relay slot rejected")
	}
	if _, ok := h.tryAcquireSessionRelayGate("relay-session", "relay-device", "relay-owner", 1); ok {
		t.Fatal("same-session relay waiter was queued")
	}
	release()

	var releases []func()
	for i := 0; i < maxRelayInflightPerDevice; i++ {
		release, ok := h.tryAcquireSessionRelayGate(fmt.Sprintf("device-relay-%d", i), "bounded-device", "bounded-owner", maxRelayBytesPerDevice/int64(maxRelayInflightPerDevice))
		if !ok {
			t.Fatalf("device relay %d rejected before exact bound", i)
		}
		releases = append(releases, release)
	}
	if _, ok := h.tryAcquireSessionRelayGate("device-relay-over", "bounded-device", "bounded-owner", 1); ok {
		t.Fatal("device relay count/byte bound was bypassed")
	}
	for _, release := range releases {
		release()
	}
	if h.relayBytesTotal != 0 || len(h.relayGates) != 0 {
		t.Fatalf("relay release leaked accounting: bytes=%d gates=%d", h.relayBytesTotal, len(h.relayGates))
	}

	releases = releases[:0]
	for i := 0; i < maxRelayInflightPerOwner; i++ {
		release, ok := h.tryAcquireSessionRelayGate(
			fmt.Sprintf("owner-relay-%d", i), fmt.Sprintf("owner-device-%d", i), "relay-owner-cap",
			maxRelayBytesPerOwner/int64(maxRelayInflightPerOwner),
		)
		if !ok {
			t.Fatalf("owner relay %d rejected before exact count/byte bound", i)
		}
		releases = append(releases, release)
	}
	if _, ok := h.tryAcquireSessionRelayGate("owner-relay-over", "owner-device-over", "relay-owner-cap", 1); ok {
		t.Fatal("owner relay count/byte bound was bypassed")
	}
	for _, release := range releases {
		release()
	}

	releases = releases[:0]
	for i := 0; i < maxRelayInflightGlobal; i++ {
		release, ok := h.tryAcquireSessionRelayGate(
			fmt.Sprintf("global-relay-%d", i), fmt.Sprintf("global-device-%d", i), fmt.Sprintf("global-owner-%d", i),
			maxRelayBytesGlobal/int64(maxRelayInflightGlobal),
		)
		if !ok {
			t.Fatalf("global relay %d rejected before exact count/byte bound", i)
		}
		releases = append(releases, release)
	}
	if _, ok := h.tryAcquireSessionRelayGate("global-relay-over", "global-device-over", "global-owner-over", 1); ok {
		t.Fatal("global relay count/byte bound was bypassed")
	}
	for _, release := range releases {
		release()
	}
	if h.relayBytesTotal != 0 || len(h.relayGates) != 0 {
		t.Fatalf("owner/global relay release leaked accounting: bytes=%d gates=%d", h.relayBytesTotal, len(h.relayGates))
	}

	bus := NewInMemoryMessageBus()
	err := bus.PublishAgentRelay(context.Background(), "node", AgentRelayMessage{Payload: make([]byte, maxAgentRelayPayloadBytes+1)})
	if !errors.Is(err, ErrMessageBusBackpressure) {
		t.Fatalf("oversized relay bus payload accepted: %v", err)
	}
}
