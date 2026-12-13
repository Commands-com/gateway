package gateway

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestImmediateAcknowledgmentMatchesHandshakePoll(t *testing.T) {
	f := newPQHandshakeFixture(t, nil)
	f.h.agentWriteFn = func(_ *agentConn, frame map[string]any) error {
		if frame["type"] == "session.handshake.request" {
			f.postAck(t, f.ack(23), 202)
		}
		return nil
	}
	for attempt := 1; attempt <= 2; attempt++ {
		result := mustDoJSON(t, f.app, "POST", "/gateway/v1/sessions/pq-session/handshake/client-init", f.initBody(), "pq-owner", "owner@example.com", 202)
		poll := f.poll(t)
		if result["status"] != "agent_acknowledged" {
			t.Fatalf("attempt %d: missing fast acknowledgment", attempt)
		}
		for _, field := range []string{"protocol_version", "crypto_suite", "agent_kem_ciphertext", "agent_identity_signature", "agent_pq_identity_signature", "transcript_hash"} {
			if result[field] == nil || result[field] == "" || result[field] != poll[field] {
				t.Fatalf("attempt %d: missing or inconsistent %s", attempt, field)
			}
		}
		if _, mixed := result["agent_ephemeral_public_key"]; mixed {
			t.Fatal("v1 key in v2 result")
		}
	}
}

func TestStreamDrainsMissedFrameBeforeLaterNotification(t *testing.T) {
	runForEachStore(t, "ordered replay", func(t *testing.T, store StateStore) {
		f := newPQHandshakeFixture(t, store)
		f.initialize(t)
		f.postAck(t, f.ack(23), 202)
		httpBase, _, closeHarness := startGatewayWSHarness(t, f.h)
		defer closeHarness()
		stream := openSpec57SSE(t, httpBase, f.state.SessionID, f.device.OwnerUID, "owner@example.com")
		defer stream.close()
		waitSpec57SSEType(t, stream, "session.handshake.ack", 2*time.Second)
		// Simulate the subscriber missing the first notification and receiving
		// the second twice. Only the log determines cursor order.
		var events []sessionEvent
		for seq := 1; seq <= 2; seq++ {
			payload := []byte(fmt.Sprintf(`{"type":"session.control","session_id":"pq-session","seq":%d}`, seq))
			evt, err := store.AppendSessionEvent(t.Context(), f.state.SessionID, payload, maxEventBacklog)
			if err != nil {
				t.Fatal(err)
			}
			events = append(events, evt)
		}
		for _, i := range []int{1, 1, 0} {
			f.h.deliverToLocalSubscribers(f.state.SessionID, events[i])
		}
		for seq := 1; seq <= 2; seq++ {
			frame := waitSpec57SSEType(t, stream, "session.control", 2*time.Second)
			if frame["seq"] != float64(seq) {
				t.Fatalf("expected sequence %d, got %v", seq, frame["seq"])
			}
		}
		assertNoSpec57SSEType(t, stream, "session.control", 100*time.Millisecond)
	})
}

func TestFastAgentErrorSurvivesHandshakeForward(t *testing.T) {
	for _, retry := range []bool{false, true} {
		for _, failedWrite := range []bool{false, true} {
			runForEachStore(t, fmt.Sprintf("poll=%t/write_failure=%t", retry, failedWrite), func(t *testing.T, store StateStore) {
				f := newPQHandshakeFixture(t, store)
				if retry {
					// Start with a pending handshake already due for retry. An
					// update cannot move a live session's timestamp backwards.
					f.state.Status = "pending_agent_ack"
					f.state.UpdatedAt = time.Now().Add(-2 * handshakeRetryInterval).Unix()
					f.state.CreatedAt = f.state.UpdatedAt
					f.state.RequesterUID = f.device.OwnerUID
					if created, err := store.CreateSession(t.Context(), f.state); err != nil || !created {
						t.Fatalf("seed pending handshake: created=%v err=%v", created, err)
					}
				}
				const refusal = "agent declined connection"
				f.h.agentWriteFn = func(_ *agentConn, frame map[string]any) error {
					ack := map[string]any{"type": "session.handshake.ack", "status": "error", "error": refusal}
					if frame["type"] != "session.handshake.request" || !f.h.processAgentHandshakeAckFrame(t.Context(), f.state.DeviceID, f.state.SessionID, f.state.HandshakeID, ack, nil, nil, false) {
						t.Error("agent refusal did not commit")
					}
					if failedWrite {
						return errors.New("reply lost after delivering request")
					}
					return nil
				}
				init := func() map[string]any {
					return mustDoJSON(t, f.app, "POST", "/gateway/v1/sessions/pq-session/handshake/client-init", f.initBody(), "pq-owner", "owner@example.com", 202)
				}
				request := init
				if retry {
					request = func() map[string]any { return f.poll(t) }
				}
				for _, response := range []map[string]any{request(), f.poll(t), init()} {
					if response["status"] != "agent_error" || response["last_error"] != refusal || response["relay_error"] != nil {
						t.Fatalf("agent refusal replaced by relay outcome: status=%v error=%v relay=%v", response["status"], response["last_error"], response["relay_error"])
					}
				}
			})
		}
	}
}

func TestSessionBusReconnectWakesEmptyStreamOnce(t *testing.T) {
	store := NewInMemoryStateStore()
	bus := &restartBlockingSessionBus{
		MessageBus:      NewInMemoryMessageBus(),
		firstSubscribed: make(chan struct{}),
		secondEntered:   make(chan struct{}),
		releaseSecond:   make(chan struct{}),
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, Bus: bus})
	defer h.Close()
	const sessionID = "empty-stream-reconnect"
	if _, err := store.CreateSession(t.Context(), &sessionState{SessionID: sessionID, Status: "agent_acknowledged"}); err != nil {
		t.Fatal(err)
	}
	sub, ok := h.subscribe(sessionID, "owner")
	if !ok {
		t.Fatal("failed to subscribe")
	}
	defer h.unsubscribe(sessionID, sub)
	select {
	case <-bus.firstSubscribed:
	case <-time.After(2 * time.Second):
		t.Fatal("initial subscription did not start")
	}
	bus.closeFirst()
	select {
	case <-bus.secondEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("replacement subscription did not start")
	}
	// Even a full notification channel must not cause an eviction during replay.
	for range cap(sub.ch) {
		sub.ch <- sessionEvent{ID: "0"}
	}
	for i := 1; i <= maxEventBacklog; i++ {
		if _, err := store.AppendSessionEvent(t.Context(), sessionID, []byte(fmt.Sprintf(`{"seq":%d}`, i)), maxEventBacklog); err != nil {
			t.Fatal(err)
		}
	}
	close(bus.releaseSecond)
	select {
	case <-sub.catchup:
	case <-sub.evicted:
		t.Fatal("replay overflowed the subscriber")
	case <-time.After(2 * time.Second):
		t.Fatal("reconnect skipped the initially empty stream")
	}
	if len(sub.catchup) != 0 || len(h.replayEvents(t.Context(), sessionID, "")) != maxEventBacklog {
		t.Fatal("expected one wakeup for the entire missed backlog")
	}
}

func TestRedisTwoNodeStreamSkipsOneNotificationWithoutLosingFrame(t *testing.T) {
	rdb := newTestRedisClient(t)
	node := func(id string) *Handler {
		store := NewRedisStateStore(rdb)
		bus := NewRedisMessageBus(rdb)
		t.Cleanup(func() { _ = store.Close() })
		t.Cleanup(bus.Close)
		cfg := spec57NetworkConfig("ordered")
		// Catch-up by heartbeat would mask a missing or unordered bus delivery.
		cfg.SSECatchupInterval = time.Minute
		h := NewHandlerWithOptions(cfg, HandlerOptions{NodeID: id, Store: store, RedisClient: rdb, Bus: bus})
		t.Cleanup(h.Close)
		return h
	}
	writer, reader := node("ordered-a"), node("ordered-b")
	const sessionID = "ordered-session"
	ctx := t.Context()
	if err := writer.store.SaveDevice(ctx, deviceRecord{DeviceID: "ordered-device", OwnerUID: "ordered-owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.store.CreateSession(ctx, &sessionState{SessionID: sessionID, DeviceID: "ordered-device", OwnerUID: "ordered-owner", Status: "agent_acknowledged", UpdatedAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	base, _, cleanup := startGatewayWSHarness(t, reader)
	defer cleanup()
	defer reader.Close()
	stream := openSpec57SSE(t, base, sessionID, "ordered-owner", "owner@example.com")
	defer stream.close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		reader.mu.RLock()
		bs := reader.sessionBusSubs[sessionID]
		reader.mu.RUnlock()
		if bs != nil && bs != sessionBusSubInflight {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Redis subscription not established")
		}
		time.Sleep(time.Millisecond)
	}
	payload := func(seq int) []byte {
		return []byte(fmt.Sprintf(`{"type":"session.control","session_id":"%s","encrypted":true,"seq":%d}`, sessionID, seq))
	}
	// Confirm the initial drain has finished before simulating a lost publish.
	if writer.appendSessionEvent(ctx, sessionID, payload(1)) == "" {
		t.Fatal("failed to publish first frame")
	}
	waitSpec57SSEType(t, stream, "session.control", 2*time.Second)
	if _, err := writer.store.AppendSessionEvent(ctx, sessionID, payload(2), maxEventBacklog); err != nil {
		t.Fatal(err)
	}
	if writer.appendSessionEvent(ctx, sessionID, payload(3)) == "" {
		t.Fatal("failed to publish third frame")
	}
	for _, seq := range []float64{2, 3} {
		frame := waitSpec57SSEType(t, stream, "session.control", 2*time.Second)
		if frame["seq"] != seq {
			t.Fatalf("got sequence %v, expected %v", frame["seq"], seq)
		}
	}
	assertNoSpec57SSEType(t, stream, "session.control", 100*time.Millisecond)
}
