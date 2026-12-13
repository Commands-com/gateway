package gateway

import (
	"context"
	"errors"
	"testing"
	"time"
)

type busFactory func(t *testing.T) MessageBus

func memoryBusFactory(t *testing.T) MessageBus {
	t.Helper()
	return NewInMemoryMessageBus()
}

func redisBusFactory(t *testing.T) MessageBus {
	t.Helper()
	rdb := connectTestRedis(t)
	bus := NewRedisMessageBus(rdb)
	t.Cleanup(func() {
		bus.Close()
	})
	return bus
}

func runForEachBus(t *testing.T, name string, fn func(t *testing.T, bus MessageBus)) {
	t.Run("memory/"+name, func(t *testing.T) {
		fn(t, memoryBusFactory(t))
	})
	t.Run("redis/"+name, func(t *testing.T) {
		fn(t, redisBusFactory(t))
	})
}

// ── Session Events ──────────────────────────────────────────────────

func TestBusSessionEventPubSub(t *testing.T) {
	runForEachBus(t, "SessionEventPubSub", func(t *testing.T, bus MessageBus) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		ch := make(chan sessionEvent, 8)
		unsub, err := bus.SubscribeSessionEvents(ctx, "sess_1", ch)
		if err != nil {
			t.Fatalf("subscribe: %v", err)
		}
		defer unsub()

		// Give Redis subscription time to activate.
		time.Sleep(50 * time.Millisecond)

		evt := sessionEvent{ID: "1", Data: []byte(`{"test":true}`), OriginNodeID: "node-a"}
		if err := bus.PublishSessionEvent(ctx, "sess_1", evt); err != nil {
			t.Fatalf("publish: %v", err)
		}

		select {
		case got := <-ch:
			if got.ID != "1" {
				t.Fatalf("expected ID=1, got %s", got.ID)
			}
			if string(got.Data) != `{"test":true}` {
				t.Fatalf("expected data, got %s", string(got.Data))
			}
			if got.OriginNodeID != "node-a" {
				t.Fatalf("expected OriginNodeID=node-a, got %s", got.OriginNodeID)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for session event")
		}
	})
}

func TestBusSessionEventIsolation(t *testing.T) {
	runForEachBus(t, "SessionEventIsolation", func(t *testing.T, bus MessageBus) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		ch1 := make(chan sessionEvent, 8)
		ch2 := make(chan sessionEvent, 8)
		unsub1, _ := bus.SubscribeSessionEvents(ctx, "sess_a", ch1)
		defer unsub1()
		unsub2, _ := bus.SubscribeSessionEvents(ctx, "sess_b", ch2)
		defer unsub2()

		time.Sleep(50 * time.Millisecond)

		_ = bus.PublishSessionEvent(ctx, "sess_a", sessionEvent{ID: "1", Data: []byte(`a`)})

		select {
		case <-ch1:
		case <-time.After(2 * time.Second):
			t.Fatal("ch1 should receive event for sess_a")
		}

		select {
		case <-ch2:
			t.Fatal("ch2 should not receive event for sess_a")
		case <-time.After(100 * time.Millisecond):
			// expected
		}
	})
}

// ── Tunnel Requests ─────────────────────────────────────────────────

func TestBusTunnelRequestNoSubscribers(t *testing.T) {
	runForEachBus(t, "TunnelRequestNoSubscribers", func(t *testing.T, bus MessageBus) {
		err := bus.PublishTunnelRequest(context.Background(), "rt_none", TunnelRequestMessage{
			RequestID: "req_1",
			RouteID:   "rt_none",
		})
		if !errors.Is(err, ErrMessageBusNoSubscribers) {
			t.Fatalf("expected ErrMessageBusNoSubscribers, got %v", err)
		}
	})
}

func TestBusTunnelRequestPubSub(t *testing.T) {
	runForEachBus(t, "TunnelRequestPubSub", func(t *testing.T, bus MessageBus) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		ch := make(chan TunnelRequestMessage, 8)
		unsub, err := bus.SubscribeTunnelRequests(ctx, "rt_1", ch)
		if err != nil {
			t.Fatalf("subscribe: %v", err)
		}
		defer unsub()

		time.Sleep(50 * time.Millisecond)

		req := TunnelRequestMessage{
			RequestID: "req_1",
			RouteID:   "rt_1",
			Method:    "POST",
			Path:      "/webhook",
		}
		if err := bus.PublishTunnelRequest(ctx, "rt_1", req); err != nil {
			t.Fatalf("publish: %v", err)
		}

		select {
		case got := <-ch:
			if got.RequestID != "req_1" {
				t.Fatalf("expected RequestID=req_1, got %s", got.RequestID)
			}
			if got.Method != "POST" {
				t.Fatalf("expected Method=POST, got %s", got.Method)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for tunnel request")
		}
	})
}

// ── Tunnel Responses ────────────────────────────────────────────────

func TestBusTunnelResponsePubSub(t *testing.T) {
	runForEachBus(t, "TunnelResponsePubSub", func(t *testing.T, bus MessageBus) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		ch := make(chan TunnelResponseMessage, 8)
		unsub, err := bus.SubscribeTunnelResponses(ctx, "req_1", ch)
		if err != nil {
			t.Fatalf("subscribe: %v", err)
		}
		defer unsub()

		time.Sleep(50 * time.Millisecond)

		resp := TunnelResponseMessage{
			RequestID:  "req_1",
			RouteID:    "rt_1",
			Status:     200,
			BodyBase64: "aGVsbG8=",
		}
		if err := bus.PublishTunnelResponse(ctx, "req_1", resp); err != nil {
			t.Fatalf("publish: %v", err)
		}

		select {
		case got := <-ch:
			if got.Status != 200 {
				t.Fatalf("expected Status=200, got %d", got.Status)
			}
			if got.BodyBase64 != "aGVsbG8=" {
				t.Fatalf("expected body, got %s", got.BodyBase64)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for tunnel response")
		}
	})
}

// ── Device Events ───────────────────────────────────────────────────

func TestBusDeviceEventBroadcast(t *testing.T) {
	runForEachBus(t, "DeviceEventBroadcast", func(t *testing.T, bus MessageBus) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		ch1 := make(chan struct{}, 8)
		ch2 := make(chan struct{}, 8)
		unsub1, _ := bus.SubscribeDeviceEvents(ctx, ch1)
		defer unsub1()
		unsub2, _ := bus.SubscribeDeviceEvents(ctx, ch2)
		defer unsub2()

		time.Sleep(50 * time.Millisecond)

		if err := bus.PublishDeviceEvent(ctx); err != nil {
			t.Fatalf("publish: %v", err)
		}

		for i, ch := range []chan struct{}{ch1, ch2} {
			select {
			case <-ch:
			case <-time.After(2 * time.Second):
				t.Fatalf("subscriber %d timed out waiting for device event", i)
			}
		}
	})
}

// ── Unsubscribe ─────────────────────────────────────────────────────

func TestBusUnsubscribeStopsDelivery(t *testing.T) {
	runForEachBus(t, "UnsubscribeStopsDelivery", func(t *testing.T, bus MessageBus) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		ch := make(chan sessionEvent, 8)
		unsub, _ := bus.SubscribeSessionEvents(ctx, "sess_unsub", ch)

		time.Sleep(50 * time.Millisecond)

		// Unsubscribe, then publish — should not receive.
		unsub()
		time.Sleep(50 * time.Millisecond)

		_ = bus.PublishSessionEvent(ctx, "sess_unsub", sessionEvent{ID: "1", Data: []byte(`x`)})

		select {
		case <-ch:
			t.Fatal("should not receive after unsubscribe")
		case <-time.After(200 * time.Millisecond):
			// expected
		}
	})
}
