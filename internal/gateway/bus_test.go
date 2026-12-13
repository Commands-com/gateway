package gateway

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"testing"
	"time"
)

func TestInMemoryMessageBusPublishTunnelRequestNoSubscribers(t *testing.T) {
	bus := NewInMemoryMessageBus()
	err := bus.PublishTunnelRequest(context.Background(), "rt_missing", TunnelRequestMessage{
		RequestID: "req_missing",
		RouteID:   "rt_missing",
	})
	if !errors.Is(err, ErrMessageBusNoSubscribers) {
		t.Fatalf("expected ErrMessageBusNoSubscribers, got %v", err)
	}
}

func TestInMemoryMessageBusPublishTunnelRequestBackpressure(t *testing.T) {
	bus := NewInMemoryMessageBus()
	subCtx, subCancel := context.WithCancel(context.Background())
	defer subCancel()

	reqCh := make(chan TunnelRequestMessage, 1)
	unsub, err := bus.SubscribeTunnelRequests(subCtx, "rt_backpressure", reqCh)
	if err != nil {
		t.Fatalf("subscribe failed: %v", err)
	}
	defer unsub()

	// Fill the subscriber buffer so publish must wait and then fail by context timeout.
	reqCh <- TunnelRequestMessage{RequestID: "req_existing", RouteID: "rt_backpressure"}

	pubCtx, pubCancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer pubCancel()
	err = bus.PublishTunnelRequest(pubCtx, "rt_backpressure", TunnelRequestMessage{
		RequestID: "req_new",
		RouteID:   "rt_backpressure",
	})
	if !errors.Is(err, ErrMessageBusBackpressure) {
		t.Fatalf("expected ErrMessageBusBackpressure, got %v", err)
	}
}

func TestInMemoryMessageBusBackgroundSubscriptionsDoNotLeakWaiters(t *testing.T) {
	bus := NewInMemoryMessageBus()
	before := runtime.NumGoroutine()
	unsubs := make([]func(), 0, 256)
	for i := 0; i < 256; i++ {
		unsub, err := bus.SubscribeAgentRelay(context.Background(), fmt.Sprintf("node-%d", i), make(chan AgentRelayMessage, 1))
		if err != nil {
			t.Fatal(err)
		}
		unsubs = append(unsubs, unsub)
	}
	runtime.Gosched()
	time.Sleep(10 * time.Millisecond)
	// A Background context has no cancellation channel. The old implementation
	// started one permanent waiter per subscription (256 here); tolerate a few
	// unrelated runtime/test goroutines but not a proportional leak.
	if delta := runtime.NumGoroutine() - before; delta > 16 {
		t.Fatalf("background subscriptions leaked cancellation waiters: delta=%d", delta)
	}
	for _, unsub := range unsubs {
		unsub()
	}
}
