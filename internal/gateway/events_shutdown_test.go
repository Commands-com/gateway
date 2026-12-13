package gateway

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"oss-commands-gateway/internal/config"
)

type blockingSessionEventListStore struct {
	StateStore
	entered        chan struct{}
	exited         chan struct{}
	enterOnce      sync.Once
	exitOnce       sync.Once
	closed         atomic.Bool
	postCloseCalls atomic.Int32
}

func (s *blockingSessionEventListStore) ListSessionEvents(ctx context.Context, sessionID string) ([]sessionEvent, error) {
	if s.closed.Load() {
		s.postCloseCalls.Add(1)
	}
	s.enterOnce.Do(func() { close(s.entered) })
	<-ctx.Done()
	if s.closed.Load() {
		s.postCloseCalls.Add(1)
	}
	s.exitOnce.Do(func() { close(s.exited) })
	return nil, ctx.Err()
}

func (s *blockingSessionEventListStore) Close() error {
	s.closed.Store(true)
	return nil
}

func TestHandlerCloseJoinsBlockedSessionBusSeedReplay(t *testing.T) {
	store := &blockingSessionEventListStore{
		StateStore: NewInMemoryStateStore(),
		entered:    make(chan struct{}),
		exited:     make(chan struct{}),
	}
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{Store: store})

	sub, ok := h.subscribe("shutdown-events-session", "shutdown-events-user")
	if !ok || sub == nil {
		t.Fatal("failed to establish test SSE subscriber")
	}
	select {
	case <-store.entered:
	case <-time.After(time.Second):
		t.Fatal("session bus worker did not enter ListSessionEvents")
	}

	done := make(chan struct{})
	go func() {
		h.Close()
		_ = store.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not cancel and join the blocked session bus worker")
	}
	select {
	case <-store.exited:
	default:
		t.Fatal("Close returned before ListSessionEvents exited")
	}
	if calls := store.postCloseCalls.Load(); calls != 0 {
		t.Fatalf("session bus worker used the store after it closed: %d call(s)", calls)
	}
	h.mu.RLock()
	remaining := len(h.sessionBusSubs)
	h.mu.RUnlock()
	if remaining != 0 {
		t.Fatalf("shutdown left %d session bus subscription entry/entries", remaining)
	}

	// Subscriber cleanup is safe after shutdown and must not attempt to launch
	// a replacement bus worker.
	h.unsubscribe(sub.sessionID, sub)
	h.mu.RLock()
	remaining = len(h.sessionBusSubs)
	h.mu.RUnlock()
	if remaining != 0 {
		t.Fatalf("post-shutdown unsubscribe restarted %d bus worker(s)", remaining)
	}
}

func TestSubscribeRejectedAfterHandlerClose(t *testing.T) {
	h := NewHandler(&config.Config{StateBackend: config.StateBackendMemory})
	h.Close()
	if sub, ok := h.subscribe("closed-events-session", "closed-events-user"); ok || sub != nil {
		t.Fatal("SSE subscriber admitted after Handler.Close")
	}
}

func TestGrantRevocationEvictionReleasesSubscriberCapacity(t *testing.T) {
	store := NewInMemoryStateStore()
	const (
		uid      = "revoked-subscriber"
		deviceID = "revoked-device"
	)
	for sessionIndex := 0; sessionIndex < 9; sessionIndex++ {
		sessionID := fmt.Sprintf("revoked-session-%d", sessionIndex)
		if err := store.SaveSession(context.Background(), &sessionState{
			SessionID: sessionID, DeviceID: deviceID, Status: "agent_acknowledged",
		}); err != nil {
			t.Fatal(err)
		}
	}
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{Store: store})
	defer h.Close()
	for sessionIndex := 0; sessionIndex < 8; sessionIndex++ {
		sessionID := fmt.Sprintf("revoked-session-%d", sessionIndex)
		for range maxSSESubscribersPerSession {
			if sub, ok := h.subscribe(sessionID, uid); !ok || sub == nil {
				t.Fatalf("failed to fill subscriber capacity at %s", sessionID)
			}
		}
	}
	if sub, ok := h.subscribe("revoked-session-8", uid); ok || sub != nil {
		t.Fatal("precondition: UID subscriber limit was not enforced")
	}

	h.evictSubscribersByUID(context.Background(), uid, deviceID)
	h.evictSubscribersByUID(context.Background(), uid, deviceID)
	h.mu.RLock()
	uidCount := h.subscriberCountByUID[uid]
	total := h.subscriberCountTotal
	h.mu.RUnlock()
	if uidCount != 0 || total != 0 {
		t.Fatalf("revocation leaked subscriber capacity: uid=%d total=%d", uidCount, total)
	}
	if sub, ok := h.subscribe("revoked-session-8", uid); !ok || sub == nil {
		t.Fatal("subscriber capacity was not reusable after revocation")
	} else {
		h.unsubscribe(sub.sessionID, sub)
	}
}

type countingSessionEventStore struct {
	StateStore
	calls atomic.Int32
}

func (s *countingSessionEventStore) ListSessionEvents(context.Context, string) ([]sessionEvent, error) {
	s.calls.Add(1)
	return []sessionEvent{{ID: "1", Data: []byte(`{"type":"seed"}`)}}, nil
}

type restartBlockingSessionBus struct {
	MessageBus
	mu              sync.Mutex
	calls           int
	firstCh         chan<- sessionEvent
	firstSubscribed chan struct{}
	secondEntered   chan struct{}
	releaseSecond   chan struct{}
	firstOnce       sync.Once
	secondOnce      sync.Once
}

func (b *restartBlockingSessionBus) SubscribeSessionEvents(
	ctx context.Context,
	sessionID string,
	ch chan<- sessionEvent,
) (func(), error) {
	b.mu.Lock()
	b.calls++
	call := b.calls
	if call == 1 {
		b.firstCh = ch
	}
	b.mu.Unlock()
	if call == 1 {
		b.firstOnce.Do(func() { close(b.firstSubscribed) })
		return func() {}, nil
	}
	if call == 2 {
		b.secondOnce.Do(func() { close(b.secondEntered) })
		select {
		case <-b.releaseSecond:
			return func() {}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return func() {}, nil
}

func (b *restartBlockingSessionBus) closeFirst() {
	b.mu.Lock()
	ch := b.firstCh
	b.firstCh = nil
	if ch != nil {
		close(ch)
	}
	b.mu.Unlock()
}

func TestSessionBusReplayWaitsForReplacementSubscription(t *testing.T) {
	store := &countingSessionEventStore{StateStore: NewInMemoryStateStore()}
	bus := &restartBlockingSessionBus{
		MessageBus:      NewInMemoryMessageBus(),
		firstSubscribed: make(chan struct{}),
		secondEntered:   make(chan struct{}),
		releaseSecond:   make(chan struct{}),
	}
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{Store: store, Bus: bus})
	defer h.Close()
	sub, ok := h.subscribe("restart-ready-session", "restart-ready-user")
	if !ok || sub == nil {
		t.Fatal("failed to establish initial SSE subscription")
	}
	defer h.unsubscribe(sub.sessionID, sub)
	select {
	case <-bus.firstSubscribed:
	case <-time.After(time.Second):
		t.Fatal("initial bus subscription did not start")
	}
	deadline := time.Now().Add(time.Second)
	for store.calls.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("initial cursor seed did not complete")
		}
		time.Sleep(time.Millisecond)
	}

	bus.closeFirst()
	select {
	case <-bus.secondEntered:
	case <-time.After(time.Second):
		t.Fatal("replacement subscription did not reach blocked SubscribeSessionEvents")
	}
	// The first call is the initial cursor seed. Replay must not issue a second
	// durable list while the replacement bus subscription is still unconfirmed.
	time.Sleep(50 * time.Millisecond)
	if calls := store.calls.Load(); calls != 1 {
		t.Fatalf("replay ran before replacement SubscribeSessionEvents completed: calls=%d", calls)
	}

	close(bus.releaseSecond)
	deadline = time.Now().Add(time.Second)
	for store.calls.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("replay did not run after replacement subscription became ready")
		}
		time.Sleep(time.Millisecond)
	}
}
