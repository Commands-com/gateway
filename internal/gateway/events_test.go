package gateway

import "testing"

func TestEventIDGreaterThanNumeric(t *testing.T) {
	if !eventIDGreaterThan("2", "1") {
		t.Fatal("2 > 1")
	}
	if eventIDGreaterThan("1", "2") {
		t.Fatal("1 not > 2")
	}
	if eventIDGreaterThan("1", "1") {
		t.Fatal("1 not > 1")
	}
	if !eventIDGreaterThan("5", "") {
		t.Fatal("any > empty")
	}
}

func TestEventIDGreaterThanStreamIDs(t *testing.T) {
	if !eventIDGreaterThan("1741360000001-0", "1741360000000-0") {
		t.Fatal("later ms > earlier ms")
	}
	if !eventIDGreaterThan("1741360000000-1", "1741360000000-0") {
		t.Fatal("same ms, later seq > earlier seq")
	}
	if eventIDGreaterThan("1741360000000-0", "1741360000000-0") {
		t.Fatal("equal not >")
	}
	if eventIDGreaterThan("1741360000000-0", "1741360000001-0") {
		t.Fatal("earlier not > later")
	}
	if !eventIDGreaterThan("1741360000000-0", "") {
		t.Fatal("any > empty")
	}
}

func TestEventIDGreaterThanMixedFormats(t *testing.T) {
	// When formats don't match, malformed b treated as "no cursor"
	if !eventIDGreaterThan("5", "1741360000000-0") {
		t.Fatal("numeric a with stream b: b parse fails as int, so a wins")
	}
	if !eventIDGreaterThan("1741360000000-0", "5") {
		t.Fatal("stream a with numeric b: b parse fails as stream, fallback to int where b=5 parses but a doesn't, so a wins")
	}
}

func TestReplayEventsStreamIDs(t *testing.T) {
	store := NewInMemoryStateStore()
	h := &Handler{store: store}

	ctx := t.Context()
	if _, err := store.CreateSession(ctx, &sessionState{SessionID: "s1", Status: "agent_acknowledged"}); err != nil {
		t.Fatalf("create session: %v", err)
	}

	// Simulate Redis Stream-style IDs by directly injecting events
	store.AppendSessionEvent(ctx, "s1", []byte(`{"seq":1}`), 100)
	store.AppendSessionEvent(ctx, "s1", []byte(`{"seq":2}`), 100)
	store.AppendSessionEvent(ctx, "s1", []byte(`{"seq":3}`), 100)

	events, _ := store.ListSessionEvents(ctx, "s1")
	if len(events) != 3 {
		t.Fatalf("expected 3 events, got %d", len(events))
	}

	// Replay from second event ID should return only third
	replayed := h.replayEvents(ctx, "s1", events[1].ID)
	if len(replayed) != 1 {
		t.Fatalf("expected 1 event after replay from %s, got %d", events[1].ID, len(replayed))
	}
	if string(replayed[0].Data) != `{"seq":3}` {
		t.Fatalf("expected seq:3, got %s", string(replayed[0].Data))
	}

	// Replay from empty should return all
	replayed = h.replayEvents(ctx, "s1", "")
	if len(replayed) != 3 {
		t.Fatalf("expected 3 events on empty cursor, got %d", len(replayed))
	}

	// Replay from last event should return nothing
	replayed = h.replayEvents(ctx, "s1", events[2].ID)
	if len(replayed) != 0 {
		t.Fatalf("expected 0 events after last, got %d", len(replayed))
	}
}
