package gateway

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"time"
)

const sessionBusPublishTimeout = 250 * time.Millisecond

// sseSubscriber represents an SSE client subscription.
// The evicted channel is closed to signal the SSE loop to exit (e.g. slow
// client, authorization revoked). The data channel (ch) is never closed by
// senders, avoiding send-on-closed-channel panics.
type sseSubscriber struct {
	ch        chan sessionEvent
	catchup   chan struct{} // one pending durable-log drain across bus reconnects
	sessionID string
	uid       string

	once    sync.Once
	evicted chan struct{} // closed to signal the SSE writer loop to exit
}

// evict signals the subscriber to disconnect. Safe to call multiple times.
func (s *sseSubscriber) evict() {
	s.once.Do(func() { close(s.evicted) })
}

// sessionBusSub is a ref-counted, handler-level bus subscription for a single
// session. One goroutine reads from the bus channel and calls
// deliverToLocalSubscribers for events originating on other nodes. Events
// whose OriginNodeID matches the local node are skipped because they were
// already delivered directly via deliverToLocalSubscribers.
type sessionBusSub struct {
	cancel   func()
	unsub    func()
	stopOnce sync.Once
}

// stop cancels the bus subscription context and unsubscribes from the bus.
// Idempotent and safe to call on nil receivers.
func (bs *sessionBusSub) stop() {
	if bs == nil {
		return
	}
	bs.stopOnce.Do(func() {
		bs.cancel()
		if bs.unsub != nil {
			bs.unsub()
		}
	})
}

func (h *Handler) appendSessionEvent(ctx context.Context, sessionID string, payload []byte) string {
	event, err := h.store.AppendSessionEvent(ctx, sessionID, payload, maxEventBacklog)
	if err != nil {
		// keep behavior non-fatal for event append failures
		return ""
	}
	h.publishSessionEvent(sessionID, event)
	return event.ID
}

// appendLifecycleSessionEvent makes the small plaintext lifecycle signals
// (handshake ACK, the one pre-key recovery error, and session.cancelled)
// durable even when the WebSocket context is cancelled or the first store
// reply is transiently ambiguous. Owned device frames carry a gateway-minted
// per-attempt token in the store metadata, so a retry can recover only its own
// committed event rather than guessing from equal payload bytes.
func (h *Handler) appendLifecycleSessionEvent(ctx context.Context, sessionID string, payload []byte) string {
	id, _ := h.appendLifecycleSessionEventForAgent(ctx, sessionID, payload, nil, nil)
	return id
}

// appendLifecycleSessionEventForAgent retains the exact device generation on
// every append attempt. Lifecycle frames do not carry an encrypted sequence,
// but a stale socket must still be unable to mutate or republish a session
// after its distributed ownership fence has been lost.
func (h *Handler) appendLifecycleSessionEventForAgent(ctx context.Context, sessionID string, payload []byte, conn *agentConn, fenceLease *agentConnectionOwnershipFenceLease) (string, error) {
	attemptToken, tokenErr := newAgentFenceToken()
	if tokenErr != nil {
		return "", errors.Join(ErrAgentOwnershipFenceUncertain, tokenErr)
	}
	appendEvent := func(callCtx context.Context) (sessionEvent, error) {
		if conn != nil && conn.enforceOwnership {
			if fenceLease == nil || fenceLease.Token() == "" {
				return sessionEvent{}, ErrAgentOwnershipFenceUncertain
			}
			return h.store.AppendLifecycleSessionEventFenced(
				callCtx,
				sessionID,
				conn.deviceID,
				payload,
				maxEventBacklog,
				conn.ownerUID,
				h.nodeID,
				conn.connID,
				fenceLease.Token(),
				attemptToken,
			)
		}
		return h.store.AppendLifecycleSessionEvent(callCtx, sessionID, payload, maxEventBacklog, attemptToken)
	}

	event, firstErr := appendEvent(ctx)
	if firstErr == nil && event.ID != "" {
		h.publishSessionEvent(sessionID, event)
		return event.ID, nil
	} else if isAgentOwnershipFenceError(firstErr) {
		return "", firstErr
	}
	var recovered sessionEvent
	var terminalOwnershipErr error
	lastAppendErr := firstErr
	h.retryTerminalCancelStep(ctx, func(retryCtx context.Context) bool {
		if conn != nil && conn.enforceOwnership {
			if fenceLease == nil {
				terminalOwnershipErr = ErrAgentOwnershipFenceUncertain
				return true
			}
			if err := fenceLease.Check(retryCtx); err != nil {
				terminalOwnershipErr = err
				if !isAgentOwnershipFenceError(err) {
					terminalOwnershipErr = errors.Join(ErrAgentOwnershipFenceUncertain, err)
				}
				return true
			}
			valid, err := h.store.CheckAgentOwnership(retryCtx, conn.deviceID, conn.ownerUID, h.nodeID, conn.connID)
			if err != nil || !valid {
				terminalOwnershipErr = ErrAgentOwnershipLost
				if err != nil {
					terminalOwnershipErr = errors.Join(terminalOwnershipErr, err)
				}
				return true
			}
		}
		event, err := appendEvent(retryCtx)
		lastAppendErr = err
		if isAgentOwnershipFenceError(err) {
			terminalOwnershipErr = err
			return true
		}
		if err != nil || event.ID == "" {
			return false
		}
		recovered = event
		return true
	})
	if terminalOwnershipErr != nil {
		return "", terminalOwnershipErr
	}
	if recovered.ID == "" {
		return "", lastAppendErr
	}
	if conn != nil && conn.enforceOwnership {
		// The detached retry may have recovered a matching event that the first
		// ambiguous append committed. Revalidate the short lease immediately
		// before fan-out; durable owner equality alone does not prove this holder
		// survived a lease loss while scanning the backlog.
		deadline := time.Now().Add(presenceStoreTimeout)
		if ctx != nil {
			if parentDeadline, ok := ctx.Deadline(); ok && parentDeadline.Before(deadline) {
				deadline = parentDeadline
			}
		}
		if !deadline.After(time.Now()) {
			return "", ErrAgentOwnershipFenceUncertain
		}
		checkCtx, checkCancel := context.WithDeadline(context.Background(), deadline)
		checkErr := fenceLease.Check(checkCtx)
		checkCancel()
		if checkErr != nil {
			if isAgentOwnershipFenceError(checkErr) {
				return "", checkErr
			}
			return "", errors.Join(ErrAgentOwnershipFenceUncertain, checkErr)
		}
	}
	// The first append either failed before fan-out or succeeded with an
	// ambiguous reply. SSE writers dedupe by durable event ID, so republishing
	// a recovered ID is safe even if a local subscriber saw it already.
	h.publishSessionEvent(sessionID, recovered)
	return recovered.ID, nil
}

func isAgentOwnershipFenceError(err error) bool {
	return errors.Is(err, errSessionNotLive) || errors.Is(err, ErrAgentOwnershipLost) ||
		errors.Is(err, ErrAgentOwnershipFenceLost) || errors.Is(err, ErrAgentOwnershipFenceUncertain)
}

// appendSessionCancelEvent atomically persists the terminal event and its
// confirmation stamp, then fans the already-stored event out to subscribers.
func (h *Handler) appendSessionCancelEvent(ctx context.Context, sessionID, deviceID string, payload []byte, conn *agentConn, fenceLease *agentConnectionOwnershipFenceLease) (string, *sessionState, bool, error) {
	var event sessionEvent
	var state *sessionState
	var err error
	if conn != nil && conn.enforceOwnership {
		if fenceLease == nil || fenceLease.Token() == "" {
			return "", nil, false, ErrAgentOwnershipFenceUncertain
		}
		event, state, err = h.store.AppendSessionCancelEventFenced(ctx, sessionID, deviceID, payload, maxEventBacklog, time.Now().UTC().Unix(), conn.ownerUID, h.nodeID, conn.connID, fenceLease.Token())
	} else {
		event, state, err = h.store.AppendSessionCancelEvent(ctx, sessionID, deviceID, payload, maxEventBacklog, time.Now().UTC().Unix())
	}
	if err != nil || state == nil || event.ID == "" {
		return "", nil, false, err
	}
	created := event.Data != nil
	if created {
		h.publishSessionEvent(sessionID, event)
	}
	return event.ID, state, created, nil
}

func (h *Handler) publishSessionEvent(sessionID string, event sessionEvent) {
	h.deliverToLocalSubscribers(sessionID, event)

	// Stamp origin before publishing so the bus goroutine on this node
	// knows to skip it (already delivered above).  sessionEvent is a
	// value type, so this does not mutate the copy sent to local subs.
	event.OriginNodeID = h.nodeID
	pubCtx, pubCancel := context.WithTimeout(context.Background(), sessionBusPublishTimeout)
	defer pubCancel()
	if err := h.bus.PublishSessionEvent(pubCtx, sessionID, event); err != nil {
		slog.Warn("session event bus publish failed", "session", sessionID, "event", event.ID, "err", err)
	}
}

// cancelAppendRetryAttempts / cancelAppendRetryBackoff / cancelRetryBudget
// bound the retry of a failed durable step of the terminal cancel path (the
// `session.cancelled` append and the confirmation stamp; review hardening
// round 4 P2, round 5 P2 #4). Retries detach from early WebSocket cancellation
// but never extend the parent frame's absolute deadline. Exponential backoff:
// 100, 200, 400, 800, 1600 ms (≈3 s of waiting), capped by both the remaining
// frame budget and a 10 s retry ceiling. Package-level so tests can shorten
// them.
var (
	cancelAppendRetryAttempts = 5
	cancelAppendRetryBackoff  = 100 * time.Millisecond
	cancelRetryBudget         = 10 * time.Second
)

// retryTerminalCancelStep runs step until it succeeds, with bounded
// exponential backoff on a detached context (see cancelAppendRetryAttempts).
// Returns false if every attempt failed or the handler is shutting down.
func (h *Handler) retryTerminalCancelStep(parent context.Context, step func(ctx context.Context) bool) bool {
	deadline := time.Now().Add(cancelRetryBudget)
	// Detach from an early WebSocket cancellation so a terminal write can
	// finish, but retain the inbound frame's original absolute deadline. This
	// prevents a store call from consuming the full frame budget and then
	// starting a second ten-second hold under the ownership fence.
	if parent != nil {
		if parentDeadline, ok := parent.Deadline(); ok && parentDeadline.Before(deadline) {
			deadline = parentDeadline
		}
	}
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	backoff := cancelAppendRetryBackoff
	for attempt := 0; attempt < cancelAppendRetryAttempts; attempt++ {
		select {
		case <-h.done:
			return false
		case <-ctx.Done():
			return false
		case <-time.After(backoff):
		}
		if step(ctx) {
			return true
		}
		backoff *= 2
	}
	return false
}

// retryAppendSessionCancelEvent re-attempts the atomic terminal append/stamp.
// The store operation is idempotent by CancelEventID, so an ambiguous first
// reply cannot create a second terminal event.
func (h *Handler) retryAppendSessionCancelEvent(parent context.Context, sessionID, deviceID string, payload []byte, conn *agentConn, fenceLease *agentConnectionOwnershipFenceLease) (string, *sessionState, bool, error) {
	id := ""
	var state *sessionState
	created := false
	var terminalErr error
	var lastErr error
	h.retryTerminalCancelStep(parent, func(ctx context.Context) bool {
		var err error
		id, state, created, err = h.appendSessionCancelEvent(ctx, sessionID, deviceID, payload, conn, fenceLease)
		lastErr = err
		if isAgentOwnershipFenceError(err) {
			terminalErr = err
			return true
		}
		return id != "" && state != nil
	})
	if terminalErr == nil {
		terminalErr = lastErr
	}
	return id, state, created, terminalErr
}

// deliverToLocalSubscribers pushes the event to all local SSE subscribers for
// the session. Slow subscribers whose channel is full are evicted so they
// reconnect and replay from Last-Event-ID.
func (h *Handler) deliverToLocalSubscribers(sessionID string, event sessionEvent) {
	h.mu.RLock()
	subs := h.subs[sessionID]
	snapshot := make([]*sseSubscriber, 0, len(subs))
	for sub := range subs {
		snapshot = append(snapshot, sub)
	}
	h.mu.RUnlock()

	var toEvict []*sseSubscriber
	for _, sub := range snapshot {
		select {
		case sub.ch <- event:
		default:
			toEvict = append(toEvict, sub)
		}
	}
	for _, sub := range toEvict {
		h.evictSubscriber(sessionID, sub)
	}
}

// Built-in stores copy only unseen frames because live streams consult
// the log on each notification.
type sessionEventReader interface {
	listSessionEventsAfter(context.Context, string, string) ([]sessionEvent, error)
}

func (s *InMemoryStateStore) listSessionEventsAfter(_ context.Context, sessionID, cursor string) ([]sessionEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	events := s.events[sessionID]
	first := len(events)
	for first > 0 && eventIDGreaterThan(events[first-1].ID, cursor) {
		first--
	}
	out := make([]sessionEvent, len(events)-first)
	for i, event := range events[first:] {
		out[i] = cloneSessionEvent(event)
	}
	return out, nil
}

func (h *Handler) replayEvents(ctx context.Context, sessionID, cursor string) []sessionEvent {
	var events []sessionEvent
	var err error
	if reader, ok := h.store.(sessionEventReader); ok {
		events, err = reader.listSessionEventsAfter(ctx, sessionID, cursor)
	} else {
		events, err = h.store.ListSessionEvents(ctx, sessionID)
		for len(events) > 0 && !eventIDGreaterThan(events[0].ID, cursor) {
			events = events[1:]
		}
	}
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("session event replay failed", "session", sessionID, "err", err)
		}
		return nil
	}
	return events
}

// sessionBusSubInflight is a sentinel value stored in h.sessionBusSubs to
// indicate that a goroutine is already attempting to establish the bus
// subscription for a session. This prevents duplicate concurrent attempts
// (thundering herd) while keeping subscribe() non-blocking.
var sessionBusSubInflight = &sessionBusSub{}

func (h *Handler) subscribe(sessionID, uid string) (*sseSubscriber, bool) {
	if h.isAgentClosing() {
		return nil, false
	}
	sub := &sseSubscriber{
		ch:        make(chan sessionEvent, 64),
		catchup:   make(chan struct{}, 1),
		sessionID: sessionID,
		uid:       uid,
		evicted:   make(chan struct{}),
	}
	h.mu.Lock()
	if len(h.subs[sessionID]) >= maxSSESubscribersPerSession ||
		h.subscriberCountByUID[uid] >= maxSSESubscribersPerUID ||
		h.subscriberCountTotal >= maxSSESubscribersGlobal {
		h.mu.Unlock()
		return nil, false
	}
	if _, ok := h.subs[sessionID]; !ok {
		h.subs[sessionID] = make(map[*sseSubscriber]struct{})
	}
	h.subs[sessionID][sub] = struct{}{}
	h.subscriberCountByUID[uid]++
	h.subscriberCountTotal++
	_, hasBusSub := h.sessionBusSubs[sessionID]
	if !hasBusSub {
		// Reserve a placeholder so concurrent callers see an in-flight
		// attempt and skip launching another goroutine.
		h.sessionBusSubs[sessionID] = sessionBusSubInflight
	}
	h.mu.Unlock()

	if !hasBusSub {
		if !h.launchSessionBusSub(sessionID) {
			h.unsubscribe(sessionID, sub)
			return nil, false
		}
	} else if h.isAgentClosing() {
		h.unsubscribe(sessionID, sub)
		return nil, false
	}

	return sub, true
}

// sessionBusSubMaxRetries is the maximum number of retry attempts for the
// initial bus subscription before giving up and clearing the inflight
// sentinel so the next subscribe() call can try again.
const sessionBusSubMaxRetries = 5

// startSessionBusSub creates a single handler-level bus subscription for a
// session. A dedicated goroutine reads from the bus and calls
// deliverToLocalSubscribers for events from other nodes. Events whose
// OriginNodeID matches the local node are skipped. Safe to call concurrently;
// a double-check under write lock prevents duplicate subscriptions.
//
// If the initial subscription fails transiently, the function retries with
// jittered exponential backoff up to sessionBusSubMaxRetries times. If all
// attempts fail, the inflight sentinel is cleared so the next incoming
// subscribe() call can trigger a fresh attempt. Existing subscribers are NOT
// evicted — they continue receiving local-node events and will gain
// cross-node delivery once a subsequent attempt succeeds.
func (h *Handler) clearSessionBusSubInflight(sessionID string) {
	h.mu.Lock()
	if h.sessionBusSubs[sessionID] == sessionBusSubInflight {
		delete(h.sessionBusSubs, sessionID)
	}
	h.mu.Unlock()
}

func (h *Handler) launchSessionBusSub(sessionID string) bool {
	started := h.goAgentWork(func(lifecycleCtx context.Context) {
		h.startSessionBusSub(lifecycleCtx, sessionID)
	})
	if !started {
		h.clearSessionBusSubInflight(sessionID)
	}
	return started
}

func (h *Handler) startSessionBusSub(lifecycleCtx context.Context, sessionID string) {
	busCtx, busCancel := context.WithCancel(lifecycleCtx)
	busCh := make(chan sessionEvent, 64)

	// cleanupInflight removes the sentinel placeholder from the map so that a
	// future subscribe() call can try again.
	cleanupInflight := func() {
		h.clearSessionBusSubInflight(sessionID)
	}

	var unsubBus func()
	var err error
	backoff := 500 * time.Millisecond
	const maxBackoff = 5 * time.Second
	for attempt := range sessionBusSubMaxRetries {
		unsubBus, err = h.bus.SubscribeSessionEvents(busCtx, sessionID, busCh)
		if err == nil {
			break
		}
		slog.Warn("session bus subscribe failed, retrying",
			"session", sessionID, "attempt", attempt+1, "err", err)

		// Jitter: 75-125% of current backoff to prevent thundering herd
		// when many sessions retry simultaneously after a Redis blip.
		jittered := time.Duration(float64(backoff) * (0.75 + rand.Float64()*0.5))

		// Bail out early if the handler is shutting down or all subscribers left.
		select {
		case <-lifecycleCtx.Done():
			busCancel()
			cleanupInflight()
			return
		case <-h.done:
			busCancel()
			cleanupInflight()
			return
		case <-time.After(jittered):
		}
		backoff = min(backoff*2, maxBackoff)

		h.mu.RLock()
		hasSubscribers := len(h.subs[sessionID]) > 0
		h.mu.RUnlock()
		if !hasSubscribers {
			busCancel()
			cleanupInflight()
			return
		}
	}
	if err != nil {
		busCancel()
		slog.Error("session bus subscribe failed after retries; clearing sentinel for future retry",
			"session", sessionID, "err", err)
		cleanupInflight()
		return
	}
	bs := &sessionBusSub{cancel: busCancel, unsub: unsubBus}

	// This subscription now collects events as we check whether there is
	// anything to replay. Only the SSE writer knows its delivered cursor.
	// Wake it even if the previous subscription began with an empty log.
	seedCtx, seedCancel := context.WithTimeout(lifecycleCtx, 5*time.Second)
	events, readErr := h.store.ListSessionEvents(seedCtx, sessionID)
	seedCancel()
	needsCatchup := readErr != nil || len(events) != 0

	h.mu.Lock()
	existing := h.sessionBusSubs[sessionID]
	if existing != nil && existing != sessionBusSubInflight {
		// Another goroutine installed a real subscription — discard ours.
		h.mu.Unlock()
		bs.stop()
		return
	}
	if len(h.subs[sessionID]) == 0 {
		// The subscriber that triggered this call already disconnected.
		delete(h.sessionBusSubs, sessionID)
		h.mu.Unlock()
		bs.stop()
		return
	}
	nodeID := h.nodeID
	h.sessionBusSubs[sessionID] = bs
	if needsCatchup {
		// One coalesced wakeup drains every missed frame in order. A full
		// live-notification buffer must not evict a subscriber on reconnect.
		for sub := range h.subs[sessionID] {
			select {
			case sub.catchup <- struct{}{}:
			default:
			}
		}
	}
	h.mu.Unlock()

	defer func() {
		bs.stop()
		// Remove our subscription first. Only reserve a replacement after
		// confirming the handler is still live; shutdown must not strand the
		// inflight sentinel or admit another untracked restart.
		h.mu.Lock()
		if h.sessionBusSubs[sessionID] == bs {
			delete(h.sessionBusSubs, sessionID)
		}
		hasSubscribers := len(h.subs[sessionID]) > 0
		h.mu.Unlock()
		if !hasSubscribers {
			return
		}
		select {
		case <-lifecycleCtx.Done():
			return
		case <-h.done:
			return
		default:
		}

		h.mu.Lock()
		restart := len(h.subs[sessionID]) > 0
		if _, exists := h.sessionBusSubs[sessionID]; exists {
			restart = false
		} else if restart {
			h.sessionBusSubs[sessionID] = sessionBusSubInflight
		}
		h.mu.Unlock()
		if !restart {
			return
		}
		h.launchSessionBusSub(sessionID)
	}()

	for {
		select {
		case <-busCtx.Done():
			return
		case <-h.done:
			return
		case evt, ok := <-busCh:
			if !ok {
				return
			}
			if evt.OriginNodeID == nodeID {
				continue
			}
			h.deliverToLocalSubscribers(sessionID, evt)
		}
	}
}

// removeSessionBusSub extracts and removes the bus subscription for a session
// from the map. Must be called with h.mu held for write. The caller must call
// stop() on the returned value after releasing h.mu.
// Returns nil for the in-flight sentinel (no resources to release).
func (h *Handler) removeSessionBusSub(sessionID string) *sessionBusSub {
	bs, ok := h.sessionBusSubs[sessionID]
	if ok {
		delete(h.sessionBusSubs, sessionID)
	}
	if bs == sessionBusSubInflight {
		return nil
	}
	return bs
}

// evictSubscriber removes and signals a single subscriber. Safe for concurrent use.
func (h *Handler) evictSubscriber(sessionID string, sub *sseSubscriber) {
	var bs *sessionBusSub
	h.mu.Lock()
	if subs, ok := h.subs[sessionID]; ok {
		if _, present := subs[sub]; present {
			delete(subs, sub)
			h.decrementSubscriberCountLocked(sub)
		}
		if len(subs) == 0 {
			delete(h.subs, sessionID)
			bs = h.removeSessionBusSub(sessionID)
		}
	}
	h.mu.Unlock()
	sub.evict()
	bs.stop()
}

func (h *Handler) unsubscribe(sessionID string, sub *sseSubscriber) {
	var bs *sessionBusSub
	h.mu.Lock()
	if subs, ok := h.subs[sessionID]; ok {
		if _, present := subs[sub]; present {
			delete(subs, sub)
			h.decrementSubscriberCountLocked(sub)
		}
		if len(subs) == 0 {
			delete(h.subs, sessionID)
			bs = h.removeSessionBusSub(sessionID)
		}
	}
	h.mu.Unlock()
	sub.evict()
	bs.stop()
}

func (h *Handler) decrementSubscriberCountLocked(sub *sseSubscriber) {
	if sub == nil {
		return
	}
	if h.subscriberCountByUID[sub.uid] <= 1 {
		delete(h.subscriberCountByUID, sub.uid)
	} else {
		h.subscriberCountByUID[sub.uid]--
	}
	if h.subscriberCountTotal > 0 {
		h.subscriberCountTotal--
	}
}

// evictSubscribersByUID evicts all SSE subscribers for the given UID on sessions
// associated with the given device.
func (h *Handler) evictSubscribersByUID(ctx context.Context, uid, deviceID string) {
	sessions, err := h.store.ListSessionsByDevice(ctx, deviceID)
	if err != nil {
		return
	}

	deviceSessions := make(map[string]struct{})
	for _, state := range sessions {
		if state == nil {
			continue
		}
		deviceSessions[state.SessionID] = struct{}{}
	}

	var busSubsToStop []*sessionBusSub
	h.mu.Lock()
	for sid := range deviceSessions {
		subs, ok := h.subs[sid]
		if !ok {
			continue
		}
		for sub := range subs {
			if sub.uid == uid {
				delete(subs, sub)
				h.decrementSubscriberCountLocked(sub)
				sub.evict()
			}
		}
		if len(subs) == 0 {
			delete(h.subs, sid)
			if bs := h.removeSessionBusSub(sid); bs != nil {
				busSubsToStop = append(busSubsToStop, bs)
			}
		}
	}
	h.mu.Unlock()
	for _, bs := range busSubsToStop {
		bs.stop()
	}
}

// eventIDGreaterThan returns true when event a should be considered newer than b.
// Supports both plain numeric IDs (in-memory store: "1", "2", ...) and Redis
// Stream IDs ("1741360000000-0"). We treat invalid or empty values as "no
// cursor" to avoid suppressing live events when a client sends a malformed cursor.
func eventIDGreaterThan(a, b string) bool {
	if b == "" {
		return true
	}
	// Try Redis Stream ID format first (ms-seq).
	aMs, aSeq, aOk := parseStreamID(a)
	bMs, bSeq, bOk := parseStreamID(b)
	if aOk && bOk {
		if aMs != bMs {
			return aMs > bMs
		}
		return aSeq > bSeq
	}
	// Fall back to plain numeric comparison.
	aInt, aErr := strconv.ParseInt(a, 10, 64)
	bInt, bErr := strconv.ParseInt(b, 10, 64)
	if bErr != nil {
		return true
	}
	if aErr != nil {
		return true
	}
	return aInt > bInt
}

// parseStreamID parses a Redis Stream ID of the form "ms-seq".
func parseStreamID(id string) (ms int64, seq int64, ok bool) {
	dash := strings.IndexByte(id, '-')
	if dash < 0 {
		return 0, 0, false
	}
	var err error
	ms, err = strconv.ParseInt(id[:dash], 10, 64)
	if err != nil {
		return 0, 0, false
	}
	seq, err = strconv.ParseInt(id[dash+1:], 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return ms, seq, true
}

func writeSSEComment(w *bufio.Writer, comment string) error {
	if _, err := w.WriteString(":" + comment + "\n\n"); err != nil {
		return err
	}
	return w.Flush()
}

func writeSSEEvent(w *bufio.Writer, event sessionEvent) error {
	if _, err := w.WriteString("id: " + event.ID + "\n"); err != nil {
		return err
	}
	if _, err := w.WriteString("event: session.event\n"); err != nil {
		return err
	}
	if _, err := w.WriteString("data: " + string(event.Data) + "\n\n"); err != nil {
		return err
	}
	return w.Flush()
}
