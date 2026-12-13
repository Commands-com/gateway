package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/gofiber/fiber/v3"
	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
)

// Spec 57 review hardening round 3 regression tests.

// startHangingRedis starts a fake Redis that completes the connection
// handshake (HELLO) but never answers any other command, so every script
// call times out AFTER it was sent (the ambiguous outcome). Returns a client
// with short timeouts and a counter of EVAL/EVALSHA commands received.
func startHangingRedis(t *testing.T) (*redis.Client, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	evalCommands := &atomic.Int32{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1<<16)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					data := strings.ToLower(string(buf[:n])) // go-redis sends lowercase command names
					evalCommands.Add(int32(strings.Count(data, "\r\neval")))
					if strings.Contains(data, "\r\nhello\r\n") {
						_, _ = c.Write([]byte("*0\r\n")) // empty HELLO reply
					}
				}
			}(c)
		}
	}()
	rdb := redis.NewClient(&redis.Options{
		Addr:            ln.Addr().String(),
		Protocol:        2,
		DisableIdentity: true,
		DialTimeout:     500 * time.Millisecond,
		ReadTimeout:     100 * time.Millisecond,
		WriteTimeout:    100 * time.Millisecond,
		MaxRetries:      -1, // keep the SCRIPT LOAD preload quick; the reserve client disables retries itself
	})
	t.Cleanup(func() { _ = rdb.Close() })
	return rdb, evalCommands
}

// ── P1: an unreadable ambiguous reservation fails closed (round 4, P1 #3) ──

func TestAmbiguousUnreadableUsageReservationFailsClosedGuardKept(t *testing.T) {
	rdb, evals := startHangingRedis(t)
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.AttachmentDailyByteLimit = 1 << 20
		cfg.SessionFramesPerSecond = 0 // limiters off: this test counts usage EVALs only
		cfg.AttachmentFramesPerSecond = 0
	}, HandlerOptions{RedisClient: rdb})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessambig1", "hs_ambig_1", "owner1", "owner@example.com")
	forwarded := captureForwarded(h)
	ctx := context.Background()
	evals.Store(0)

	// The reserve reply is lost (ambiguous) AND the durable reservation token
	// cannot be read back (Redis is fully unresponsive). The charge MAY have
	// landed — or the script may have returned LIMITED — so the gateway must
	// NOT relay (a lost LIMITED can no longer bypass a hard limit) and must
	// KEEP the guard (a possible charge is never double-spent). Round 4
	// changes the round-3 behavior of proceeding on an ambiguous reservation.
	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessambig1/messages",
		encryptedMessage("amb-1", 1, nil), "owner1", "owner@example.com", fiber.StatusServiceUnavailable,
		map[string]string{"X-Idempotency-Key": "ambig-idem-1"})
	if resp["error"] != "usage_unavailable" {
		t.Fatalf("an unreadable ambiguous reservation must fail closed, got %v", resp)
	}
	if resp["retryable"] != false {
		t.Fatalf("the guard is kept, so the response must not be retryable, got %v", resp)
	}
	if got := len(forwarded()); got != 0 {
		t.Fatalf("nothing may be relayed when the reservation is unresolved, got %d", got)
	}
	if got := evals.Load(); got != 1 {
		t.Fatalf("the reserve script must be sent exactly once (no retries), got %d", got)
	}
	state, _, _ := h.store.GetSession(ctx, "sessambig1")
	if state.SeqClientToAgent != 0 {
		t.Fatalf("the seq reservation must be rolled back, got %d", state.SeqClientToAgent)
	}

	// The guard is kept: an exact retry (same key) answers duplicate_request
	// with NO new reserve command and NO relay — a possible charge is never
	// double-spent.
	retry := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessambig1/messages",
		encryptedMessage("amb-1", 1, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": "ambig-idem-1"})
	if retry["error"] != "duplicate_request" {
		t.Fatalf("retry under the same idempotency key must be refused, got %v", retry)
	}
	if got := evals.Load(); got != 1 {
		t.Fatalf("retries must not issue a new reserve EVAL, got %d", got)
	}
	if got := len(forwarded()); got != 0 {
		t.Fatalf("retries must not relay, got %d frames", got)
	}
	if n := len(h.usage.usageByUser); n != 0 {
		t.Fatalf("no node-local accounting in a redis deployment, got %d entries", n)
	}
}

func TestDefiniteUsageFailureStillFailsClosedAndRetryable(t *testing.T) {
	rdb := redis.NewClient(&redis.Options{Addr: closedTCPPort(t), DialTimeout: 300 * time.Millisecond, MaxRetries: -1})
	t.Cleanup(func() { _ = rdb.Close() })
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.SessionFramesPerSecond = 0
	}, HandlerOptions{RedisClient: rdb})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessdef503", "hs_def_503", "owner1", "owner@example.com")
	forwarded := captureForwarded(h)

	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessdef503/messages",
		encryptedMessage("d1", 1, nil), "owner1", "owner@example.com", fiber.StatusServiceUnavailable,
		map[string]string{"X-Idempotency-Key": "def-idem-1"})
	if resp["error"] != "usage_unavailable" || resp["retryable"] != true {
		t.Fatalf("definite reservation failure: expected 503 usage_unavailable retryable, got %v", resp)
	}
	if got := len(forwarded()); got != 0 {
		t.Fatalf("nothing may be relayed on a definite reservation failure, got %d", got)
	}
	// Everything was rolled back: the same seq + key are accepted again
	// (and fail the same way while Redis is down).
	resp = mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessdef503/messages",
		encryptedMessage("d1", 1, nil), "owner1", "owner@example.com", fiber.StatusServiceUnavailable,
		map[string]string{"X-Idempotency-Key": "def-idem-1"})
	if resp["error"] != "usage_unavailable" {
		t.Fatalf("expected usage_unavailable on retry, got %v", resp)
	}
}

// refundBreakerBus fails every cross-node relay with a DEFINITE
// no-subscribers error and runs a hook first (used to break the usage
// backend between the reservation and the refund).
type refundBreakerBus struct {
	MessageBus
	onPublish func()
}

func (b *refundBreakerBus) PublishAgentRelay(context.Context, string, AgentRelayMessage) error {
	if b.onPublish != nil {
		b.onPublish()
	}
	return ErrMessageBusNoSubscribers
}

func TestFailedRefundKeepsIdempotencyGuard(t *testing.T) {
	rdb := newTestRedisClient(t)
	bus := &refundBreakerBus{MessageBus: NewInMemoryMessageBus()}
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.AttachmentDailyByteLimit = 1 << 20
		cfg.SessionFramesPerSecond = 0
	}, HandlerOptions{RedisClient: rdb, Bus: bus})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessrefund1", "hs_refund_1", "owner1", "owner@example.com")
	ctx := context.Background()
	moveDeviceToOtherNode(t, h, "ghost-node")

	// The reservation lands in Redis; the relay then fails definitely, and
	// by that time the refund path can no longer reach Redis.
	deadClient := redis.NewClient(&redis.Options{Addr: closedTCPPort(t), DialTimeout: 200 * time.Millisecond, MaxRetries: -1})
	t.Cleanup(func() { _ = deadClient.Close() })
	bus.onPublish = func() { h.usage.reserveClient = deadClient }

	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessrefund1/messages",
		encryptedMessage("rf-1", 1, nil), "owner1", "owner@example.com", fiber.StatusServiceUnavailable,
		map[string]string{"X-Idempotency-Key": "refund-idem-1"})
	if resp["error"] != "agent_unavailable" {
		t.Fatalf("expected 503 agent_unavailable, got %v", resp)
	}
	day := usageDay(time.Now().UTC())
	if got := rdb.Get(ctx, usageDailyKey("owner1", day)).Val(); got != "1" {
		t.Fatalf("the charge must stand when the refund fails, got daily=%q", got)
	}
	state, _, _ := h.store.GetSession(ctx, "sessrefund1")
	if state.SeqClientToAgent != 0 {
		t.Fatalf("definite non-delivery rolls back the seq, got %d", state.SeqClientToAgent)
	}
	// The idempotency guard is KEPT: a retry of the same message answers
	// duplicate_request instead of charging again.
	bus.onPublish = nil
	h.usage.reserveClient = newNonRetryingRedisClient(rdb)
	retry := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessrefund1/messages",
		encryptedMessage("rf-1", 1, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": "refund-idem-1"})
	if retry["error"] != "duplicate_request" {
		t.Fatalf("expected duplicate_request while the guard is kept, got %v", retry)
	}
	if got := rdb.Get(ctx, usageDailyKey("owner1", day)).Val(); got != "1" {
		t.Fatalf("a retry must never charge a second time, got daily=%q", got)
	}
	// Review hardening round 4 (P1 #4): the retained guard is DURABLE — the
	// rolled-back seq is poisoned, so even a DIFFERENT idempotency key that
	// presents the same seq is refused (it cannot slip past the guard once
	// the short idempotency window would have expired).
	poisoned := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessrefund1/messages",
		encryptedMessage("rf-1", 1, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": "refund-idem-1-different"})
	if poisoned["error"] != "duplicate_request" || poisoned["violation"] != "replay_detected" {
		t.Fatalf("a poisoned seq must be refused for any key, got %v", poisoned)
	}
	if got := rdb.Get(ctx, usageDailyKey("owner1", day)).Val(); got != "1" {
		t.Fatalf("a poisoned-seq retry must never charge a second time, got daily=%q", got)
	}
	// And the durable poison marker exists in the store.
	if p, err := h.store.IsSeqPoisoned(ctx, "sessrefund1", 1); err != nil || !p {
		t.Fatalf("seq 1 must be durably poisoned, poisoned=%v err=%v", p, err)
	}

	// A definite failure whose refund SUCCEEDS still releases everything (no
	// poison). Uses a fresh session because seq 1 on sessrefund1 is now
	// poisoned — the realistic client re-handshakes onto a new session.
	establishAcknowledgedSession(t, h, app, "sessrefund2", "hs_refund_2", "owner1", "owner@example.com")
	h.mu.Lock()
	delete(h.agents, "devowner1") // no local agent → the bus relay fails definitely (no subscriber)
	h.mu.Unlock()
	for attempt := 1; attempt <= 2; attempt++ {
		resp = mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessrefund2/messages",
			encryptedMessage("rf-2", 1, nil), "owner1", "owner@example.com", fiber.StatusServiceUnavailable,
			map[string]string{"X-Idempotency-Key": "refund-idem-2"})
		if resp["error"] != "agent_unavailable" {
			t.Fatalf("attempt %d: expected agent_unavailable, got %v", attempt, resp)
		}
	}
	if p, err := h.store.IsSeqPoisoned(ctx, "sessrefund2", 1); err != nil || p {
		t.Fatalf("a clean refund must NOT poison the seq, poisoned=%v err=%v", p, err)
	}
	if got := rdb.Get(ctx, usageDailyKey("owner1", day)).Val(); got != "1" {
		t.Fatalf("clean refunds must leave only the unrefundable charge, got daily=%q", got)
	}
}

// ── P1: contiguous sequence admission + per-session ordered relay ──

func TestSeqGapReturnsUnexpectedSeq(t *testing.T) {
	h := newFollowupHandler(nil)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessgap1", "hs_gap_1", "owner1", "owner@example.com")
	forwarded := captureForwarded(h)
	ctx := context.Background()
	post := func(id string, seq int, idem string, status int) map[string]any {
		return mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessgap1/messages",
			encryptedMessage(id, seq, nil), "owner1", "owner@example.com", status,
			map[string]string{"X-Idempotency-Key": idem})
	}

	post("g1", 1, "gap-idem-1", fiber.StatusAccepted)
	resp := post("g3", 3, "gap-idem-3", fiber.StatusConflict)
	if resp["error"] != "unexpected_seq" || resp["expected"] != float64(2) || resp["seq"] != float64(3) {
		t.Fatalf("seq 3 after 1 must be refused with unexpected_seq expected=2, got %v", resp)
	}
	state, _, _ := h.store.GetSession(ctx, "sessgap1")
	if state.SeqClientToAgent != 1 {
		t.Fatalf("a refused gap must not advance the seq, got %d", state.SeqClientToAgent)
	}
	if got := len(forwarded()); got != 1 {
		t.Fatalf("a refused gap must not be relayed, got %d frames", got)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != 1 {
		t.Fatalf("a refused gap must not be billed, got %d", got)
	}
	// The gap's idempotency key was released: the contiguous seq succeeds
	// under it.
	post("g2", 2, "gap-idem-3", fiber.StatusAccepted)
	post("g3", 3, "gap-idem-3b", fiber.StatusAccepted)
	resp = post("g3", 3, "gap-idem-3c", fiber.StatusConflict)
	if resp["error"] != "replay_detected" || resp["expected"] != float64(4) {
		t.Fatalf("replay must carry expected=4, got %v", resp)
	}
	resp = post("g9", 9, "gap-idem-9", fiber.StatusConflict)
	if resp["error"] != "unexpected_seq" || resp["expected"] != float64(4) {
		t.Fatalf("far gap must be refused with expected=4, got %v", resp)
	}
	if got := len(forwarded()); got != 3 {
		t.Fatalf("expected 3 relayed frames, got %d", got)
	}
}

func TestDeviceFrameGapIsDropped(t *testing.T) {
	h := newFollowupHandler(nil)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessdgap1", "hs_dgap_1", "owner1", "owner@example.com")
	ctx := context.Background()
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-dgap"}
	base := len(h.replayEvents(ctx, "sessdgap1", ""))
	result := func(seq int) map[string]any {
		return map[string]any{
			"type": "session.result", "session_id": "sessdgap1", "handshake_id": "hs_dgap_1",
			"message_id": "r" + strconv.Itoa(seq), "direction": "agent_to_client",
			"encrypted": true, "ciphertext": "abc", "nonce": "def", "tag": "ghi", "seq": seq,
		}
	}
	agentSeq := func() int {
		state, _, _ := h.store.GetSession(ctx, "sessdgap1")
		return state.SeqAgentToClient
	}

	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, result(1)), conn)
	if got := len(h.replayEvents(ctx, "sessdgap1", "")); got != base+1 || agentSeq() != 1 {
		t.Fatalf("seq 1 must be appended: events=%d base=%d seq=%d", got, base, agentSeq())
	}
	// Gap: seq 3 after 1 is dropped and the record is untouched.
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, result(3)), conn)
	if got := len(h.replayEvents(ctx, "sessdgap1", "")); got != base+1 || agentSeq() != 1 {
		t.Fatalf("seq 3 after 1 must be dropped: events=%d base=%d seq=%d", got, base, agentSeq())
	}
	// Contiguous frames still flow.
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, result(2)), conn)
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, result(3)), conn)
	if got := len(h.replayEvents(ctx, "sessdgap1", "")); got != base+3 || agentSeq() != 3 {
		t.Fatalf("seq 2,3 must be appended: events=%d base=%d seq=%d", got, base, agentSeq())
	}
	// Replay is still dropped.
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, result(3)), conn)
	if got := len(h.replayEvents(ctx, "sessdgap1", "")); got != base+3 || agentSeq() != 3 {
		t.Fatalf("replayed seq 3 must be dropped: events=%d base=%d seq=%d", got, base, agentSeq())
	}
}

func TestConcurrentContiguousPostsRelayInOrder(t *testing.T) {
	h := newFollowupHandler(nil)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessorder1", "hs_order_1", "owner1", "owner@example.com")

	var mu sync.Mutex
	var order []int
	h.agentWriteFn = func(_ *agentConn, payload map[string]any) error {
		seq, _ := extractPositiveInt(payload, "seq")
		if seq == 1 {
			// Slow write of seq 1: without per-session serialisation seq 2
			// (admitted right after seq 1's CAS) would be written first.
			time.Sleep(250 * time.Millisecond)
		}
		mu.Lock()
		order = append(order, seq)
		mu.Unlock()
		return nil
	}

	type outcome struct {
		status int
		body   map[string]any
	}
	results := make(chan outcome, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		st, body := rawPost(t, app, "/gateway/v1/sessions/sessorder1/messages",
			encryptedMessage("o1", 1, nil), "owner1", "owner@example.com", "order-idem-1")
		results <- outcome{st, body}
	}()
	time.Sleep(60 * time.Millisecond) // let seq 1 pass its CAS and enter the slow write
	go func() {
		defer wg.Done()
		st, body := rawPost(t, app, "/gateway/v1/sessions/sessorder1/messages",
			encryptedMessage("o2", 2, nil), "owner1", "owner@example.com", "order-idem-2")
		results <- outcome{st, body}
	}()
	wg.Wait()
	close(results)
	accepted, busy := 0, 0
	for r := range results {
		switch r.status {
		case fiber.StatusAccepted:
			accepted++
		case fiber.StatusTooManyRequests:
			busy++
		default:
			t.Fatalf("unexpected concurrent relay outcome %d %v", r.status, r.body)
		}
	}
	if accepted != 1 || busy != 1 {
		t.Fatalf("one relay must run and overlap must fail synchronously: accepted=%d busy=%d", accepted, busy)
	}
	mu.Lock()
	got := append([]int(nil), order...)
	mu.Unlock()
	if len(got) != 1 || got[0] != 1 {
		t.Fatalf("only the admitted frame may reach the device, got %v", got)
	}
	// The gate is released and forgotten once nobody holds it.
	h.mu.RLock()
	gates := len(h.relayGates)
	h.mu.RUnlock()
	if gates != 0 {
		t.Fatalf("relay gates must be released after use, got %d", gates)
	}
}

func TestSessionRelayGateRejectsOverlapAndReleases(t *testing.T) {
	h := newFollowupHandler(nil)
	release1, ok := h.tryAcquireSessionRelayGate("s1", "d1", "u1", 100)
	if !ok {
		t.Fatal("first relay must be admitted")
	}
	if _, ok := h.tryAcquireSessionRelayGate("s1", "d1", "u1", 100); ok {
		t.Fatalf("second holder must be rejected, not queued")
	}
	// Other sessions are independent.
	releaseOther, ok := h.tryAcquireSessionRelayGate("s2", "d1", "u1", 100)
	if !ok {
		t.Fatal("other session should be admitted")
	}
	releaseOther()
	release1()
	release1() // idempotent
	releaseAgain, ok := h.tryAcquireSessionRelayGate("s1", "d1", "u1", 100)
	if !ok {
		t.Fatal("slot must reopen after release")
	}
	releaseAgain()
	h.mu.RLock()
	n := len(h.relayGates)
	h.mu.RUnlock()
	if n != 0 {
		t.Fatalf("gates must be dropped when unused, got %d", n)
	}
}

// ── P2: idempotent Redis FPS member ──

func TestRedisFrameLimiterRetryIsIdempotent(t *testing.T) {
	rdb := newTestRedisClient(t)
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{RedisClient: rdb, NodeID: "node-a"})
	t.Cleanup(h.Close)
	ctx := context.Background()
	now := time.Now().UTC()
	member := frameRateMember("sess-retry", "owner1", "idem-1")
	if member == "" || member == frameRateMember("sess-retry", "owner1", "idem-2") {
		t.Fatalf("member must be derived from the idempotency identity")
	}

	if !h.allowSessionFrame(ctx, "sess-retry", frameClassAll, 1, now, member) {
		t.Fatalf("first attempt must be admitted")
	}
	// Retry of the same request (go-redis retry of a timed-out EVALSHA, or
	// a re-POST under the same idempotency key): admitted, not re-counted.
	if !h.allowSessionFrame(ctx, "sess-retry", frameClassAll, 1, now, member) {
		t.Fatalf("retry of an admitted request must be admitted again")
	}
	if n := rdb.ZCard(ctx, sessionFrameRateKeyPrefix+"sess-retry:"+frameClassAll).Val(); n != 1 {
		t.Fatalf("retry must not add a second member, got %d", n)
	}
	if h.allowSessionFrame(ctx, "sess-retry", frameClassAll, 1, now, frameRateMember("sess-retry", "owner1", "idem-2")) {
		t.Fatalf("a different request must be refused by the full window")
	}
	// Empty member: process-unique, counted every time.
	if h.allowSessionFrame(ctx, "sess-retry", frameClassAll, 1, now, "") {
		t.Fatalf("anonymous member must be counted")
	}
}

// ── P2: bounded, race-free local limiter ──

func TestLocalFrameLimiterBoundedLRU(t *testing.T) {
	l := newLocalFrameLimiter(3)
	now := time.Now()
	for _, k := range []string{"a", "b", "c"} {
		if !l.allow(k, 1, now) {
			t.Fatalf("first frame for %s must be admitted", k)
		}
	}
	if l.allow("a", 1, now) {
		t.Fatalf("window for a is full")
	}
	// "b" is now the least recently used: adding "d" evicts it.
	l.allow("d", 1, now)
	if l.len() != 3 {
		t.Fatalf("map must stay bounded at 3, got %d", l.len())
	}
	if l.allow("a", 1, now) {
		t.Fatalf("a must still be tracked (recently used)")
	}
	if !l.allow("b", 1, now) {
		t.Fatalf("b was evicted and must start a fresh window")
	}
	if l.len() != 3 {
		t.Fatalf("map must stay bounded at 3 after re-adding b, got %d", l.len())
	}
	l.forget("b")
	l.forget("missing")
	if l.len() != 2 {
		t.Fatalf("forget must drop the entry, got %d", l.len())
	}
	// New second resets a window.
	if !l.allow("a", 1, now.Add(time.Second)) {
		t.Fatalf("window must reset on the next second")
	}
	if l.allow("x", 0, now) != true {
		t.Fatalf("limit <= 0 disables the check")
	}
}

func TestLocalFrameLimiterConcurrentAccess(t *testing.T) {
	l := newLocalFrameLimiter(64)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			now := time.Now()
			for i := 0; i < 2000; i++ {
				l.allow("k"+strconv.Itoa((g*7+i)%200), 5, now)
				if i%50 == 0 {
					l.forget("k" + strconv.Itoa(i%200))
				}
			}
		}(g)
	}
	wg.Wait()
	if l.len() > 64 {
		t.Fatalf("limiter grew past its bound: %d", l.len())
	}
}

// ── P2: in-memory bus partial delivery is ambiguous ──

func TestInMemoryBusPartialDeliveryIsAmbiguous(t *testing.T) {
	bus := NewInMemoryMessageBus()
	ctx := context.Background()
	fast := make(chan AgentRelayMessage, 1)
	stuck := make(chan AgentRelayMessage) // nobody reads
	unsubFast, _ := bus.SubscribeAgentRelay(ctx, "node-x", fast)
	defer unsubFast()
	unsubStuck, _ := bus.SubscribeAgentRelay(ctx, "node-x", stuck)
	defer unsubStuck()

	// Try until the iteration order delivers to `fast` first (map order is
	// random); a run that hits `stuck` first is a plain backpressure case.
	var partial, backpressure int
	for i := 0; i < 40 && partial == 0; i++ {
		pubCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		err := bus.PublishAgentRelay(pubCtx, "node-x", AgentRelayMessage{RelayID: "r" + strconv.Itoa(i)})
		cancel()
		switch {
		case errors.Is(err, ErrMessageBusPartialDelivery):
			partial++
			if errors.Is(err, ErrMessageBusBackpressure) {
				t.Fatalf("partial delivery must not also match backpressure: %v", err)
			}
		case errors.Is(err, ErrMessageBusBackpressure):
			backpressure++
		default:
			t.Fatalf("unexpected result: %v", err)
		}
		select {
		case <-fast:
		default:
		}
	}
	if partial == 0 {
		t.Fatalf("expected at least one partial delivery, got backpressure=%d", backpressure)
	}

	// A single stuck subscriber is still definite backpressure.
	unsubFast()
	pubCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err := bus.PublishAgentRelay(pubCtx, "node-x", AgentRelayMessage{RelayID: "solo"}); !errors.Is(err, ErrMessageBusBackpressure) || errors.Is(err, ErrMessageBusPartialDelivery) {
		t.Fatalf("expected definite backpressure with no delivery, got %v", err)
	}
}

func TestBusPartialDeliveryYieldsDeliveryUnconfirmed(t *testing.T) {
	bus := &publishFailBus{MessageBus: NewInMemoryMessageBus(), err: fmt.Errorf("%w: 1 of 2 subscribers reached", ErrMessageBusPartialDelivery)}
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.RequireEncryptedFrames = false
		cfg.EnforceUsageEntitlements = true
		cfg.FreeDailyMessageLimit = 50
		cfg.AttachmentDailyByteLimit = 1 << 20
	}, HandlerOptions{Bus: bus})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sesspartial1", "hs_partial_1", "owner1", "owner@example.com")
	ctx := context.Background()
	moveDeviceToOtherNode(t, h, "other-node")

	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sesspartial1/messages",
		encryptedMessage("p1", 1, nil), "owner1", "owner@example.com", fiber.StatusAccepted,
		map[string]string{"X-Idempotency-Key": "partial-idem-1"})
	if resp["status"] != "delivery_unconfirmed" {
		t.Fatalf("partial bus delivery is ambiguous: expected delivery_unconfirmed, got %v", resp)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != 1 {
		t.Fatalf("ambiguous delivery keeps the charge, got %d", got)
	}
	assertReservationsKept(t, app, "sesspartial1", "partial-idem-1", 1)
}

// ── P2: cancel grace vs SSE catch-up ──

func TestCancelGraceKnobsAndDefaults(t *testing.T) {
	h := newFollowupHandler(nil)
	if h.cancelGrace() != sessionCancelGrace || h.sseCatchup() != sseCatchupInterval {
		t.Fatalf("zero config must use the package defaults: grace=%s catchup=%s", h.cancelGrace(), h.sseCatchup())
	}
	if !(h.cancelGrace() > h.sseCatchup()) {
		t.Fatalf("default grace (%s) must exceed the SSE catch-up interval (%s)", h.cancelGrace(), h.sseCatchup())
	}
	if h.cancelGrace() != time.Duration(config.DefaultSessionCancelGraceSeconds)*time.Second ||
		h.sseCatchup() != time.Duration(config.DefaultSSECatchupIntervalSeconds)*time.Second {
		t.Fatalf("package defaults must match the config defaults: grace=%s catchup=%s", h.cancelGrace(), h.sseCatchup())
	}

	h2 := newFollowupHandler(func(cfg *config.Config) {
		cfg.SSECatchupInterval = 20 * time.Millisecond
		cfg.SessionCancelGrace = 60 * time.Millisecond
	})
	if h2.cancelGrace() != 60*time.Millisecond || h2.sseCatchup() != 20*time.Millisecond {
		t.Fatalf("configured knobs must win: grace=%s catchup=%s", h2.cancelGrace(), h2.sseCatchup())
	}
	// The configured grace drives the cleanup timer.
	app := newGatewayTestApp(h2)
	establishAcknowledgedSession(t, h2, app, "sessgrace1", "hs_grace_1", "owner1", "owner@example.com")
	ctx := context.Background()
	if _, err := h2.markSessionCancelled(ctx, "sessgrace1"); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	h2.scheduleCancelledSessionCleanup("sessgrace1")
	time.Sleep(30 * time.Millisecond)
	if _, found, _ := h2.store.GetSession(ctx, "sessgrace1"); !found {
		t.Fatalf("record must survive until the grace elapses")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, found, _ := h2.store.GetSession(ctx, "sessgrace1"); !found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("record must be deleted after the configured grace")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ── P2: DynamoDB snapshot compare-and-set ──

func TestUsageSnapshotVersionGuard(t *testing.T) {
	var (
		mu     sync.Mutex
		bodies []map[string]any
		stale  atomic.Bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		mu.Lock()
		bodies = append(bodies, body)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		if stale.Load() {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"__type":"com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException","message":"The conditional request failed"}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	client := dynamodb.New(dynamodb.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(srv.URL),
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, nil
		}),
		RetryMaxAttempts: 1,
	})
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1}, rdb, client)
	t.Cleanup(svc.Close)
	ctx := context.Background()

	if err := svc.writeUsageSnapshotToDynamo(ctx, "u1", "2026-08-28", 5, 100, 1756400000123456, time.Now().UTC()); err != nil {
		t.Fatalf("snapshot write: %v", err)
	}
	mu.Lock()
	if len(bodies) != 2 {
		mu.Unlock()
		t.Fatalf("expected independent daily and total UpdateItems, got %d", len(bodies))
	}
	totalBody := bodies[0]
	dailyBody := bodies[1]
	mu.Unlock()
	dailyCond, _ := dailyBody["ConditionExpression"].(string)
	if dailyCond != "attribute_not_exists(dailyUsageVersions.#d) OR dailyUsageVersions.#d < :version" {
		t.Fatalf("daily snapshot must use a per-day version, got %q", dailyCond)
	}
	cond, _ := totalBody["ConditionExpression"].(string)
	if cond != "attribute_not_exists(usageVersion) OR usageVersion < :version" {
		t.Fatalf("total snapshot must be a compare-and-set on usageVersion, got %q", cond)
	}
	if expr, _ := totalBody["UpdateExpression"].(string); !strings.Contains(expr, "usageVersion = :version") {
		t.Fatalf("snapshot must store its version, got %q", expr)
	}
	values, _ := totalBody["ExpressionAttributeValues"].(map[string]any)
	version, _ := values[":version"].(map[string]any)
	if version["N"] != "1756400000123456" {
		t.Fatalf("expected :version=1756400000123456, got %v", values[":version"])
	}

	// A stale snapshot (newer version already stored) is dropped silently:
	// nil error, and no fallback/retry write.
	stale.Store(true)
	if err := svc.writeUsageSnapshotToDynamo(ctx, "u1", "2026-08-28", 4, 99, 1756400000000001, time.Now().UTC()); err != nil {
		t.Fatalf("stale snapshot must be dropped without error, got %v", err)
	}
	mu.Lock()
	n := len(bodies)
	mu.Unlock()
	if n != 4 {
		t.Fatalf("stale snapshot must not retry, got %d requests", n)
	}

	// Version 0 (legacy reply) writes unconditionally.
	stale.Store(false)
	if err := svc.writeUsageSnapshotToDynamo(ctx, "u1", "2026-08-28", 6, 101, 0, time.Now().UTC()); err != nil {
		t.Fatalf("legacy snapshot write: %v", err)
	}
	mu.Lock()
	lastTotal := bodies[len(bodies)-2]
	lastDaily := bodies[len(bodies)-1]
	mu.Unlock()
	if _, has := lastDaily["ConditionExpression"]; has {
		t.Fatalf("version 0 daily write must be unconditional, got %v", lastDaily["ConditionExpression"])
	}
	if _, has := lastTotal["ConditionExpression"]; has {
		t.Fatalf("version 0 total write must be unconditional, got %v", lastTotal["ConditionExpression"])
	}
}

func TestUsageVersionsAreStrictlyIncreasing(t *testing.T) {
	now := time.Unix(1756400000, 0)
	v1 := usageVersionMemory(0, now)
	v2 := usageVersionMemory(v1, now)                 // same microsecond
	v3 := usageVersionMemory(v2, now.Add(-time.Hour)) // clock stepped back
	v4 := usageVersionMemory(v3, now.Add(time.Second))
	if !(v1 < v2 && v2 < v3 && v3 < v4) {
		t.Fatalf("versions must be strictly increasing: %d %d %d %d", v1, v2, v3, v4)
	}
	if v4 != now.Add(time.Second).UnixMicro() {
		t.Fatalf("a later clock reading must be used as-is, got %d", v4)
	}

	// Memory backend: every mutation bumps the counter version.
	svc := newUsageService(&config.Config{}, nil, nil)
	ctx := context.Background()
	res, _, err := svc.tryConsumeMessage(ctx, "vuser", 1, 0, "")
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	first := svc.usageByUser["vuser"].Version
	if first <= 0 {
		t.Fatalf("expected a version after the charge, got %d", first)
	}
	if err := svc.refundMessage(ctx, res); err != nil {
		t.Fatalf("refund: %v", err)
	}
	if got := svc.usageByUser["vuser"].Version; got <= first {
		t.Fatalf("refund must advance the version: %d -> %d", first, got)
	}
}

func TestRedisUsageScriptsReturnVersions(t *testing.T) {
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{}, rdb, nil)
	t.Cleanup(svc.Close)
	ctx := context.Background()
	day := usageDay(time.Now().UTC())

	const token1 = "version-charge-1"
	const token2 = "version-charge-2"
	_, _, _, v1, err := svc.usageScript.UpdateUsage(ctx, rdb, "vuser", day, 1, "", "", 0, token1, 300)
	if err != nil || v1 <= 0 {
		t.Fatalf("expected a positive version from the charge script, got %d err=%v", v1, err)
	}
	_, _, _, v2, err := svc.usageScript.UpdateUsage(ctx, rdb, "vuser", day, 1, "", "", 0, token2, 300)
	if err != nil || v2 <= v1 {
		t.Fatalf("versions must increase across charges: %d then %d err=%v", v1, v2, err)
	}
	refundID := usageRefundOutcomeID("vuser", day, 1, token2, 0, "")
	result, err := svc.refundScript.Run(ctx, rdb, []string{}, "vuser", day, "1", token2, "0", "0", "", refundID, 300).Result()
	if err != nil {
		t.Fatalf("refund script: %v", err)
	}
	values, ok := result.([]interface{})
	if !ok || len(values) != 4 {
		t.Fatalf("refund script must return {daily, total, version, bytes}, got %v", result)
	}
	v3, err := parseLuaInt(values[2])
	if err != nil || v3 <= v2 {
		t.Fatalf("refund version must be newer than the charge: %d then %d err=%v", v2, v3, err)
	}
	if got, _ := parseLuaInt(values[0]); got != 1 {
		t.Fatalf("expected daily=1 after two charges and one refund, got %d", got)
	}
}
