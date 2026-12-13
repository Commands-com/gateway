package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/config"
)

// Spec 57 review hardening round 4 regression tests.

// ── P1 #3: ambiguous reservations are RESOLVED from a durable token ──

// TestReserveTokenReadBackResolvesAmbiguous drives the reserve at a hanging
// server (so the reply is always lost = ambiguous) while the read-back client
// points at a live Redis with a pre-seeded token, faithfully simulating "the
// script executed and recorded its outcome, but the reply was lost".
func TestReserveTokenReadBackResolvesAmbiguous(t *testing.T) {
	real := newTestRedisClient(t)
	svc := newUsageService(&config.Config{IdempotencyTTLSeconds: 300}, real, nil)
	t.Cleanup(svc.Close)
	hanging, _ := startHangingRedis(t)
	svc.reserveClient = newNonRetryingRedisClient(hanging)
	ctx := context.Background()

	// CHARGED: resolves to a normal, refundable (non-ambiguous) receipt.
	if err := real.Set(ctx, usageResKey("tok-charged:m"), "1:3:9:1000", time.Minute).Err(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	res, today, err := svc.tryConsumeMessage(ctx, "u1", 1, 50, "tok-charged:m")
	if err != nil || res == nil || res.Ambiguous || res.Delta != 1 || today != 3 {
		t.Fatalf("charged token must resolve to a refundable receipt: res=%+v today=%d err=%v", res, today, err)
	}

	// LIMITED: resolves to errUsageLimitExceeded (no relay upstream).
	if err := real.Set(ctx, usageResKey("tok-limited:m"), "-1:50:50:1001", time.Minute).Err(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	res, today, err = svc.tryConsumeMessage(ctx, "u1", 1, 50, "tok-limited:m")
	if !errors.Is(err, errUsageLimitExceeded) || res != nil || today != 50 {
		t.Fatalf("limited token must resolve to errUsageLimitExceeded: res=%+v today=%d err=%v", res, today, err)
	}

	// UNREADABLE (token absent): fail closed, ambiguous so the caller keeps
	// its guard.
	res, _, err = svc.tryConsumeMessage(ctx, "u1", 1, 50, "tok-missing:m")
	if res != nil || !errors.Is(err, ErrUsageUnavailable) || !isAmbiguousUsageError(err) {
		t.Fatalf("unreadable token must fail closed as ambiguous: res=%+v err=%v", res, err)
	}

	// Byte meter: a limited byte token also resolves to errUsageLimitExceeded.
	if err := real.Set(ctx, usageResKey("tok-bytes-lim:b"), "-1:1000", time.Minute).Err(); err != nil {
		t.Fatalf("seed: %v", err)
	}
	bres, used, berr := svc.tryConsumeAttachmentBytes(ctx, "u1", 10, 1000, "tok-bytes-lim:b")
	if !errors.Is(berr, errUsageLimitExceeded) || bres != nil || used != 1000 {
		t.Fatalf("limited byte token must resolve to errUsageLimitExceeded: res=%+v used=%d err=%v", bres, used, berr)
	}
}

// TestHandlerAmbiguousReservationResolvedFromToken exercises the same
// resolution through the HTTP handler: a lost-reply CHARGED reservation still
// relays, and a lost-reply LIMITED reservation returns 402 and does NOT relay
// (the P1 #3 bypass is closed).
func TestHandlerAmbiguousReservationResolvedFromToken(t *testing.T) {
	real := newTestRedisClient(t)
	hanging, _ := startHangingRedis(t)
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.SessionFramesPerSecond = 0
		cfg.AttachmentFramesPerSecond = 0
		cfg.AttachmentDailyByteLimit = 1 << 20
		cfg.EnforceUsageEntitlements = true
		cfg.FreeDailyMessageLimit = 50
		cfg.IdempotencyTTLSeconds = 300
	}, HandlerOptions{RedisClient: real})
	t.Cleanup(h.Close)
	h.usage.reserveClient = newNonRetryingRedisClient(hanging) // reserve reply always lost
	// Round 5 (P1 #4): tokens are per attempt; pin the nonce so the test can
	// seed the exact token the attempt will read back.
	h.attemptNonce = func() string { return "attempt-fixed" }
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessres1", "hs_res_1", "owner1", "owner@example.com")
	forwarded := captureForwarded(h)
	ctx := context.Background()

	// CHARGED (message + bytes tokens seeded) → the relay proceeds.
	baseC := reservationTokenBase("sessres1", "owner1", "idem-charged", "attempt-fixed")
	_ = real.Set(ctx, usageResKey(baseC+":m"), "1:1:1:1000", time.Minute).Err()
	_ = real.Set(ctx, usageResKey(baseC+":b"), "1:16", time.Minute).Err()
	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessres1/messages",
		encryptedMessage("r1", 1, nil), "owner1", "owner@example.com", fiber.StatusAccepted,
		map[string]string{"X-Idempotency-Key": "idem-charged"})
	if resp["status"] != "forwarded_to_agent" {
		t.Fatalf("a charged (resolved) reservation must relay, got %v", resp)
	}
	if got := len(forwarded()); got != 1 {
		t.Fatalf("charged must relay exactly one frame, got %d", got)
	}

	// LIMITED (message token) → 402, and NOTHING relayed.
	baseL := reservationTokenBase("sessres1", "owner1", "idem-limited", "attempt-fixed")
	_ = real.Set(ctx, usageResKey(baseL+":m"), "-1:50:50:1001", time.Minute).Err()
	resp = mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessres1/messages",
		encryptedMessage("r2", 2, nil), "owner1", "owner@example.com", fiber.StatusPaymentRequired,
		map[string]string{"X-Idempotency-Key": "idem-limited"})
	if resp["error"] != "daily_message_limit_exceeded" {
		t.Fatalf("a limited (resolved) reservation must 402, got %v", resp)
	}
	if got := len(forwarded()); got != 1 {
		t.Fatalf("a lost-reply LIMITED reservation must NOT relay (P1 #3), got %d frames", got)
	}
	state, _, _ := h.store.GetSession(ctx, "sessres1")
	if state.SeqClientToAgent != 1 {
		t.Fatalf("the 402 must roll the seq back to 1, got %d", state.SeqClientToAgent)
	}
	if n := len(h.usage.usageByUser); n != 0 {
		t.Fatalf("no node-local accounting in a redis deployment, got %d entries", n)
	}
}

// ── P1 #4: retained guard is durable (poison seq + extended key) ──

func TestStorePoisonSeqAndIdempotencyKey(t *testing.T) {
	runForEachStore(t, "PoisonSeqAndIdempotencyKey", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		if p, err := store.IsSeqPoisoned(ctx, "s1", 3); err != nil || p {
			t.Fatalf("fresh seq must not be poisoned: p=%v err=%v", p, err)
		}
		if err := store.PoisonSeq(ctx, "s1", 3, time.Hour); err != nil {
			t.Fatalf("PoisonSeq: %v", err)
		}
		if p, err := store.IsSeqPoisoned(ctx, "s1", 3); err != nil || !p {
			t.Fatalf("seq must be poisoned after PoisonSeq: p=%v err=%v", p, err)
		}
		if p, _ := store.IsSeqPoisoned(ctx, "s1", 4); p {
			t.Fatalf("a different seq must be unaffected")
		}
		if p, _ := store.IsSeqPoisoned(ctx, "s2", 3); p {
			t.Fatalf("a different session must be unaffected")
		}
		// PoisonIdempotencyKey makes a key durably reserved.
		if retained, err := store.PoisonIdempotencyKey(ctx, "poison-key", "poison-attempt", time.Hour); err != nil || !retained {
			t.Fatalf("PoisonIdempotencyKey: %v", err)
		}
		if ok, err := store.CheckAndReserveIdempotencyKey(ctx, "poison-key", time.Minute); err != nil || ok {
			t.Fatalf("a poisoned idempotency key must read as already reserved: ok=%v err=%v", ok, err)
		}
	})
}

// ── P2: refunds force a snapshot write (bypass the sampling gate) ──

func newDynamoCapture(t *testing.T) (*dynamodb.Client, func() []map[string]any) {
	t.Helper()
	var (
		mu     sync.Mutex
		bodies []map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		// Record only snapshot writes (UpdateItem), not the memory backend's
		// seed GetItem read.
		if _, isUpdate := body["UpdateExpression"]; isUpdate {
			mu.Lock()
			bodies = append(bodies, body)
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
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
	snapshot := func() []map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return append([]map[string]any(nil), bodies...)
	}
	return client, snapshot
}

func TestRefundForcesSnapshotBypassingSampling(t *testing.T) {
	client, bodies := newDynamoCapture(t)
	// interval 1000: a single charge (total=1) is NOT on a sampling boundary.
	svc := newUsageService(&config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1000}, nil, client)
	ctx := context.Background()

	res, _, err := svc.tryConsumeMessage(ctx, "ru", 1, 0, "")
	if err != nil {
		t.Fatalf("charge: %v", err)
	}
	time.Sleep(60 * time.Millisecond)
	if got := len(bodies()); got != 0 {
		t.Fatalf("a non-sampled charge must not snapshot, got %d writes", got)
	}

	// The refund FORCES a snapshot even off the sampling boundary.
	if err := svc.refundMessage(ctx, res); err != nil {
		t.Fatalf("refund: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if len(bodies()) >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a refund must force a snapshot write even off the sampling boundary")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := latestUsageCountOf(bodies()); got != "0" {
		t.Fatalf("the forced refund snapshot must persist the corrected total 0, got %q", got)
	}
}

// ── P2: mutation versions come from a monotonic counter, not wall clock ──

func TestUsageVersionIsMonotonicCounter(t *testing.T) {
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{}, rdb, nil)
	t.Cleanup(svc.Close)
	ctx := context.Background()
	day := usageDay(time.Now().UTC())

	const token1 = "monotonic-charge-1"
	const token2 = "monotonic-charge-2"
	_, _, _, v1, err := svc.usageScript.UpdateUsage(ctx, rdb, "vc", day, 1, "", "", 0, token1, 300)
	if err != nil {
		t.Fatalf("charge: %v", err)
	}
	_, _, _, v2, err := svc.usageScript.UpdateUsage(ctx, rdb, "vc", day, 1, "", "", 0, token2, 300)
	if err != nil {
		t.Fatalf("charge2: %v", err)
	}
	// Consecutive mutations differ by exactly 1 — a counter (INCR), not a
	// wall-clock timestamp (two same-microsecond charges would tie under TIME).
	if v2 != v1+1 {
		t.Fatalf("versions must come from a monotonic INCR counter: %d then %d", v1, v2)
	}
	// The refund script shares the same per-owner counter and advances it.
	refundID := usageRefundOutcomeID("vc", day, 1, token2, 0, "")
	result, err := svc.refundScript.Run(ctx, rdb, []string{}, "vc", day, "1", token2, "0", "0", "", refundID, 300).Result()
	if err != nil {
		t.Fatalf("refund: %v", err)
	}
	vals, ok := result.([]interface{})
	if !ok || len(vals) != 4 {
		t.Fatalf("refund must return {daily,total,version,bytes}, got %v", result)
	}
	v3, _ := parseLuaInt(vals[2])
	if v3 != v2+1 {
		t.Fatalf("the refund must advance the shared counter by one: %d then %d", v2, v3)
	}
	// Seeded above any legacy microsecond snapshot.
	if v1 < 1_000_000_000_000_000 {
		t.Fatalf("the counter must be seeded above legacy microsecond versions, got %d", v1)
	}
}

// ── P1 #5: SSE eviction / rejection follows the device confirmation ──

func TestCancelEvictionDeadlineFollowsConfirmation(t *testing.T) {
	h := newFollowupHandler(func(cfg *config.Config) {
		cfg.SSECatchupInterval = 1 * time.Second
		cfg.SessionCancelGrace = 2 * time.Second
		cfg.CancelConfirmCapExtraSeconds = 1 // cap = 2*2s + 1s = 5s
	})
	base := time.Unix(1_000_000, 0)

	// A live session is never rejected on cancel grounds.
	if h.cancelStreamRejected(&sessionState{Status: "agent_acknowledged"}, base) {
		t.Fatalf("a live session must never be rejected")
	}

	grace := h.cancelGrace()
	cap := h.cancelConfirmCap()

	// Unconfirmed: open past the initial grace, rejected only past the cap.
	st := &sessionState{Status: sessionStatusCancelled, CancelledAt: base.Unix()}
	if h.cancelStreamRejected(st, base.Add(grace+time.Second)) {
		t.Fatalf("an unconfirmed cancel must stay open past the initial grace")
	}
	if !h.cancelStreamRejected(st, base.Add(cap+time.Second)) {
		t.Fatalf("an unconfirmed cancel must be rejected past the hard cap")
	}

	// Confirmed AFTER the initial grace: the deadline becomes confirmation+grace.
	confirmedAt := base.Add(4 * time.Second) // later than cancel+grace
	st.CancelConfirmedAt = confirmedAt.Unix()
	if h.cancelStreamRejected(st, confirmedAt.Add(grace-time.Second)) {
		t.Fatalf("within confirmation+grace the stream must stay open")
	}
	if !h.cancelStreamRejected(st, confirmedAt.Add(grace+time.Second)) {
		t.Fatalf("past confirmation+grace the stream must be rejected")
	}
}

func TestLateCancelConfirmationStillObservable(t *testing.T) {
	h := newFollowupHandler(func(cfg *config.Config) {
		cfg.SSECatchupInterval = 15 * time.Millisecond
		// Session timestamps are persisted in whole seconds. Keep this grace
		// above one second so the confirmation record cannot be reaped before
		// this test observes it under the race detector.
		cfg.SessionCancelGrace = 2 * time.Second
		cfg.CancelConfirmCapExtraSeconds = 5 // large cap so the stream stays open
	})
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sesslate1", "hs_late_1", "owner1", "owner@example.com")
	ctx := context.Background()

	if resp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sesslate1/cancel",
		map[string]any{"reason": "end"}, "owner1", "owner@example.com", fiber.StatusAccepted); resp["status"] != "forwarded_to_agent" {
		t.Fatalf("cancel: %v", resp)
	}

	// Wait past the INITIAL grace but far under the hard cap.
	time.Sleep(2100 * time.Millisecond)
	st, found, _ := h.store.GetSession(ctx, "sesslate1")
	if !found {
		t.Fatalf("record must survive past the initial grace while awaiting confirmation")
	}
	if h.cancelStreamRejected(st, time.Now().UTC()) {
		t.Fatalf("a reconnecting stream must not be rejected before the device confirms")
	}

	// Device confirms AFTER the initial grace elapsed.
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-late"}
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type":         "session.cancelled",
		"session_id":   "sesslate1",
		"handshake_id": "hs_late_1",
	}), conn)

	// The terminal frame is durably appended (a reconnecting stream can replay it).
	events := h.replayEvents(ctx, "sesslate1", "")
	if len(events) == 0 {
		t.Fatalf("session.cancelled must be appended for a reconnecting stream")
	}
	var last map[string]any
	if err := json.Unmarshal(events[len(events)-1].Data, &last); err != nil || last["type"] != "session.cancelled" {
		t.Fatalf("last event must be session.cancelled, got %v err=%v", last, err)
	}
	// Confirmation time is stamped (the deadline now follows it; the precise
	// confirmation+grace boundary is covered by the pure-function test, which
	// avoids the second-granular timestamp vs sub-second grace mismatch used
	// to keep this integration test fast).
	st, _, _ = h.store.GetSession(ctx, "sesslate1")
	if st == nil || st.CancelConfirmedAt == 0 {
		t.Fatalf("confirmation time must be stamped, got %+v", st)
	}

	// After confirmation+grace, the record and events are deleted.
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, found, _ := h.store.GetSession(ctx, "sesslate1"); !found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("record must be deleted after confirmation+grace")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ── P2: a failed durable append of session.cancelled is not deleted away ──

// appendFailStore fails AppendSessionEvent while `fail` is set.
type appendFailStore struct {
	StateStore
	fail                    atomic.Bool
	successfulCancelAppends atomic.Int64
}

func (s *appendFailStore) AppendSessionCancelEvent(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, confirmedAt int64) (sessionEvent, *sessionState, error) {
	if s.fail.Load() {
		return sessionEvent{}, nil, errors.New("append boom")
	}
	event, state, err := s.StateStore.AppendSessionCancelEvent(ctx, sessionID, deviceID, payload, maxBacklog, confirmedAt)
	if err == nil && event.ID != "" {
		s.successfulCancelAppends.Add(1)
	}
	return event, state, err
}

func (s *appendFailStore) AppendSessionEvent(ctx context.Context, sessionID string, payload []byte, maxBacklog int) (sessionEvent, error) {
	if s.fail.Load() {
		return sessionEvent{}, errors.New("append boom")
	}
	return s.StateStore.AppendSessionEvent(ctx, sessionID, payload, maxBacklog)
}

func TestCancelledAppendFailureLeavesRecordForReaper(t *testing.T) {
	shortenCancelRetries(t) // round 5: the retries are longer by default
	store := &appendFailStore{StateStore: NewInMemoryStateStore()}
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.SSECatchupInterval = 10 * time.Millisecond
		cfg.SessionCancelGrace = 20 * time.Millisecond
	}, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessapp1", "hs_app_1", "owner1", "owner@example.com")
	ctx := context.Background()

	if _, err := h.markSessionCancelled(ctx, "sessapp1"); err != nil {
		t.Fatalf("cancel: %v", err)
	}

	// Every durable append now fails: the device's confirmation cannot be
	// persisted, so deletion must NOT be scheduled (the client could never
	// observe the terminal frame otherwise).
	store.fail.Store(true)
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-app"}
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type":         "session.cancelled",
		"session_id":   "sessapp1",
		"handshake_id": "hs_app_1",
	}), conn)

	st, found, _ := h.store.GetSession(ctx, "sessapp1")
	if !found {
		t.Fatalf("a failed terminal append must not delete the record")
	}
	if st.CancelConfirmedAt != 0 {
		t.Fatalf("confirmation must not be stamped when the append failed, got %d", st.CancelConfirmedAt)
	}
	// Give any (wrongly) scheduled cleanup ample time to fire; the record must persist.
	time.Sleep(60 * time.Millisecond)
	if _, found, _ := h.store.GetSession(ctx, "sessapp1"); !found {
		t.Fatalf("a failed terminal append must leave the record for the reaper, not delete it")
	}

	// Recovery: once appends succeed, a re-sent confirmation is persisted and
	// cleanup proceeds normally.
	store.fail.Store(false)
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type":         "session.cancelled",
		"session_id":   "sessapp1",
		"handshake_id": "hs_app_1",
	}), conn)
	// The test uses a sub-second cleanup grace while the durable confirmation
	// timestamp is intentionally second-resolution. Under scheduler load the
	// cleanup worker may therefore delete the already-persisted event before a
	// replay read can observe it. Assert the successful durable append at the
	// store boundary instead; the loop below independently requires cleanup.
	if got := store.successfulCancelAppends.Load(); got == 0 {
		t.Fatalf("the recovered append must persist the terminal frame")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, found, _ := h.store.GetSession(ctx, "sessapp1"); !found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after recovery the record must be cleaned up on confirmation+grace")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
