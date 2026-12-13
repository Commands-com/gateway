package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/auth"
	"oss-commands-gateway/internal/config"
)

type cancelOnReservedSessionReadStore struct {
	StateStore
	cancel            context.CancelFunc
	afterCancel       func()
	triggered         atomic.Bool
	cancelledRecovery atomic.Int64
	updateRecovery    atomic.Int64
	releaseRecovery   atomic.Int64
	poisonRecovery    atomic.Int64
}

func (s *cancelOnReservedSessionReadStore) GetSession(ctx context.Context, sessionID string) (*sessionState, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	state, found, err := s.StateStore.GetSession(ctx, sessionID)
	if err == nil && found && state != nil && state.SeqClientToAgent > 0 && s.triggered.CompareAndSwap(false, true) {
		s.cancel()
		if s.afterCancel != nil {
			s.afterCancel()
		}
	}
	return state, found, err
}

func (s *cancelOnReservedSessionReadStore) UpdateSession(ctx context.Context, sessionID string, fn SessionMutator) (*sessionState, error) {
	if s.triggered.Load() {
		s.updateRecovery.Add(1)
		if ctx.Err() != nil {
			s.cancelledRecovery.Add(1)
			return nil, ctx.Err()
		}
	}
	return s.StateStore.UpdateSession(ctx, sessionID, fn)
}

func (s *cancelOnReservedSessionReadStore) ReleaseIdempotencyKey(ctx context.Context, key, expectedAttempt string) (bool, error) {
	if s.triggered.Load() {
		s.releaseRecovery.Add(1)
		if ctx.Err() != nil {
			s.cancelledRecovery.Add(1)
			return false, ctx.Err()
		}
	}
	return s.StateStore.ReleaseIdempotencyKey(ctx, key, expectedAttempt)
}

func (s *cancelOnReservedSessionReadStore) PoisonSeqAndRollback(
	ctx context.Context,
	sessionID string,
	seq, previousSeq int,
	idempotencyKey, expectedAttempt string,
	ttl time.Duration,
) (bool, error) {
	if s.triggered.Load() {
		s.poisonRecovery.Add(1)
		if ctx.Err() != nil {
			s.cancelledRecovery.Add(1)
			return false, ctx.Err()
		}
	}
	return s.StateStore.PoisonSeqAndRollback(ctx, sessionID, seq, previousSeq, idempotencyKey, expectedAttempt, ttl)
}

func TestReservationOutcomeReadbackOutlivesCancelledRequest(t *testing.T) {
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{IdempotencyTTLSeconds: 300}, rdb, nil)
	t.Cleanup(svc.Close)

	const token = "detached-readback:m"
	if err := rdb.Set(context.Background(), usageResKey(token), "1:2:3:4", time.Minute).Err(); err != nil {
		t.Fatalf("seed outcome: %v", err)
	}
	requestCtx, cancel := context.WithCancel(context.Background())
	cancel()
	outcome, found := svc.readReservationOutcome(requestCtx, token)
	if !found || outcome.code != usageScriptCodeCharged || outcome.daily != 2 || outcome.total != 3 || outcome.version != 4 {
		t.Fatalf("durable outcome must be readable after request cancellation: found=%v outcome=%+v", found, outcome)
	}
}

func TestCorrectiveRefundsOutliveCancelledRequest(t *testing.T) {
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{IdempotencyTTLSeconds: 300}, rdb, nil)
	t.Cleanup(svc.Close)
	ctx := context.Background()

	message, _, err := svc.tryConsumeMessage(ctx, "detached-refund", 1, 0, "detached-refund:m")
	if err != nil {
		t.Fatalf("reserve message: %v", err)
	}
	bytes, _, err := svc.tryConsumeAttachmentBytes(ctx, "detached-refund", 64, 0, "detached-refund:b")
	if err != nil {
		t.Fatalf("reserve bytes: %v", err)
	}

	requestCtx, cancel := context.WithCancel(ctx)
	cancel()
	if err := svc.refundUsage(requestCtx, message, bytes); err != nil {
		t.Fatalf("bundled refund must detach from cancelled request: %v", err)
	}

	day := usageDay(svc.clock())
	if got := rdb.Get(ctx, usageDailyKey("detached-refund", day)).Val(); got != "0" {
		t.Fatalf("message refund did not land, daily=%q", got)
	}
	if got := rdb.Get(ctx, usageAttachmentDailyKey("detached-refund", day)).Val(); got != "0" {
		t.Fatalf("byte refund did not land, bytes=%q", got)
	}
	if n, err := rdb.Exists(ctx, usageResKey("detached-refund:m"), usageResKey("detached-refund:b")).Result(); err != nil || n != 0 {
		t.Fatalf("refunds must clear both reservation tokens: remaining=%d err=%v", n, err)
	}
}

func TestMemoryRefundBundlePublishesNeitherCounterUntilDurable(t *testing.T) {
	client, _, setFailing, _ := newFlakyDynamoCapture(t)
	svc := newUsageService(&config.Config{
		GatewayUsageTableName:  "usage-table",
		DynamoDBUpdateInterval: 1000,
	}, nil, client)
	t.Cleanup(svc.Close)
	ctx := context.Background()

	message, _, err := svc.tryConsumeMessage(ctx, "memory-bundle", 1, 0, "")
	if err != nil {
		t.Fatalf("reserve message: %v", err)
	}
	bytes, _, err := svc.tryConsumeAttachmentBytes(ctx, "memory-bundle", 64, 0, "")
	if err != nil {
		t.Fatalf("reserve bytes: %v", err)
	}

	setFailing(true)
	if err := svc.refundUsage(ctx, message, bytes); err == nil {
		t.Fatal("failed durable bundle write must fail closed")
	}
	standing := svc.readCurrentMessageUsage(ctx, "memory-bundle")
	standingBytes := svc.readCurrentAttachmentBytes(ctx, "memory-bundle")
	if standing.MessagesToday != 1 || standing.TotalMessages != 1 || standingBytes != 64 {
		t.Fatalf("a failed bundle must expose neither correction, got messages=%+v bytes=%d", standing, standingBytes)
	}

	setFailing(false)
	if err := svc.refundUsage(ctx, message, bytes); err != nil {
		t.Fatalf("bundle retry after durable backend recovery: %v", err)
	}
	corrected := svc.readCurrentMessageUsage(ctx, "memory-bundle")
	correctedBytes := svc.readCurrentAttachmentBytes(ctx, "memory-bundle")
	if corrected.MessagesToday != 0 || corrected.TotalMessages != 0 || correctedBytes != 0 {
		t.Fatalf("successful bundle must publish both corrections, got messages=%+v bytes=%d", corrected, correctedBytes)
	}
}

func TestMemoryRefundBundleRetriesTransientDynamoFailureWithoutCallerRetry(t *testing.T) {
	client, _, setFailing, attempts := newFlakyDynamoCapture(t)
	svc := newUsageService(&config.Config{
		GatewayUsageTableName:  "usage-table",
		DynamoDBUpdateInterval: 1000,
	}, nil, client)
	t.Cleanup(svc.Close)
	ctx := context.Background()
	message, _, err := svc.tryConsumeMessage(ctx, "memory-retry", 1, 0, "")
	if err != nil {
		t.Fatalf("reserve message: %v", err)
	}
	bytes, _, err := svc.tryConsumeAttachmentBytes(ctx, "memory-retry", 64, 0, "")
	if err != nil {
		t.Fatalf("reserve bytes: %v", err)
	}

	setFailing(true)
	time.AfterFunc(20*time.Millisecond, func() { setFailing(false) })
	before := attempts()
	if err := svc.refundUsage(ctx, message, bytes); err != nil {
		t.Fatalf("bounded production retry should absorb transient Dynamo failure: %v", err)
	}
	if got := attempts() - before; got < 2 {
		t.Fatalf("expected at least one automatic retry, got %d Dynamo attempts", got)
	}
	corrected := svc.readCurrentMessageUsage(ctx, "memory-retry")
	correctedBytes := svc.readCurrentAttachmentBytes(ctx, "memory-retry")
	if corrected.MessagesToday != 0 || corrected.TotalMessages != 0 || correctedBytes != 0 {
		t.Fatalf("automatic retry must publish the complete correction: messages=%+v bytes=%d", corrected, correctedBytes)
	}
}

func TestRefundBundleValidatesVersionBeforeAnyMutation(t *testing.T) {
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{IdempotencyTTLSeconds: 300}, rdb, nil)
	t.Cleanup(svc.Close)
	ctx := context.Background()
	const (
		uid          = "refund-overflow"
		day          = "2026-08-28"
		messageToken = "refund-overflow:m"
		byteToken    = "refund-overflow:b"
	)
	if err := rdb.MSet(ctx,
		usageDailyKey(uid, day), "5",
		usageTotalKey(uid), "5",
		"gateway:usage:user:"+uid+":messages:version", "9007199254740990",
		usageAttachmentDailyKey(uid, day), "64",
		usageResKey(messageToken), "1:5:5:1",
		usageResKey(byteToken), "1:64",
	).Err(); err != nil {
		t.Fatalf("seed refund state: %v", err)
	}

	_, err := svc.refundScript.Run(ctx, svc.reserveClient, []string{},
		uid, day, "1", messageToken, "1", "64", byteToken,
		usageRefundOutcomeID(uid, day, 1, messageToken, 64, byteToken), 300,
	).Result()
	if err == nil {
		t.Fatal("exhausted version must fail before the refund write phase")
	}
	assertValue := func(key, want string) {
		t.Helper()
		if got := rdb.Get(ctx, key).Val(); got != want {
			t.Fatalf("key %q mutated on validation failure: got %q want %q", key, got, want)
		}
	}
	assertValue(usageDailyKey(uid, day), "5")
	assertValue(usageTotalKey(uid), "5")
	assertValue(usageAttachmentDailyKey(uid, day), "64")
	assertValue(usageResKey(messageToken), "1:5:5:1")
	assertValue(usageResKey(byteToken), "1:64")
	if n, getErr := rdb.Exists(ctx, usageSnapshotPendingKey(uid, day)).Result(); getErr != nil || n != 0 {
		t.Fatalf("validation failure must not create a correction intent: exists=%d err=%v", n, getErr)
	}
}

type failCancelEventDeleteStore struct {
	StateStore
	eventsAttempted chan struct{}
	eventsOnce      sync.Once
	sessionDeletes  atomic.Int32
}

func (s *failCancelEventDeleteStore) DeleteSessionEvents(context.Context, string) error {
	s.eventsOnce.Do(func() { close(s.eventsAttempted) })
	return errors.New("event delete unavailable")
}

func (s *failCancelEventDeleteStore) DeleteSession(ctx context.Context, sessionID string) error {
	s.sessionDeletes.Add(1)
	return s.StateStore.DeleteSession(ctx, sessionID)
}

func (s *failCancelEventDeleteStore) DeleteSessionIfUnchanged(context.Context, string, string, int64, int64) (bool, error) {
	s.eventsOnce.Do(func() { close(s.eventsAttempted) })
	return false, errors.New("atomic session cleanup unavailable")
}

func TestScheduledCancelCleanupRetainsTombstoneWhenEventDeleteFails(t *testing.T) {
	store := &failCancelEventDeleteStore{
		StateStore:      NewInMemoryStateStore(),
		eventsAttempted: make(chan struct{}),
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	ctx := context.Background()
	const sessionID = "cancel-cleanup-fail"
	if err := store.SaveSession(ctx, &sessionState{
		SessionID: sessionID,
		DeviceID:  "device-cleanup-fail",
		Status:    sessionStatusCancelled,
		UpdatedAt: time.Now().UTC().Unix(),
	}); err != nil {
		t.Fatalf("save cancelled session: %v", err)
	}
	if _, err := store.AppendSessionEvent(ctx, sessionID, []byte(`{"type":"session.cancelled"}`), 10); err != nil {
		t.Fatalf("append terminal event: %v", err)
	}

	h.scheduleCancelledSessionCleanupAfter(sessionID, 0)
	select {
	case <-store.eventsAttempted:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduled cleanup did not attempt atomic deletion")
	}
	if got := store.sessionDeletes.Load(); got != 0 {
		t.Fatalf("session record must not be deleted after event cleanup failure, deletes=%d", got)
	}
	if _, found, err := store.GetSession(ctx, sessionID); err != nil || !found {
		t.Fatalf("cancelled tombstone must remain for a later reaper retry: found=%v err=%v", found, err)
	}
}

func TestIdleSweepRetainsSessionWhenEventDeleteFails(t *testing.T) {
	store := &failCancelEventDeleteStore{
		StateStore:      NewInMemoryStateStore(),
		eventsAttempted: make(chan struct{}),
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	ctx := context.Background()
	const sessionID = "idle-cleanup-fail"
	now := time.Now().UTC()
	if err := store.SaveSession(ctx, &sessionState{
		SessionID: sessionID,
		Status:    "handshake_failed",
		UpdatedAt: now.Add(-sessionMaxIdleAge - time.Minute).Unix(),
	}); err != nil {
		t.Fatalf("save stale session: %v", err)
	}
	if _, err := store.AppendSessionEvent(ctx, sessionID, []byte(`{"type":"session.error"}`), 10); err != nil {
		t.Fatalf("append stale event: %v", err)
	}

	h.sweepStaleSessions(now)
	select {
	case <-store.eventsAttempted:
	default:
		t.Fatal("idle sweep did not attempt atomic deletion")
	}
	if got := store.sessionDeletes.Load(); got != 0 {
		t.Fatalf("idle sweep must retain record after event cleanup failure, deletes=%d", got)
	}
	if _, found, err := store.GetSession(ctx, sessionID); err != nil || !found {
		t.Fatalf("stale session must remain for a later cleanup retry: found=%v err=%v", found, err)
	}
}

func TestHandshakeConversationIDCannotCollideWithStoreMetadata(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	for _, conversationID := range []string{".writer.lock", "index.json", "conv_"} {
		t.Run(conversationID, func(t *testing.T) {
			resp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/metadata-collision/handshake/client-init", map[string]any{
				"device_id":                   "device-collision",
				"handshake_id":                "handshake-collision",
				"client_session_nonce":        "nonce-collision",
				"client_ephemeral_public_key": "invalid-but-checked-later",
				"conversation_id":             conversationID,
			}, "owner", "owner@example.com", fiber.StatusBadRequest)
			if got := resp["error"]; got != "invalid conversation_id" {
				t.Fatalf("unexpected validation response: %v", got)
			}
		})
	}
	if got, err := validateConversationID("conv_valid-1"); err != nil || got != "conv_valid-1" {
		t.Fatalf("valid namespaced conversation id rejected: got=%q err=%v", got, err)
	}
}

func TestSynthesizedConversationIDFitsAtSessionIDBoundary(t *testing.T) {
	atLimitSession := strings.Repeat("s", 123)
	atLimit := defaultConversationIDForSession(atLimitSession)
	if atLimit != "conv_"+atLimitSession || len(atLimit) != 128 {
		t.Fatalf("fallback at boundary should preserve the session id: len=%d id=%q", len(atLimit), atLimit)
	}
	longSession := strings.Repeat("s", 128)
	first := defaultConversationIDForSession(longSession)
	second := defaultConversationIDForSession(longSession)
	if first != second || !strings.HasPrefix(first, "conv_") || len(first) > 128 {
		t.Fatalf("long-session fallback must be deterministic and valid: first=%q second=%q", first, second)
	}
	if _, err := validateConversationID(first); err != nil {
		t.Fatalf("hashed fallback rejected by conversation validator: %v", err)
	}
}

func TestExtractPositiveIntCapsJavaScriptSafeSequenceRange(t *testing.T) {
	for _, value := range []any{
		float64(maxSafeJavaScriptInteger),
		int(maxSafeJavaScriptInteger),
		maxSafeJavaScriptInteger,
		json.Number("9007199254740991"),
	} {
		if got, ok := extractPositiveInt(map[string]any{"seq": value}, "seq"); !ok || int64(got) != maxSafeJavaScriptInteger {
			t.Fatalf("safe boundary rejected for %T: got=%d ok=%v", value, got, ok)
		}
	}
	for _, value := range []any{
		float64(maxSafeJavaScriptInteger + 1),
		int(maxSafeJavaScriptInteger + 1),
		maxSafeJavaScriptInteger + 1,
		json.Number("9007199254740992"),
	} {
		if got, ok := extractPositiveInt(map[string]any{"seq": value}, "seq"); ok || got != 0 {
			t.Fatalf("unsafe sequence accepted for %T: got=%d ok=%v", value, got, ok)
		}
	}
}

func TestSessionMessageIDIsBoundedBeforeReservationOrRelay(t *testing.T) {
	h := newFollowupHandler(func(cfg *config.Config) {
		cfg.SessionFramesPerSecond = 0
		cfg.AttachmentFramesPerSecond = 0
	})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "bounded-message-session", "bounded-message-handshake", "owner1", "owner@example.com")

	for _, invalid := range []string{strings.Repeat("m", 129), "message/escape"} {
		resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/bounded-message-session/messages",
			encryptedMessage(invalid, 1, nil), "owner1", "owner@example.com", fiber.StatusBadRequest,
			map[string]string{"X-Idempotency-Key": "bounded-message-idempotency"})
		if resp["error"] != "invalid message_id" {
			t.Fatalf("invalid message id %q produced %v", invalid, resp)
		}
	}
	// Validation runs before the idempotency/seq reservations: the same key and
	// seq remain usable for a valid request after every rejected oversized id.
	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/bounded-message-session/messages",
		encryptedMessage("bounded-message-valid", 1, nil), "owner1", "owner@example.com", fiber.StatusAccepted,
		map[string]string{"X-Idempotency-Key": "bounded-message-idempotency"})
	if resp["status"] != "forwarded_to_agent" {
		t.Fatalf("valid retry was not relayed: %v", resp)
	}
}

func TestRelayHelperRefusesOrdinaryFramesAfterCancellationButAllowsCancel(t *testing.T) {
	h := newFollowupHandler(nil)
	t.Cleanup(h.Close)
	ctx := context.Background()
	const sessionID = "relay-status-race"
	if err := h.store.SaveSession(ctx, &sessionState{
		SessionID: sessionID,
		DeviceID:  "relay-status-device",
		Status:    sessionStatusCancelled,
	}); err != nil {
		t.Fatalf("seed cancelled session: %v", err)
	}
	conn := &agentConn{deviceID: "relay-status-device", ownerUID: "owner", connID: "relay-status-conn"}
	h.mu.Lock()
	h.agents[conn.deviceID] = conn
	h.mu.Unlock()
	var writes atomic.Int64
	h.agentWriteFn = func(_ *agentConn, _ map[string]any) error {
		writes.Add(1)
		return nil
	}

	err := h.sendToAgentForSession(ctx, sessionID, map[string]any{"type": "session.message"})
	if !isDefiniteRelayFailure(err) || relayFailureCode(err) != relayCodeSessionNotReady || !errors.Is(err, ErrSessionCancelled) {
		t.Fatalf("ordinary frame must fail definitely on cancelled reload: code=%q err=%v", relayFailureCode(err), err)
	}
	if writes.Load() != 0 {
		t.Fatal("ordinary frame reached the device after cancellation")
	}
	if err := h.sendToAgentForSession(ctx, sessionID, map[string]any{"type": "session.cancel"}); err != nil {
		t.Fatalf("terminal cancellation frame must remain deliverable: %v", err)
	}
	if writes.Load() != 1 {
		t.Fatalf("expected exactly the cancellation write, got %d", writes.Load())
	}
}

func TestRelayRollbackUsesDetachedContextAfterClientCancellation(t *testing.T) {
	for _, retainedGuard := range []bool{false, true} {
		name := "clean_refund"
		if retainedGuard {
			name = "retained_guard"
		}
		t.Run(name, func(t *testing.T) {
			var h *Handler
			if retainedGuard {
				rdb := newTestRedisClient(t)
				h = newFollowupHandlerWithOptions(func(cfg *config.Config) {
					cfg.IdempotencyTTLSeconds = 300
					cfg.AttachmentDailyByteLimit = 1 << 20
				}, HandlerOptions{RedisClient: rdb})
			} else {
				h = newFollowupHandler(func(cfg *config.Config) {
					cfg.IdempotencyTTLSeconds = 300
					cfg.AttachmentDailyByteLimit = 1 << 20
				})
			}
			t.Cleanup(h.Close)
			setupApp := newGatewayTestApp(h)
			const (
				sessionID   = "detached-rollback-session"
				handshakeID = "detached-rollback-handshake"
			)
			establishAcknowledgedSession(t, h, setupApp, sessionID, handshakeID, "owner1", "owner@example.com")

			requestCtx, cancel := context.WithCancel(context.Background())
			baseStore := h.store
			wrapped := &cancelOnReservedSessionReadStore{StateStore: baseStore, cancel: cancel}
			if retainedGuard {
				wrapped.afterCancel = func() { _ = h.usage.reserveClient.Close() }
			}
			h.store = wrapped

			messageApp := fiber.New()
			messageApp.Use(func(c fiber.Ctx) error {
				c.SetContext(requestCtx)
				c.Locals("principal", &auth.Principal{UID: "owner1", Email: "owner@example.com"})
				return c.Next()
			})
			messageApp.Post("/gateway/v1/sessions/:session_id/messages", h.PostSessionMessage)
			resp := mustDoJSONWithHeaders(t, messageApp, "POST", "/gateway/v1/sessions/"+sessionID+"/messages",
				encryptedMessage("detached-rollback-message", 1, nil), "owner1", "owner@example.com", fiber.StatusServiceUnavailable,
				map[string]string{"X-Idempotency-Key": "detached-rollback-idem"})
			if resp["error"] != "agent_unavailable" {
				t.Fatalf("unexpected response: %v", resp)
			}
			if wrapped.cancelledRecovery.Load() != 0 {
				t.Fatalf("corrective store work inherited the cancelled request context %d times", wrapped.cancelledRecovery.Load())
			}
			state, found, err := baseStore.GetSession(context.Background(), sessionID)
			if err != nil || !found {
				t.Fatalf("read corrected session: found=%v err=%v", found, err)
			}
			if state.SeqClientToAgent != 0 {
				t.Fatalf("sequence reservation was not rolled back: %d", state.SeqClientToAgent)
			}
			if retainedGuard {
				if wrapped.poisonRecovery.Load() != 1 || !state.hasPoisonedSeq(1) {
					t.Fatalf("standing-charge branch did not durably poison seq: calls=%d poisoned=%v", wrapped.poisonRecovery.Load(), state.PoisonedSeqs)
				}
				if wrapped.releaseRecovery.Load() != 0 {
					t.Fatal("standing-charge branch released its idempotency guard")
				}
			} else {
				if wrapped.updateRecovery.Load() != 1 || wrapped.releaseRecovery.Load() != 1 || state.hasPoisonedSeq(1) {
					t.Fatalf("clean branch correction mismatch: updates=%d releases=%d poisoned=%v",
						wrapped.updateRecovery.Load(), wrapped.releaseRecovery.Load(), state.PoisonedSeqs)
				}
			}
		})
	}
}

func TestPendingCorrectionSweepRetainsUnreadableWriteAheadRecord(t *testing.T) {
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{}, rdb, nil)
	t.Cleanup(svc.Close)
	ctx := context.Background()
	key := usageSnapshotPendingKey("corrupt-owner", "2026-08-28")
	if err := rdb.Set(ctx, key, `{not-json`, 0).Err(); err != nil {
		t.Fatalf("seed corrupt correction intent: %v", err)
	}

	q := newUsageSnapshotQueue(svc)
	if got := q.drainPending(); got != 0 {
		t.Fatalf("corrupt intent must not be enqueued, got %d", got)
	}
	if raw, err := rdb.Get(ctx, key).Result(); err != nil || raw != `{not-json` {
		t.Fatalf("unreadable write-ahead record must be retained: raw=%q err=%v", raw, err)
	}
}
