package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// Spec 57 review hardening round 5 regression tests.

// shortenCancelRetries makes the terminal-cancel retry knobs test-fast and
// restores them on cleanup.
func shortenCancelRetries(t *testing.T) {
	t.Helper()
	attempts, backoff, budget := cancelAppendRetryAttempts, cancelAppendRetryBackoff, cancelRetryBudget
	cancelAppendRetryAttempts, cancelAppendRetryBackoff, cancelRetryBudget = 3, 5*time.Millisecond, 2*time.Second
	t.Cleanup(func() {
		cancelAppendRetryAttempts, cancelAppendRetryBackoff, cancelRetryBudget = attempts, backoff, budget
	})
}

// sequencedNonces hands out attempt-1, attempt-2, ... so a test can predict
// the reservation token of each POST.
func sequencedNonces(h *Handler) func() int {
	var n atomic.Int32
	h.attemptNonce = func() string { return "attempt-" + strconv.Itoa(int(n.Add(1))) }
	return func() int { return int(n.Load()) }
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out: %s", msg)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// ── P1 #4: outcome tokens are per attempt; refunds delete them ──

func TestStoreReserveIdempotencyAttemptRecordsNonce(t *testing.T) {
	runForEachStore(t, "ReserveIdempotencyAttempt", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		reserved, rec, err := store.ReserveIdempotencyAttempt(ctx, "k1", "n1", time.Minute)
		if err != nil || !reserved || rec != "n1" {
			t.Fatalf("first reserve must win with its nonce: reserved=%v rec=%q err=%v", reserved, rec, err)
		}
		reserved, rec, err = store.ReserveIdempotencyAttempt(ctx, "k1", "n1", time.Minute)
		if err != nil || !reserved || rec != "n1" {
			t.Fatalf("an exact retry must recover the first reservation: reserved=%v rec=%q err=%v", reserved, rec, err)
		}
		// A retry under the held key maps to the SAME attempt.
		reserved, rec, err = store.ReserveIdempotencyAttempt(ctx, "k1", "n2", time.Minute)
		if err != nil || reserved || rec != "n1" {
			t.Fatalf("a duplicate must report the holder's nonce: reserved=%v rec=%q err=%v", reserved, rec, err)
		}
		// A stale completion may neither release nor extend a key that a newer
		// attempt owns. This is the expiry/reacquire ABA boundary.
		if released, err := store.ReleaseIdempotencyKey(ctx, "k1", "stale"); err != nil || released {
			t.Fatalf("wrong-nonce release must be a no-op: released=%v err=%v", released, err)
		}
		if retained, err := store.PoisonIdempotencyKey(ctx, "k1", "stale", time.Hour); err != nil || retained {
			t.Fatalf("wrong-nonce poison must be a no-op: retained=%v err=%v", retained, err)
		}
		reserved, rec, err = store.ReserveIdempotencyAttempt(ctx, "k1", "probe", time.Minute)
		if err != nil || reserved || rec != "n1" {
			t.Fatalf("wrong-nonce operations must preserve the holder: reserved=%v rec=%q err=%v", reserved, rec, err)
		}
		// Poisoning (extending) the key keeps the attempt nonce.
		if retained, err := store.PoisonIdempotencyKey(ctx, "k1", "n1", time.Hour); err != nil || !retained {
			t.Fatalf("poison: %v", err)
		}
		reserved, rec, err = store.ReserveIdempotencyAttempt(ctx, "k1", "n3", time.Minute)
		if err != nil || reserved || rec != "n1" {
			t.Fatalf("a poisoned key must keep its nonce: reserved=%v rec=%q err=%v", reserved, rec, err)
		}
		// A released key yields a NEW attempt.
		if released, err := store.ReleaseIdempotencyKey(ctx, "k1", "n1"); err != nil || !released {
			t.Fatalf("release: %v", err)
		}
		reserved, rec, err = store.ReserveIdempotencyAttempt(ctx, "k1", "n4", time.Minute)
		if err != nil || !reserved || rec != "n4" {
			t.Fatalf("a fresh reservation after release must get its own nonce: reserved=%v rec=%q err=%v", reserved, rec, err)
		}
		// Poisoning an absent key creates it (held, nonce "1").
		if retained, err := store.PoisonIdempotencyKey(ctx, "k-absent", "absent-attempt", time.Hour); err != nil || !retained {
			t.Fatalf("poison absent: %v", err)
		}
		if reserved, _, _ := store.ReserveIdempotencyAttempt(ctx, "k-absent", "n5", time.Minute); reserved {
			t.Fatalf("a poisoned absent key must read as held")
		}
	})
}

func TestRefundDeletesReservationToken(t *testing.T) {
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{IdempotencyTTLSeconds: 300}, rdb, nil)
	t.Cleanup(svc.Close)
	ctx := context.Background()

	res, _, err := svc.tryConsumeMessage(ctx, "u1", 1, 0, "tok-a:m")
	if err != nil || res == nil || res.Token != "tok-a:m" {
		t.Fatalf("charge: res=%+v err=%v", res, err)
	}
	if n, _ := rdb.Exists(ctx, usageResKey("tok-a:m")).Result(); n != 1 {
		t.Fatalf("the charge must record its outcome token")
	}
	if err := svc.refundMessage(ctx, res); err != nil {
		t.Fatalf("refund: %v", err)
	}
	if n, _ := rdb.Exists(ctx, usageResKey("tok-a:m")).Result(); n != 0 {
		t.Fatalf("a refund must delete the charge's outcome token (P1 #4)")
	}

	bres, _, err := svc.tryConsumeAttachmentBytes(ctx, "u1", 10, 0, "tok-a:b")
	if err != nil || bres == nil || bres.Token != "tok-a:b" {
		t.Fatalf("byte charge: res=%+v err=%v", bres, err)
	}
	if n, _ := rdb.Exists(ctx, usageResKey("tok-a:b")).Result(); n != 1 {
		t.Fatalf("the byte charge must record its outcome token")
	}
	if err := svc.refundAttachmentBytes(ctx, bres); err != nil {
		t.Fatalf("byte refund: %v", err)
	}
	if n, _ := rdb.Exists(ctx, usageResKey("tok-a:b")).Result(); n != 0 {
		t.Fatalf("a byte refund must delete the charge's outcome token (P1 #4)")
	}
}

// TestStaleChargedTokenCannotAuthorizeRetry: a clean refund releases the
// idempotency key. The client reuses the key; the new reservation's reply is
// lost. Before round 5 the read-back found the FIRST attempt's CHARGED token
// under the deterministic key and relayed an uncharged message. Now the
// token is per attempt (and deleted by the refund): the read-back finds
// nothing, fails closed, keeps the guard, relays nothing.
func TestStaleChargedTokenCannotAuthorizeRetry(t *testing.T) {
	rdb := newTestRedisClient(t)
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.SessionFramesPerSecond = 0
		cfg.AttachmentFramesPerSecond = 0
		cfg.AttachmentDailyByteLimit = 1 << 20
		cfg.IdempotencyTTLSeconds = 300
	}, HandlerOptions{RedisClient: rdb})
	t.Cleanup(h.Close)
	nonces := sequencedNonces(h)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessstale1", "hs_stale_1", "owner1", "owner@example.com")
	ctx := context.Background()
	day := usageDay(time.Now().UTC())

	// Attempt 1: charged, relay fails DEFINITELY (no agent), clean refund →
	// key released, token deleted.
	h.mu.Lock()
	delete(h.agents, "devowner1")
	h.mu.Unlock()
	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessstale1/messages",
		encryptedMessage("st-1", 1, nil), "owner1", "owner@example.com", fiber.StatusServiceUnavailable,
		map[string]string{"X-Idempotency-Key": "stale-idem"})
	if resp["error"] != "agent_unavailable" {
		t.Fatalf("attempt 1 must fail definitely, got %v", resp)
	}
	if got := rdb.Get(ctx, usageDailyKey("owner1", day)).Val(); got != "0" {
		t.Fatalf("attempt 1 must be refunded, daily=%q", got)
	}
	base1 := reservationTokenBase("sessstale1", "owner1", "stale-idem", "attempt-1")
	if n, _ := rdb.Exists(ctx, usageResKey(base1+":m"), usageResKey(base1+":b")).Result(); n != 0 {
		t.Fatalf("the refunded attempt's tokens must be deleted, %d remain", n)
	}
	if nonces() != 1 {
		t.Fatalf("expected one attempt so far, got %d", nonces())
	}

	// Attempt 2: same key (released), agent back, reserve reply LOST.
	// Seed the OLD deterministic-style token to prove it is not consulted:
	// a stale CHARGED under attempt-1 must not authorize attempt-2.
	_ = rdb.Set(ctx, usageResKey(base1+":m"), "1:1:1:99", time.Minute).Err()
	_ = rdb.Set(ctx, usageResKey(base1+":b"), "1:16", time.Minute).Err()
	forwarded := captureForwarded(h)
	h.mu.Lock()
	h.agents["devowner1"] = &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-test"}
	h.mu.Unlock()
	hanging, _ := startHangingRedis(t)
	h.usage.reserveClient = newNonRetryingRedisClient(hanging)
	resp = mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessstale1/messages",
		encryptedMessage("st-1", 1, nil), "owner1", "owner@example.com", fiber.StatusServiceUnavailable,
		map[string]string{"X-Idempotency-Key": "stale-idem"})
	if resp["error"] != "usage_unavailable" || resp["retryable"] != false {
		t.Fatalf("attempt 2 must fail closed with the guard kept, got %v", resp)
	}
	if got := len(forwarded()); got != 0 {
		t.Fatalf("a stale CHARGED token must never authorize a relay (P1 #4), got %d frames", got)
	}
	if nonces() != 2 {
		t.Fatalf("attempt 2 must mint a new nonce, got %d", nonces())
	}
	if got := rdb.Get(ctx, usageDailyKey("owner1", day)).Val(); got != "0" {
		t.Fatalf("nothing was charged, daily=%q", got)
	}
	// The guard is kept and the seq is poisoned in the record (P1 #5/#6).
	st, _, _ := h.store.GetSession(ctx, "sessstale1")
	if st.SeqClientToAgent != 0 || !st.hasPoisonedSeq(1) {
		t.Fatalf("expected seq rolled back and poisoned in the record, got seq=%d poisoned=%v", st.SeqClientToAgent, st.PoisonedSeqs)
	}
	if reserved, rec, _ := h.store.ReserveIdempotencyAttempt(ctx, idempotencyCompoundKey("sessstale1", "owner1", "stale-idem"), "probe", time.Minute); reserved || rec != "attempt-2" {
		t.Fatalf("the retained guard must hold attempt-2's nonce, got reserved=%v rec=%q", reserved, rec)
	}

	// Legitimate resolution of the SAME attempt: the token recorded under
	// attempt-3's own nonce is read back (fresh key, lost reply, CHARGED).
	base3 := reservationTokenBase("sessstale1", "owner1", "stale-idem-b", "attempt-3")
	_ = rdb.Set(ctx, usageResKey(base3+":m"), "1:1:1:100", time.Minute).Err()
	_ = rdb.Set(ctx, usageResKey(base3+":b"), "1:16", time.Minute).Err()
	resp = mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessstale1/messages",
		encryptedMessage("st-2", 2, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": "stale-idem-b"})
	// seq 2 is a gap (seq 1 is poisoned / rolled back): the client must
	// re-handshake. The point here is only that attempt numbering advanced
	// and a same-attempt read-back is what the round-4 test covers.
	if resp["error"] != "unexpected_seq" {
		t.Fatalf("expected unexpected_seq for the gap, got %v", resp)
	}
}

// ── P1 #5: poison first, roll back only after; atomic in the store ──

func TestStorePoisonSeqAndRollbackAtomic(t *testing.T) {
	runForEachStore(t, "PoisonSeqAndRollback", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		if err := store.SaveSession(ctx, &sessionState{SessionID: "ps1", DeviceID: "d1", Status: "agent_acknowledged", SeqClientToAgent: 3, UpdatedAt: 1}); err != nil {
			t.Fatalf("save: %v", err)
		}
		if _, _, err := store.ReserveIdempotencyAttempt(ctx, "ps-idem", "nonce-a", time.Minute); err != nil {
			t.Fatalf("reserve: %v", err)
		}
		before, _, _ := store.GetSession(ctx, "ps1")
		// If the key has been reacquired by another attempt, reject the entire
		// compound operation before either poison marker or the seq changes.
		rolled, err := store.PoisonSeqAndRollback(ctx, "ps1", 3, 2, "ps-idem", "stale-nonce", time.Hour)
		if !errors.Is(err, ErrIdempotencyAttemptMismatch) || rolled {
			t.Fatalf("stale compound poison must fail atomically: rolled=%v err=%v", rolled, err)
		}
		unchanged, _, _ := store.GetSession(ctx, "ps1")
		if unchanged.SeqClientToAgent != 3 || unchanged.hasPoisonedSeq(3) {
			t.Fatalf("stale compound poison touched the record: %+v", unchanged)
		}
		if poisoned, _ := store.IsSeqPoisoned(ctx, "ps1", 3); poisoned {
			t.Fatalf("stale compound poison wrote the fast-path marker")
		}

		rolled, err = store.PoisonSeqAndRollback(ctx, "ps1", 3, 2, "ps-idem", "nonce-a", time.Hour)
		if err != nil || !rolled {
			t.Fatalf("expected an atomic poison+rollback: rolled=%v err=%v", rolled, err)
		}
		after, _, _ := store.GetSession(ctx, "ps1")
		if after.SeqClientToAgent != 2 {
			t.Fatalf("seq must be rolled back to 2, got %d", after.SeqClientToAgent)
		}
		if !after.hasPoisonedSeq(3) {
			t.Fatalf("seq 3 must be in the record's poison set, got %v", after.PoisonedSeqs)
		}
		if after.Version <= before.Version {
			t.Fatalf("the record write must bump the version (%d → %d)", before.Version, after.Version)
		}
		if p, _ := store.IsSeqPoisoned(ctx, "ps1", 3); !p {
			t.Fatalf("the key marker must be written too")
		}
		if reserved, rec, _ := store.ReserveIdempotencyAttempt(ctx, "ps-idem", "x", time.Minute); reserved || rec != "nonce-a" {
			t.Fatalf("the idempotency key must be extended with its nonce kept: reserved=%v rec=%q", reserved, rec)
		}

		// Seq already moved on: the guard is still retained, nothing rolled back.
		rolled, err = store.PoisonSeqAndRollback(ctx, "ps1", 3, 2, "", "", time.Hour)
		if err != nil || rolled {
			t.Fatalf("a non-matching seq must not roll back: rolled=%v err=%v", rolled, err)
		}
		again, _, _ := store.GetSession(ctx, "ps1")
		if again.SeqClientToAgent != 2 || len(again.PoisonedSeqs) != 1 {
			t.Fatalf("no duplicate poison entry and no rollback expected, got %+v", again)
		}

		// Missing session: markers still written, no error.
		rolled, err = store.PoisonSeqAndRollback(ctx, "ps-missing", 1, 0, "ps-idem-2", "nonce-missing", time.Hour)
		if err != nil || rolled {
			t.Fatalf("missing session: rolled=%v err=%v", rolled, err)
		}
		if p, _ := store.IsSeqPoisoned(ctx, "ps-missing", 1); !p {
			t.Fatalf("the key marker must be written for a missing session")
		}

		// Bounded: memory fails closed rather than evicting a live 24-hour
		// ambiguity guard; Redis retains its session-record cap behavior.
		capacityHit := false
		for i := 10; i < 10+maxPoisonedSeqsPerSession+20; i++ {
			if _, err := store.PoisonSeqAndRollback(ctx, "ps1", i, i-1, "", "", time.Hour); errors.Is(err, ErrStateCapacityExceeded) {
				capacityHit = true
				break
			} else if err != nil {
				t.Fatalf("poison %d: %v", i, err)
			}
		}
		capped, _, _ := store.GetSession(ctx, "ps1")
		if len(capped.PoisonedSeqs) != maxPoisonedSeqsPerSession {
			t.Fatalf("poison set must be capped at %d, got %d", maxPoisonedSeqsPerSession, len(capped.PoisonedSeqs))
		}
		if _, memory := store.(*InMemoryStateStore); memory {
			if !capacityHit || !capped.hasPoisonedSeq(3) {
				t.Fatalf("memory guard cap must fail closed without eviction: %v", capped.PoisonedSeqs)
			}
		} else if capped.hasPoisonedSeq(3) || !capped.hasPoisonedSeq(10+maxPoisonedSeqsPerSession+19) {
			t.Fatalf("redis oldest entries must be evicted first: %v", capped.PoisonedSeqs)
		}
	})
}

// poisonFailStore fails PoisonSeqAndRollback while `fail` is set (the
// injected failure between "poison" and "roll back").
type poisonFailStore struct {
	StateStore
	fail atomic.Bool
}

func (s *poisonFailStore) PoisonSeqAndRollback(ctx context.Context, sessionID string, seq, previousSeq int, idempotencyKey, expectedAttempt string, ttl time.Duration) (bool, error) {
	if s.fail.Load() {
		return false, errors.New("poison boom")
	}
	return s.StateStore.PoisonSeqAndRollback(ctx, sessionID, seq, previousSeq, idempotencyKey, expectedAttempt, ttl)
}

func TestRetainedGuardFailureLeavesSeqConsumed(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := &poisonFailStore{StateStore: NewInMemoryStateStore()}
	bus := &refundBreakerBus{MessageBus: NewInMemoryMessageBus()}
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.AttachmentDailyByteLimit = 1 << 20
		cfg.SessionFramesPerSecond = 0
	}, HandlerOptions{RedisClient: rdb, Bus: bus, Store: store})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sesspf1", "hs_pf_1", "owner1", "owner@example.com")
	ctx := context.Background()
	moveDeviceToOtherNode(t, h, "ghost-node")

	// Charge lands; the relay fails definitely; the refund path is dead
	// (guard must be kept) AND the guard cannot be retained.
	deadClient := redis.NewClient(&redis.Options{Addr: closedTCPPort(t), DialTimeout: 200 * time.Millisecond, MaxRetries: -1})
	t.Cleanup(func() { _ = deadClient.Close() })
	bus.onPublish = func() {
		h.usage.reserveClient = deadClient
		store.fail.Store(true)
	}
	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sesspf1/messages",
		encryptedMessage("pf-1", 1, nil), "owner1", "owner@example.com", fiber.StatusServiceUnavailable,
		map[string]string{"X-Idempotency-Key": "pf-idem-1"})
	if resp["error"] != "agent_unavailable" {
		t.Fatalf("expected agent_unavailable, got %v", resp)
	}
	day := usageDay(time.Now().UTC())
	if got := rdb.Get(ctx, usageDailyKey("owner1", day)).Val(); got != "1" {
		t.Fatalf("the charge stands, daily=%q", got)
	}
	// The safe direction: the seq is NOT rolled back (stays consumed).
	st, _, _ := h.store.GetSession(ctx, "sesspf1")
	if st.SeqClientToAgent != 1 {
		t.Fatalf("when the guard cannot be retained the seq must stay consumed, got %d", st.SeqClientToAgent)
	}
	if st.hasPoisonedSeq(1) {
		t.Fatalf("no poison was applied (it failed), got %v", st.PoisonedSeqs)
	}
	// So the seq can never be re-admitted under a fresh key…
	bus.onPublish = nil
	store.fail.Store(false)
	h.usage.reserveClient = newNonRetryingRedisClient(rdb)
	retry := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sesspf1/messages",
		encryptedMessage("pf-1", 1, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": "pf-idem-1-other"})
	if retry["error"] != "replay_detected" {
		t.Fatalf("a consumed seq must be refused as a replay, got %v", retry)
	}
	// …and the same key is refused the same way: the consumed seq is checked
	// on the snapshot before the idempotency key, so the seq guard alone
	// closes the retry (the key was also extended by the fallback path).
	same := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sesspf1/messages",
		encryptedMessage("pf-1", 1, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": "pf-idem-1"})
	if same["error"] != "replay_detected" {
		t.Fatalf("the same key must be refused by the consumed seq, got %v", same)
	}
	if reserved, _, _ := h.store.ReserveIdempotencyAttempt(ctx, idempotencyCompoundKey("sesspf1", "owner1", "pf-idem-1"), "probe", time.Minute); reserved {
		t.Fatalf("the idempotency key must still be held (extended by the fallback path)")
	}
	if got := rdb.Get(ctx, usageDailyKey("owner1", day)).Val(); got != "1" {
		t.Fatalf("never a second charge, daily=%q", got)
	}
}

// ── P1 #6: the session record's poison set outlives the key marker ──

// markerlessStore hides every key-based poison marker (as if their TTL had
// expired) so only the session record can refuse the seq.
type markerlessStore struct {
	StateStore
}

func (s *markerlessStore) IsSeqPoisoned(context.Context, string, int) (bool, error) {
	return false, nil
}

func TestSessionRecordPoisonOutlivesMarker(t *testing.T) {
	for _, backend := range []string{"memory", "redis"} {
		t.Run(backend, func(t *testing.T) {
			var inner StateStore = NewInMemoryStateStore()
			if backend == "redis" {
				inner = redisFactory(t)
			}
			store := &markerlessStore{StateStore: inner}
			h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
				cfg.SessionFramesPerSecond = 0
				cfg.IdempotencyTTLSeconds = 30
				cfg.RetainedGuardTTLSeconds = 30 // the shortest allowed marker TTL
			}, HandlerOptions{Store: store})
			t.Cleanup(h.Close)
			app := newGatewayTestApp(h)
			establishAcknowledgedSession(t, h, app, "sessold1", "hs_old_1", "owner1", "owner@example.com")
			forwarded := captureForwarded(h)
			ctx := context.Background()

			// A retained guard for seq 1 was written long ago; the marker
			// TTL (30 s) is long gone but the session is still live and
			// older than the retained TTL.
			if _, err := inner.PoisonSeqAndRollback(ctx, "sessold1", 1, 0, "", "", 30*time.Second); err != nil {
				t.Fatalf("poison: %v", err)
			}
			_, _ = inner.UpdateSession(ctx, "sessold1", func(sess *sessionState) error {
				sess.UpdatedAt = time.Now().Add(-48 * time.Hour).Unix()
				return nil
			})
			if p, _ := store.IsSeqPoisoned(ctx, "sessold1", 1); p {
				t.Fatalf("test premise: the key marker must read as expired")
			}

			resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessold1/messages",
				encryptedMessage("old-1", 1, nil), "owner1", "owner@example.com", fiber.StatusConflict,
				map[string]string{"X-Idempotency-Key": "old-idem-1"})
			if resp["error"] != "duplicate_request" || resp["violation"] != "replay_detected" {
				t.Fatalf("the record's poison set must refuse the seq after the marker expired (P1 #6), got %v", resp)
			}
			if got := len(forwarded()); got != 0 {
				t.Fatalf("a poisoned seq must not relay, got %d frames", got)
			}
			st, _, _ := h.store.GetSession(ctx, "sessold1")
			if st.SeqClientToAgent != 0 || !st.hasPoisonedSeq(1) {
				t.Fatalf("record must be unchanged: %+v", st)
			}
			// The idempotency key was released (nothing charged), so the
			// next seq under a fresh key proceeds normally once the client
			// re-handshakes (seq 2 is a gap here — contiguity is enforced).
			resp = mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessold1/messages",
				encryptedMessage("old-2", 2, nil), "owner1", "owner@example.com", fiber.StatusConflict,
				map[string]string{"X-Idempotency-Key": "old-idem-2"})
			if resp["error"] != "unexpected_seq" {
				t.Fatalf("expected unexpected_seq, got %v", resp)
			}
		})
	}
}

// ── P1 #7: any script error is ambiguous; the outcome token is written last ──

func TestClassifyRedisErrorReplyIsAmbiguous(t *testing.T) {
	rdb := newTestRedisClient(t)
	ctx := context.Background()
	err := rdb.Eval(ctx, `return redis.error_reply("boom")`, []string{}).Err()
	if err == nil {
		t.Fatalf("expected an error reply")
	}
	var redisErr redis.Error
	if !errors.As(err, &redisErr) {
		t.Fatalf("expected a redis.Error, got %T", err)
	}
	if !classifyRedisError(err) {
		t.Fatalf("an explicit error reply must be AMBIGUOUS (the script may have mutated state), got definite")
	}
	// WRONGTYPE is an error reply too.
	_ = rdb.Set(ctx, "wt", "x", 0).Err()
	if werr := rdb.LPush(ctx, "wt", "y").Err(); werr == nil || !classifyRedisError(werr) {
		t.Fatalf("WRONGTYPE must be ambiguous, err=%v", werr)
	}
	// Dial failure and closed client remain definite.
	dead := redis.NewClient(&redis.Options{Addr: closedTCPPort(t), DialTimeout: 200 * time.Millisecond, MaxRetries: -1})
	if derr := dead.Ping(ctx).Err(); derr == nil || classifyRedisError(derr) {
		t.Fatalf("a dial failure must stay definite, err=%v", derr)
	}
	_ = dead.Close()
	if cerr := dead.Ping(ctx).Err(); cerr == nil || classifyRedisError(cerr) {
		t.Fatalf("a closed client must stay definite, err=%v", cerr)
	}
}

// failAfterIncrScript increments the daily counter and then raises: the
// classic "Redis does not roll back what the script already did".
const failAfterIncrScript = `
local dailyKey = "gateway:usage:user:" .. ARGV[1] .. ":messages:daily:" .. ARGV[2]
redis.call("INCRBY", dailyKey, tonumber(ARGV[3]))
return redis.error_reply("boom after incr")
`

func TestScriptFailureAfterIncrIsAmbiguousAndFailsClosed(t *testing.T) {
	rdb := newTestRedisClient(t)
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.SessionFramesPerSecond = 0
		cfg.AttachmentFramesPerSecond = 0
		cfg.AttachmentDailyByteLimit = 1 << 20
		cfg.IdempotencyTTLSeconds = 300
	}, HandlerOptions{RedisClient: rdb})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessincr1", "hs_incr_1", "owner1", "owner@example.com")
	forwarded := captureForwarded(h)
	ctx := context.Background()
	day := usageDay(time.Now().UTC())

	h.usage.usageScript.script = redis.NewScript(failAfterIncrScript)
	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessincr1/messages",
		encryptedMessage("incr-1", 1, nil), "owner1", "owner@example.com", fiber.StatusServiceUnavailable,
		map[string]string{"X-Idempotency-Key": "incr-idem-1"})
	if resp["error"] != "usage_unavailable" || resp["retryable"] != false {
		t.Fatalf("a script error after INCR must be ambiguous → 503 with the guard kept, got %v", resp)
	}
	if got := len(forwarded()); got != 0 {
		t.Fatalf("nothing may be relayed, got %d frames", got)
	}
	if got := rdb.Get(ctx, usageDailyKey("owner1", day)).Val(); got != "1" {
		t.Fatalf("the INCR landed (Redis does not roll it back): daily=%q", got)
	}
	// Guard kept: same key → duplicate_request; seq poisoned in the record
	// AND rolled back (P1 #5: poison first, then rollback — both landed).
	retry := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessincr1/messages",
		encryptedMessage("incr-1", 1, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": "incr-idem-1"})
	if retry["error"] != "duplicate_request" {
		t.Fatalf("retry must be refused, got %v", retry)
	}
	st, _, _ := h.store.GetSession(ctx, "sessincr1")
	if st.SeqClientToAgent != 0 || !st.hasPoisonedSeq(1) {
		t.Fatalf("expected seq rolled back with the record poisoned, got seq=%d poisoned=%v", st.SeqClientToAgent, st.PoisonedSeqs)
	}
	if p, _ := h.store.IsSeqPoisoned(ctx, "sessincr1", 1); !p {
		t.Fatalf("the key marker must exist too")
	}
	other := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessincr1/messages",
		encryptedMessage("incr-1", 1, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": "incr-idem-1-other"})
	if other["error"] != "duplicate_request" || other["violation"] != "replay_detected" {
		t.Fatalf("the poisoned seq must be refused under any key, got %v", other)
	}
	if got := rdb.Get(ctx, usageDailyKey("owner1", day)).Val(); got != "1" {
		t.Fatalf("never a second charge, daily=%q", got)
	}
}

func TestReserveScriptReadsBeforeWritesAndTokenLast(t *testing.T) {
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{IdempotencyTTLSeconds: 300}, rdb, nil)
	t.Cleanup(svc.Close)
	ctx := context.Background()
	day := usageDay(time.Now().UTC())
	versionKey := "gateway:usage:user:rw:messages:version"

	// Fill the limit.
	for i := 0; i < 2; i++ {
		if _, _, err := svc.tryConsumeMessage(ctx, "rw", 1, 2, fmt.Sprintf("rw-%d:m", i)); err != nil {
			t.Fatalf("charge %d: %v", i, err)
		}
	}
	versionBefore := rdb.Get(ctx, versionKey).Val()
	// A LIMITED outcome performs NO counter/version write (validation is a
	// pure read phase) and still records its token.
	_, today, err := svc.tryConsumeMessage(ctx, "rw", 1, 2, "rw-limited:m")
	if !errors.Is(err, errUsageLimitExceeded) || today != 2 {
		t.Fatalf("expected limited: today=%d err=%v", today, err)
	}
	if got := rdb.Get(ctx, versionKey).Val(); got != versionBefore {
		t.Fatalf("a limited reserve must not mutate the version counter (%s → %s)", versionBefore, got)
	}
	if got := rdb.Get(ctx, usageDailyKey("rw", day)).Val(); got != "2" {
		t.Fatalf("a limited reserve must not touch the daily counter, got %q", got)
	}
	out, found := svc.readReservationOutcome(ctx, "rw-limited:m")
	if !found || out.code != usageScriptCodeLimited || out.daily != 2 || out.version != 0 {
		t.Fatalf("limited token must be recorded with version 0, got %+v found=%v", out, found)
	}
	// A CHARGED token carries the post-write counters and version.
	out, found = svc.readReservationOutcome(ctx, "rw-1:m")
	if !found || out.code != usageScriptCodeCharged || out.daily != 2 || out.total != 2 || out.version == 0 {
		t.Fatalf("charged token must carry the post-write counters, got %+v found=%v", out, found)
	}
}

// ── P2 #4: terminal cancel path — detached retries, persisted stamp, reaper ──

// ctxFailAppendStore fails AppendSessionEvent whenever the caller's context
// is already done (a real store would), and counts calls.
type ctxFailAppendStore struct {
	StateStore
	calls                   atomic.Int32
	successfulCancelAppends atomic.Int32
	confirmedAt             atomic.Int64
}

func (s *ctxFailAppendStore) AppendSessionEvent(ctx context.Context, sessionID string, payload []byte, maxBacklog int) (sessionEvent, error) {
	s.calls.Add(1)
	if ctx.Err() != nil {
		return sessionEvent{}, ctx.Err()
	}
	return s.StateStore.AppendSessionEvent(ctx, sessionID, payload, maxBacklog)
}

func (s *ctxFailAppendStore) AppendSessionCancelEvent(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, confirmedAt int64) (sessionEvent, *sessionState, error) {
	s.calls.Add(1)
	if ctx.Err() != nil {
		return sessionEvent{}, nil, ctx.Err()
	}
	event, state, err := s.StateStore.AppendSessionCancelEvent(ctx, sessionID, deviceID, payload, maxBacklog, confirmedAt)
	if err == nil && event.ID != "" && state != nil && state.CancelConfirmedAt > 0 {
		s.successfulCancelAppends.Add(1)
		s.confirmedAt.Store(state.CancelConfirmedAt)
	}
	return event, state, err
}

func TestCancelAppendUsesDetachedContextAfterSocketCancellation(t *testing.T) {
	shortenCancelRetries(t)
	store := &ctxFailAppendStore{StateStore: NewInMemoryStateStore()}
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.SSECatchupInterval = 10 * time.Millisecond
		cfg.SessionCancelGrace = 20 * time.Millisecond
	}, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessdet1", "hs_det_1", "owner1", "owner@example.com")
	ctx := context.Background()
	if _, err := h.markSessionCancelled(ctx, "sessdet1"); err != nil {
		t.Fatalf("cancel: %v", err)
	}

	// The device's WebSocket context is already cancelled when its
	// confirmation is processed. Inbound admission detaches the already-read
	// frame from that cancellation, and any ambiguity retries remain detached.
	wsCtx, cancel := context.WithCancel(ctx)
	cancel()
	store.calls.Store(0)
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-det"}
	h.handleAgentFrame(wsCtx, "devowner1", agentFrameJSON(t, map[string]any{
		"type":         "session.cancelled",
		"session_id":   "sessdet1",
		"handshake_id": "hs_det_1",
	}), conn)
	if got := store.calls.Load(); got < 1 {
		t.Fatalf("expected the append to run on a detached context, calls=%d", got)
	}
	// The test's sub-second cleanup grace is shorter than the durable
	// confirmation timestamp's one-second resolution, so the cleanup worker
	// may legitimately remove the record before a replay read. Observe the
	// atomic append+confirmation directly at the store boundary instead.
	if got := store.successfulCancelAppends.Load(); got == 0 {
		t.Fatalf("the terminal frame must be durably appended by the detached retry")
	}
	if got := store.confirmedAt.Load(); got == 0 {
		t.Fatalf("the confirmation must be persisted before cleanup is scheduled")
	}
	waitUntil(t, 2*time.Second, func() bool {
		_, found, _ := h.store.GetSession(ctx, "sessdet1")
		return !found
	}, "record must be cleaned up after confirmation+grace")
}

// lostReplyCancelStore commits the atomic append/stamp but hides the first two
// replies. Retries must return the same CancelEventID without another append.
type lostReplyCancelStore struct {
	StateStore
	remaining atomic.Int32
	mu        sync.Mutex
	eventID   string
	created   int
	confirmed int64
	mismatch  bool
}

func (s *lostReplyCancelStore) AppendSessionCancelEvent(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, confirmedAt int64) (sessionEvent, *sessionState, error) {
	event, state, err := s.StateStore.AppendSessionCancelEvent(ctx, sessionID, deviceID, payload, maxBacklog, confirmedAt)
	if err == nil {
		s.mu.Lock()
		if event.ID != "" {
			if s.eventID == "" {
				s.eventID = event.ID
			} else if s.eventID != event.ID {
				s.mismatch = true
			}
		}
		if event.Data != nil {
			s.created++
		}
		if state != nil && state.CancelConfirmedAt > 0 {
			s.confirmed = state.CancelConfirmedAt
		}
		s.mu.Unlock()
	}
	if err == nil && s.remaining.Add(-1) >= 0 {
		return sessionEvent{}, nil, errors.New("lost append reply")
	}
	return event, state, err
}

func TestAtomicCancelAppendRetriesLostReplyWithoutDuplicate(t *testing.T) {
	shortenCancelRetries(t)
	store := &lostReplyCancelStore{StateStore: NewInMemoryStateStore()}
	store.remaining.Store(2)
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.SSECatchupInterval = 10 * time.Millisecond
		// Keep the record/event pair alive long enough for race-detector builds
		// to inspect atomic append idempotency before the independent reaper
		// performs its intended cleanup.
		cfg.SessionCancelGrace = 500 * time.Millisecond
	}, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessstamp1", "hs_stamp_1", "owner1", "owner@example.com")
	ctx := context.Background()
	if _, err := h.markSessionCancelled(ctx, "sessstamp1"); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-stamp"}
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type":         "session.cancelled",
		"session_id":   "sessstamp1",
		"handshake_id": "hs_stamp_1",
	}), conn)
	// Observe the atomic writes at the store boundary: with a sub-second grace
	// and second-resolution timestamps, cleanup may legitimately finish before
	// a follow-up GetSession/ListSessionEvents read runs under scheduler load.
	store.mu.Lock()
	eventID, created, confirmed, mismatch := store.eventID, store.created, store.confirmed, store.mismatch
	store.mu.Unlock()
	if eventID == "" || confirmed == 0 {
		t.Fatalf("the confirmation must be persisted after retries: event=%q confirmed=%d", eventID, confirmed)
	}
	if created != 1 || mismatch {
		t.Fatalf("lost replies must not duplicate the terminal event: event=%q created=%d mismatch=%v", eventID, created, mismatch)
	}
	waitUntil(t, 2*time.Second, func() bool {
		_, found, _ := h.store.GetSession(ctx, "sessstamp1")
		return !found
	}, "record must be cleaned up after confirmation+grace")
}

func TestStoreAppendSessionCancelEventIsAtomicAndIdempotent(t *testing.T) {
	runForEachStore(t, "AppendSessionCancelEvent", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		if err := store.SaveSession(ctx, &sessionState{
			SessionID: "atomic-cancel-1", DeviceID: "device-1", Status: sessionStatusCancelled,
			CancelledAt: 100, UpdatedAt: 100,
		}); err != nil {
			t.Fatalf("save: %v", err)
		}
		payload := []byte(`{"type":"session.cancelled","session_id":"atomic-cancel-1"}`)
		confirmedAt := int64(200)
		first, firstState, err := store.AppendSessionCancelEvent(ctx, "atomic-cancel-1", "device-1", payload, 10, confirmedAt)
		if err != nil || first.ID == "" || firstState == nil {
			t.Fatalf("first append: event=%+v state=%+v err=%v", first, firstState, err)
		}
		if firstState.CancelConfirmedAt != confirmedAt || firstState.CancelEventID != first.ID {
			t.Fatalf("event and confirmation must commit together: event=%+v state=%+v", first, firstState)
		}
		second, secondState, err := store.AppendSessionCancelEvent(ctx, "atomic-cancel-1", "device-1", []byte(`{"reason":"changed-retry"}`), 10, 300)
		if err != nil || second.ID != first.ID || second.Data != nil || secondState == nil || secondState.CancelConfirmedAt != confirmedAt {
			t.Fatalf("retry must return the original commit: first=%+v second=%+v state=%+v err=%v", first, second, secondState, err)
		}
		events, err := store.ListSessionEvents(ctx, "atomic-cancel-1")
		if err != nil || len(events) != 1 || events[0].ID != first.ID {
			t.Fatalf("retry appended a duplicate: events=%+v err=%v", events, err)
		}
	})
}

func TestReaperFinishesConfirmedCancelCleanup(t *testing.T) {
	h := newFollowupHandler(func(cfg *config.Config) {
		cfg.SSECatchupInterval = 1 * time.Second
		cfg.SessionCancelGrace = 2 * time.Second
	})
	t.Cleanup(h.Close)
	ctx := context.Background()
	now := time.Now().UTC()
	mk := func(id string, cancelledAgo, confirmedAgo time.Duration) {
		st := &sessionState{SessionID: id, DeviceID: "devx", Status: sessionStatusCancelled,
			CancelledAt: now.Add(-cancelledAgo).Unix(), UpdatedAt: now.Add(-cancelledAgo).Unix()}
		if confirmedAgo > 0 {
			st.CancelConfirmedAt = now.Add(-confirmedAgo).Unix()
			st.UpdatedAt = st.CancelConfirmedAt
		}
		if err := h.store.SaveSession(ctx, st); err != nil {
			t.Fatalf("save %s: %v", id, err)
		}
		if _, err := h.store.AppendSessionEvent(ctx, id, []byte(`{"type":"session.cancelled"}`), 10); err != nil {
			t.Fatalf("append %s: %v", id, err)
		}
	}
	mk("reap-due", 100*time.Second, 50*time.Second)         // confirmed, past confirmation+grace → reaped
	mk("reap-fresh", 10*time.Second, 1*time.Second)         // confirmed 1 s ago (grace 2 s) → kept
	mk("reap-unconfirmed", 100*time.Second, 0)              // never confirmed, < 24 h idle → kept for the cap/idle sweep
	mk("reap-late-confirm", 100*time.Second, 1*time.Second) // confirmed after the cap → deadline = cap (passed) → reaped

	h.sweepStaleSessions(now)

	if _, found, _ := h.store.GetSession(ctx, "reap-due"); found {
		t.Fatalf("a confirmed cancel past its deadline must be reaped (P2 #4)")
	}
	if events, _ := h.store.ListSessionEvents(ctx, "reap-due"); len(events) != 0 {
		t.Fatalf("the reaper must delete the events too, got %d", len(events))
	}
	if _, found, _ := h.store.GetSession(ctx, "reap-late-confirm"); found {
		t.Fatalf("a confirmation after the cap only triggers deletion (P2 #5)")
	}
	if _, found, _ := h.store.GetSession(ctx, "reap-fresh"); !found {
		t.Fatalf("a confirmation inside its grace must be kept")
	}
	if _, found, _ := h.store.GetSession(ctx, "reap-unconfirmed"); !found {
		t.Fatalf("an unconfirmed cancel is not the confirmed-cancel reaper's to delete")
	}
	// Live sessions are untouched.
	if err := h.store.SaveSession(ctx, &sessionState{SessionID: "live1", Status: "agent_acknowledged", UpdatedAt: now.Unix()}); err != nil {
		t.Fatalf("save live: %v", err)
	}
	h.sweepStaleSessions(now)
	if _, found, _ := h.store.GetSession(ctx, "live1"); !found {
		t.Fatalf("a live session must never be reaped")
	}
}

// ── P2 #5: a late confirmation does not reopen SSE admission ──

func TestLateConfirmationDoesNotReopenAdmission(t *testing.T) {
	h := newFollowupHandler(func(cfg *config.Config) {
		cfg.SSECatchupInterval = 1 * time.Second
		cfg.SessionCancelGrace = 2 * time.Second
		cfg.CancelConfirmCapExtraSeconds = 1 // cap = 5 s
	})
	t.Cleanup(h.Close)
	base := time.Unix(2_000_000, 0)
	capDeadline := base.Add(h.cancelConfirmCap())

	// Confirmation AFTER the cap: the deadline stays at the cap.
	st := &sessionState{Status: sessionStatusCancelled, CancelledAt: base.Unix(), CancelConfirmedAt: base.Add(10 * time.Second).Unix()}
	deadline, ok := h.cancelEvictionDeadline(st)
	if !ok || !deadline.Equal(capDeadline) {
		t.Fatalf("a late confirmation must not extend the deadline past the cap: got %v want %v", deadline, capDeadline)
	}
	if !h.cancelStreamRejected(st, base.Add(11*time.Second)) {
		t.Fatalf("admission must stay closed right after a late confirmation")
	}
	if !h.cancelCleanupDue(st, base.Add(10*time.Second)) {
		t.Fatalf("a late confirmation must make cleanup due immediately")
	}
	// Confirmation shortly before the cap: it still gets a full catch-up grace.
	st.CancelConfirmedAt = base.Add(4 * time.Second).Unix()
	if deadline, _ := h.cancelEvictionDeadline(st); !deadline.Equal(base.Add(6 * time.Second)) {
		t.Fatalf("a pre-cap confirmation must get full grace: got %v", deadline)
	}
	// Confirmation well before the cap: confirmation+grace applies.
	st.CancelConfirmedAt = base.Add(1 * time.Second).Unix()
	if deadline, _ := h.cancelEvictionDeadline(st); !deadline.Equal(base.Add(3 * time.Second)) {
		t.Fatalf("an early confirmation keeps confirmation+grace: got %v", deadline)
	}

	// Store timestamps are Unix seconds. A current-epoch confirmation must
	// produce a grace-scale deadline (not a Unix-milliseconds value interpreted
	// as seconds, which would schedule cleanup tens of thousands of years out).
	now := time.Now().UTC()
	current := &sessionState{
		Status: sessionStatusCancelled, CancelledAt: now.Add(-time.Second).Unix(), CancelConfirmedAt: now.Unix(),
	}
	currentDeadline, ok := h.cancelEvictionDeadline(current)
	remaining := currentDeadline.Sub(now)
	if !ok || remaining < h.cancelGrace()-time.Second || remaining > h.cancelGrace() {
		t.Fatalf("current confirmation must yield a grace-scale deadline: remaining=%s grace=%s", remaining, h.cancelGrace())
	}
}

func TestLateConfirmationOnlyTriggersDeletion(t *testing.T) {
	h := newFollowupHandler(func(cfg *config.Config) {
		cfg.SSECatchupInterval = 10 * time.Millisecond
		cfg.SessionCancelGrace = 30 * time.Millisecond
		cfg.CancelConfirmCapExtraSeconds = 1 // cap = 60 ms + 1 s
	})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sesslate2", "hs_late_2", "owner1", "owner@example.com")
	ctx := context.Background()

	if resp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sesslate2/cancel",
		map[string]any{"reason": "end"}, "owner1", "owner@example.com", fiber.StatusAccepted); resp["status"] != "forwarded_to_agent" {
		t.Fatalf("cancel: %v", resp)
	}
	// Past the hard cap, nothing confirmed yet (the backstop eviction ran).
	time.Sleep(h.cancelConfirmCap() + 200*time.Millisecond)
	if resp := mustDoJSON(t, app, "GET", "/gateway/v1/sessions/sesslate2/events", nil, "owner1", "owner@example.com", fiber.StatusConflict); resp["error"] != "session_cancelled" {
		t.Fatalf("past the cap a new stream must be refused, got %v", resp)
	}
	// The device confirms LATE.
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-late2"}
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type":         "session.cancelled",
		"session_id":   "sesslate2",
		"handshake_id": "hs_late_2",
	}), conn)
	// Admission is NOT reopened…
	if st, found, _ := h.store.GetSession(ctx, "sesslate2"); found && st != nil {
		if !h.cancelStreamRejected(st, time.Now().UTC()) {
			t.Fatalf("a late confirmation must not reopen admission (P2 #5)")
		}
	}
	// …and deletion follows promptly (no extra grace).
	waitUntil(t, 500*time.Millisecond, func() bool {
		_, found, _ := h.store.GetSession(ctx, "sesslate2")
		return !found
	}, "a late confirmation must only trigger deletion")
}

// ── P2 #6: forced snapshots are a durable, bounded retry queue ──

// newFlakyDynamoCapture is newDynamoCapture with a switchable failure mode
// and an attempt counter (UpdateItem calls, successful or not).
func newFlakyDynamoCapture(t *testing.T) (client *dynamodb.Client, bodies func() []map[string]any, setFailing func(bool), attempts func() int32) {
	t.Helper()
	var (
		mu       sync.Mutex
		recorded []map[string]any
		failing  atomic.Bool
		count    atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		if _, isUpdate := body["UpdateExpression"]; !isUpdate {
			w.Header().Set("Content-Type", "application/x-amz-json-1.0")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		count.Add(1)
		if failing.Load() {
			w.Header().Set("Content-Type", "application/x-amz-json-1.0")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"__type":"InternalServerError","message":"boom"}`))
			return
		}
		mu.Lock()
		recorded = append(recorded, body)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	client = dynamodb.New(dynamodb.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(srv.URL),
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, nil
		}),
		RetryMaxAttempts: 1,
	})
	bodies = func() []map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return append([]map[string]any(nil), recorded...)
	}
	setFailing = func(v bool) { failing.Store(v) }
	attempts = func() int32 { return count.Load() }
	return client, bodies, setFailing, attempts
}

func shortenSnapshotRetries(t *testing.T) {
	t.Helper()
	backoff, sweep := usageSnapshotRetryBackoff, usageSnapshotSweepInterval
	usageSnapshotRetryBackoff, usageSnapshotSweepInterval = 5*time.Millisecond, time.Hour
	t.Cleanup(func() { usageSnapshotRetryBackoff, usageSnapshotSweepInterval = backoff, sweep })
}

func usageCountOf(body map[string]any) string {
	vals, _ := body["ExpressionAttributeValues"].(map[string]any)
	uc, _ := vals[":usageCount"].(map[string]any)
	s, _ := uc["N"].(string)
	return s
}

func latestUsageCountOf(bodies []map[string]any) string {
	for i := len(bodies) - 1; i >= 0; i-- {
		if value := usageCountOf(bodies[i]); value != "" {
			return value
		}
	}
	return ""
}

func TestMemoryRefundFailsClosedUntilDynamoIsDurable(t *testing.T) {
	shortenSnapshotRetries(t)
	client, bodies, setFailing, _ := newFlakyDynamoCapture(t)
	svc := newUsageService(&config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1000}, nil, client)
	t.Cleanup(svc.Close)
	ctx := context.Background()

	res, _, err := svc.tryConsumeMessage(ctx, "ru", 1, 0, "")
	if err != nil {
		t.Fatalf("charge: %v", err)
	}
	// With no Redis WAL, DynamoDB is written synchronously before the memory
	// counter is corrected. An outage leaves the charge standing and tells the
	// caller to retain its idempotency/seq guard.
	setFailing(true)
	if err := svc.refundMessage(ctx, res); err == nil {
		t.Fatalf("refund must fail closed while its durable write is unavailable")
	}
	if got := svc.readCurrentMessageUsage(ctx, "ru").TotalMessages; got != 1 {
		t.Fatalf("failed durable refund must leave the memory charge standing, got %d", got)
	}
	setFailing(false)
	if err := svc.refundMessage(ctx, res); err != nil {
		t.Fatalf("refund after recovery: %v", err)
	}
	if got := latestUsageCountOf(bodies()); got != "0" {
		t.Fatalf("the refund snapshot must persist total 0, got %q", got)
	}
}

func TestMemoryRefundUsesOneAtomicDynamoSnapshot(t *testing.T) {
	var (
		mu        sync.Mutex
		exprs     []string
		failDaily atomic.Bool
	)
	failDaily.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		expr, _ := body["UpdateExpression"].(string)
		if expr == "" { // GetItem seed/read.
			w.Header().Set("Content-Type", "application/x-amz-json-1.0")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		mu.Lock()
		exprs = append(exprs, expr)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		if failDaily.Load() && strings.Contains(expr, "dailyUsage.#d") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"__type":"InternalServerError","message":"daily unavailable"}`))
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
	svc := newUsageService(&config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1000}, nil, client)
	t.Cleanup(svc.Close)
	ctx := context.Background()
	res, _, err := svc.tryConsumeMessage(ctx, "safe-order", 1, 0, "")
	if err != nil {
		t.Fatalf("charge: %v", err)
	}
	if err := svc.refundMessage(ctx, res); err == nil {
		t.Fatalf("daily write failure must keep the in-memory charge/guard")
	}
	mu.Lock()
	first := append([]string(nil), exprs...)
	mu.Unlock()
	if len(first) != usageRefundWriteAttempts {
		t.Fatalf("memory refund fields must share one atomic UpdateItem, got %v", first)
	}
	for _, expr := range first {
		if !strings.Contains(expr, "usageCount") || !strings.Contains(expr, "dailyUsage.#d") || !strings.Contains(expr, "dailyUsageVersions.#d") {
			t.Fatalf("every retry must keep all refund fields in one atomic UpdateItem, got %v", first)
		}
	}
	if got := svc.readCurrentMessageUsage(ctx, "safe-order"); got.MessagesToday != 1 || got.TotalMessages != 1 {
		t.Fatalf("failed durable refund must remain charged in memory, got %+v", got)
	}
	failDaily.Store(false)
	if err := svc.refundMessage(ctx, res); err != nil {
		t.Fatalf("retry after recovery: %v", err)
	}
	if got := svc.readCurrentMessageUsage(ctx, "safe-order"); got.MessagesToday != 0 || got.TotalMessages != 0 {
		t.Fatalf("successful retry must apply the correction, got %+v", got)
	}
}

func TestSampledMemoryChargeUsesOneAtomicDynamoSnapshot(t *testing.T) {
	client, bodies := newDynamoCapture(t)
	svc := newUsageService(&config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1}, nil, client)
	t.Cleanup(svc.Close)
	if _, _, err := svc.tryConsumeMessage(context.Background(), "atomic-charge", 1, 0, ""); err != nil {
		t.Fatalf("charge: %v", err)
	}
	waitUntil(t, 2*time.Second, func() bool { return len(bodies()) > 0 }, "sampled charge snapshot")
	writes := bodies()
	if len(writes) != 1 {
		t.Fatalf("sampled memory charge must use one UpdateItem, got %d: %v", len(writes), writes)
	}
	expr, _ := writes[0]["UpdateExpression"].(string)
	if !strings.Contains(expr, "usageCount") || !strings.Contains(expr, "dailyUsage.#d") || !strings.Contains(expr, "dailyUsageVersions.#d") {
		t.Fatalf("atomic charge snapshot is missing logical fields: %q", expr)
	}
}

func TestSampledMemorySnapshotsStayInMutationOrderAcrossDays(t *testing.T) {
	var (
		mu     sync.Mutex
		bodies []map[string]any
	)
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseFirst) }) }
	t.Cleanup(release)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		if _, isUpdate := body["UpdateExpression"]; isUpdate {
			mu.Lock()
			bodies = append(bodies, body)
			n := len(bodies)
			mu.Unlock()
			if n == 1 {
				close(firstStarted)
				<-releaseFirst
			}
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
	svc := newUsageService(&config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1}, nil, client)
	t.Cleanup(svc.Close)
	var clockMu sync.Mutex
	clock := time.Date(2026, 8, 28, 23, 59, 59, 0, time.UTC)
	svc.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clock
	}
	setClock := func(v time.Time) {
		clockMu.Lock()
		clock = v
		clockMu.Unlock()
	}

	day1Done := make(chan error, 1)
	go func() {
		_, _, err := svc.tryConsumeMessage(context.Background(), "ordered-days", 1, 0, "")
		day1Done <- err
	}()
	select {
	case <-firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatalf("day-1 snapshot did not start")
	}
	setClock(time.Date(2026, 8, 29, 0, 0, 1, 0, time.UTC))
	day2Done := make(chan error, 1)
	go func() {
		_, _, err := svc.tryConsumeMessage(context.Background(), "ordered-days", 1, 0, "")
		day2Done <- err
	}()
	select {
	case err := <-day2Done:
		t.Fatalf("day-2 mutation overtook the blocked day-1 snapshot: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	mu.Lock()
	beforeRelease := len(bodies)
	mu.Unlock()
	if beforeRelease != 1 {
		t.Fatalf("only day 1 may reach Dynamo before it is released, writes=%d", beforeRelease)
	}
	release()
	if err := <-day1Done; err != nil {
		t.Fatalf("day 1: %v", err)
	}
	if err := <-day2Done; err != nil {
		t.Fatalf("day 2: %v", err)
	}
	mu.Lock()
	writes := append([]map[string]any(nil), bodies...)
	mu.Unlock()
	if len(writes) != 2 {
		t.Fatalf("expected two ordered atomic snapshots, got %d", len(writes))
	}
	dayOf := func(body map[string]any) string {
		names, _ := body["ExpressionAttributeNames"].(map[string]any)
		day, _ := names["#d"].(string)
		return day
	}
	if got1, got2 := dayOf(writes[0]), dayOf(writes[1]); got1 != "2026_08_28" || got2 != "2026_08_29" {
		t.Fatalf("snapshot order must follow mutation versions, got %q then %q", got1, got2)
	}
}

func TestPendingUsageSnapshotsAreIndependentAcrossDays(t *testing.T) {
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{}, rdb, nil)
	t.Cleanup(svc.Close)
	ctx := context.Background()
	day1 := usageSnapshotIntent{UserID: "cross-day", Day: "2026-08-28", MessagesToday: 3, TotalMessages: 8, Version: 100}
	day2 := usageSnapshotIntent{UserID: "cross-day", Day: "2026-08-29", MessagesToday: 1, TotalMessages: 9, Version: 101}
	svc.persistPendingSnapshot(ctx, day1)
	svc.persistPendingSnapshot(ctx, day2)
	if n, _ := rdb.Exists(ctx, usageSnapshotPendingKey(day1.UserID, day1.Day), usageSnapshotPendingKey(day2.UserID, day2.Day)).Result(); n != 2 {
		t.Fatalf("different days must retain separate corrective intents, got %d", n)
	}
	svc.clearPendingSnapshot(ctx, day2)
	if n, _ := rdb.Exists(ctx, usageSnapshotPendingKey(day1.UserID, day1.Day)).Result(); n != 1 {
		t.Fatalf("clearing day 2 must not discard day 1's correction")
	}
}

func TestForcedSnapshotPendingIntentPersistedAndDrained(t *testing.T) {
	shortenSnapshotRetries(t)
	rdb := newTestRedisClient(t)
	client, bodies, setFailing, attempts := newFlakyDynamoCapture(t)
	// The retry limit is per dequeue. Drive the real queue synchronously so
	// the startup sweep cannot re-enqueue the refund during its first attempt.
	// TestStartupDrainsPendingSnapshots exercises the background workers.
	cfg := &config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1000, IdempotencyTTLSeconds: 300}
	svc := newUsageService(cfg, rdb, nil)
	t.Cleanup(svc.Close)
	svc.dynamoClient = client
	q := newUsageSnapshotQueue(svc)
	q.startOnce.Do(func() {}) // Disable automatic worker and sweeper startup for this test.
	svc.snapshots = q
	ctx := t.Context()

	res, _, err := svc.tryConsumeMessage(ctx, "pu", 1, 0, "pu-1:m")
	if err != nil {
		t.Fatalf("charge: %v", err)
	}
	setFailing(true)
	if err := svc.refundMessage(ctx, res); err != nil {
		t.Fatalf("refund: %v", err)
	}
	// The intent is persisted BEFORE the write is attempted.
	raw, err := rdb.Get(ctx, usageSnapshotPendingKey("pu", res.Day)).Result()
	if err != nil {
		t.Fatalf("pending intent must be persisted in redis: %v", err)
	}
	var intent usageSnapshotIntent
	if err := json.Unmarshal([]byte(raw), &intent); err != nil || intent.UserID != "pu" || intent.TotalMessages != 0 || intent.Version == 0 {
		t.Fatalf("unexpected pending intent %q err=%v", raw, err)
	}
	if ttl := rdb.TTL(ctx, usageSnapshotPendingKey("pu", res.Day)).Val(); ttl != -1 {
		t.Fatalf("a corrective intent must not expire before DynamoDB recovers, ttl=%s", ttl)
	}
	processOne := func() {
		t.Helper()
		work, ok := q.pop()
		if !ok || !work.durable || work.intent != intent {
			t.Fatalf("expected durable refund %+v, got %+v (found=%v)", intent, work, ok)
		}
		q.process(work)
		if extra, ok := q.pop(); ok {
			t.Fatalf("unexpected extra work before the next sweep: %+v", extra)
		}
	}
	if got := attempts(); got != 0 {
		t.Fatalf("snapshot attempted before processing the persisted intent: %d", got)
	}
	processOne()
	if got := attempts(); got != int32(usageSnapshotRetryAttempts) {
		t.Fatalf("retries must be bounded at %d, got %d", usageSnapshotRetryAttempts, got)
	}
	if n, _ := rdb.Exists(ctx, usageSnapshotPendingKey("pu", res.Day)).Result(); n != 1 {
		t.Fatalf("an unpersisted intent must stay pending")
	}
	// The sweep drains it once DynamoDB is back; the intent is cleared.
	setFailing(false)
	if got := q.drainPending(); got != 1 {
		t.Fatalf("drain must re-enqueue the pending intent, got %d", got)
	}
	processOne()
	// Redis-backed recovery writes the total and the charged day separately.
	writes := bodies()
	if len(writes) != 2 || usageCountOf(writes[0]) != "0" {
		t.Fatalf("expected one total and one daily refund write, got %v", writes)
	}
	values, _ := writes[1]["ExpressionAttributeValues"].(map[string]any)
	daily, _ := values[":dailyUsage"].(map[string]any)
	if daily["N"] != "0" {
		t.Fatalf("the refund snapshot must persist daily count 0, got %v", daily)
	}
	if n, err := rdb.Exists(ctx, usageSnapshotPendingKey("pu", res.Day)).Result(); err != nil || n != 0 {
		t.Fatalf("pending intent must be cleared after the write lands: count=%d err=%v", n, err)
	}

	// A newer intent supersedes an older pending one and is not cleared by
	// the older write.
	svc.persistPendingSnapshot(ctx, usageSnapshotIntent{UserID: "vv", Day: "2026-01-01", TotalMessages: 5, Version: 10})
	svc.persistPendingSnapshot(ctx, usageSnapshotIntent{UserID: "vv", Day: "2026-01-01", TotalMessages: 4, Version: 9})
	raw, _ = rdb.Get(ctx, usageSnapshotPendingKey("vv", "2026-01-01")).Result()
	_ = json.Unmarshal([]byte(raw), &intent)
	if intent.Version != 10 {
		t.Fatalf("an older intent must not overwrite a newer pending one, got version %d", intent.Version)
	}
	svc.clearPendingSnapshot(ctx, usageSnapshotIntent{UserID: "vv", Day: "2026-01-01", Version: 9})
	if n, _ := rdb.Exists(ctx, usageSnapshotPendingKey("vv", "2026-01-01")).Result(); n != 1 {
		t.Fatalf("clearing an older version must keep the newer pending intent")
	}
	svc.clearPendingSnapshot(ctx, usageSnapshotIntent{UserID: "vv", Day: "2026-01-01", Version: 10})
	if n, _ := rdb.Exists(ctx, usageSnapshotPendingKey("vv", "2026-01-01")).Result(); n != 0 {
		t.Fatalf("clearing the current version must delete the intent")
	}
}

func TestStartupDrainsPendingSnapshots(t *testing.T) {
	shortenSnapshotRetries(t)
	rdb := newTestRedisClient(t)
	client, bodies, _, _ := newFlakyDynamoCapture(t)
	ctx := context.Background()
	// An intent left behind by a previous process.
	seed := usageSnapshotIntent{UserID: "crashed", Day: "2026-08-28", MessagesToday: 3, TotalMessages: 7, Version: 1234}
	blob, _ := json.Marshal(seed)
	if err := rdb.Set(ctx, usageSnapshotPendingKey("crashed", seed.Day), blob, time.Hour).Err(); err != nil {
		t.Fatalf("seed: %v", err)
	}

	svc := newUsageService(&config.Config{GatewayUsageTableName: "usage-table", DynamoDBUpdateInterval: 1000}, rdb, client)
	t.Cleanup(svc.Close)

	waitUntil(t, 2*time.Second, func() bool { return latestUsageCountOf(bodies()) != "" }, "startup must drain the pending intent")
	if got := latestUsageCountOf(bodies()); got != "7" {
		t.Fatalf("the drained snapshot must carry the persisted counters, got %q", got)
	}
	waitUntil(t, 2*time.Second, func() bool {
		n, _ := rdb.Exists(ctx, usageSnapshotPendingKey("crashed", seed.Day)).Result()
		return n == 0
	}, "the drained intent must be cleared")
}
