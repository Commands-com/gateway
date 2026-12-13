package gateway

import (
	"container/list"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
)

// Spec 57 gateway follow-ups (all additive):
//
//  1. `session.control` is an encrypted, seq-enforced device→client frame
//     (see encryptedSessionFrameTypes in security.go).
//  2. `message_kind` plaintext hint on POST /sessions/:id/messages, used for
//     per-kind rate limiting and telemetry only. Every POST is still billed
//     as one message. The hint is client-asserted and unverifiable (the real
//     kind is inside the ciphertext), so it never relaxes a limit:
//       - ATTACHMENT_DAILY_BYTE_LIMIT meters the observed body bytes of
//         EVERY session.message, whatever its size or hint. It is really a
//         "total encrypted payload bytes per day" cap on the billed owner;
//         streaming an attachment as many small `prompt` chunks spends the
//         same budget as one big attachment frame.
//       - SESSION_FRAMES_PER_SECOND bounds ALL frames of a session.
//       - ATTACHMENT_FRAMES_PER_SECOND additionally bounds attachment-class
//         frames: the explicit `attachment` hint at any size, or any body
//         above ATTACHMENT_HINT_FREE_BYTES regardless of hint.
//     Net effect: a mislabeled frame can only make itself subject to stricter
//     limits, never looser ones.
//
//     Residual (review hardening round 3, documented rather than closed):
//     a frame at or below ATTACHMENT_HINT_FREE_BYTES carrying a `prompt` (or
//     no) hint is NOT attachment-class, so it escapes the stricter
//     ATTACHMENT_FRAMES_PER_SECOND limiter. It is still bounded by the
//     general limiter and the daily budget, so the worst case a mislabeled
//     stream can achieve is
//
//       bytes/s  <= SESSION_FRAMES_PER_SECOND × ATTACHMENT_HINT_FREE_BYTES
//                =  20 × 16 KiB = 320 KiB/s with the defaults, and
//       bytes/day <= ATTACHMENT_DAILY_BYTE_LIMIT (when set), whatever the
//                    hint, because EVERY body is metered.
//
//     The device runtime additionally requires upload chunks to be exactly
//     `chunk_size` (1 MiB, or the whole file below that), so a real
//     attachment chunk is above the hint-free size and attachment-class
//     regardless of hint; only sub-16 KiB whole files can ride the general
//     limiter, and those are prompt-sized. Operators who want a tighter
//     bound lower ATTACHMENT_HINT_FREE_BYTES (0 makes every non-empty frame
//     attachment-class) or SESSION_FRAMES_PER_SECOND.
//  3. Requester identity stamped on the handshake request frame.
//  4. POST /sessions/:id/cancel retires the session record. Cancel is
//     terminal: it applies at any handshake stage, the store refuses any
//     transition out of `cancelled` (ErrSessionCancelled), and a later
//     handshake ACK (HTTP or WS) is answered with `session_cancelled` plus a
//     `session.cancel` frame to the device. The record and its events are
//     deleted h.cancelGrace() after the device's `session.cancelled`; the
//     grace is configured to exceed the SSE catch-up interval
//     (SESSION_CANCEL_GRACE_SECONDS > SSE_CATCHUP_INTERVAL_SECONDS) so a
//     stream that missed the bus delivery still finds the terminal frame on
//     its next catch-up pass.
//
// Usage accounting (message count + payload bytes) is reserved atomically
// BEFORE the relay (usageService.tryConsume*) and refunded only when the
// relay fails DEFINITELY (see relay_outcome.go); an ambiguous delivery
// (`delivery_unconfirmed`) stays charged, so every accepted POST costs one
// message. In a Redis deployment a DEFINITE reservation failure fails
// closed with 503 `usage_unavailable` (rolled back, retryable); there is no
// node-local fallback. An AMBIGUOUS reservation outcome (sent, no reply) is
// resolved through its durable per-attempt token: CHARGED proceeds, LIMITED
// is rejected, and an unreadable outcome fails closed without relaying while
// the seq/idempotency guards are retained.
//
// Sequence admission is strictly contiguous in both directions (exactly
// last+1; 409 `unexpected_seq` with `expected` on this endpoint, dropped on
// the device WebSocket) and client→device relays are serialised per session
// on a node (session_relay_gate.go).

const (
	messageKindPrompt     = "prompt"
	messageKindControl    = "control"
	messageKindAttachment = "attachment"

	sessionStatusCancelled = "cancelled"

	// Frame classes for the per-session limiters.
	frameClassAll        = "all"
	frameClassAttachment = "attachment"
)

// errSessionNotLive is returned from a store mutator when a session that
// was live at snapshot time is no longer `agent_acknowledged` at commit
// time (e.g. a concurrent cancel).
var errSessionNotLive = errors.New("session_not_live")

// errSeqPoisoned is returned from the seq CAS when the session record's
// authoritative poison set lists the seq (review hardening round 5, P1 #6).
var errSeqPoisoned = errors.New("seq_poisoned")

// sessionCancelGrace / sseCatchupInterval are the package defaults used when
// the Config leaves SessionCancelGrace / SSECatchupInterval unset (zero,
// e.g. hand-built test configs). Production values come from
// SESSION_CANCEL_GRACE_SECONDS / SSE_CATCHUP_INTERVAL_SECONDS, validated
// grace > catch-up by config.Validate. Package-level so tests can shorten
// them.
var (
	sessionCancelGrace = time.Duration(config.DefaultSessionCancelGraceSeconds) * time.Second
	sseCatchupInterval = time.Duration(config.DefaultSSECatchupIntervalSeconds) * time.Second
)

// cancelGrace is how long a cancelled session's record and events are kept
// after the device confirms with `session.cancelled`, so a client whose SSE
// stream is still open can observe the terminal frame.
func (h *Handler) cancelGrace() time.Duration {
	if h != nil && h.cfg != nil && h.cfg.SessionCancelGrace > 0 {
		return h.cfg.SessionCancelGrace
	}
	return sessionCancelGrace
}

// sseCatchup is the heartbeat / durable-log catch-up interval of the
// session events stream. Always shorter than cancelGrace (validated in
// config; the package defaults keep the same relation).
func (h *Handler) sseCatchup() time.Duration {
	if h != nil && h.cfg != nil && h.cfg.SSECatchupInterval > 0 {
		return h.cfg.SSECatchupInterval
	}
	return sseCatchupInterval
}

// cancelConfirmCap is the hard cap on how long SSE streams stay
// open/admittable for a cancelled session that has NOT yet been confirmed by
// the device (review hardening round 4, P1 #5). It is 2×grace plus a
// configurable margin so a late `session.cancelled` confirmation can still be
// replayed; once the cap elapses the stream is evicted even without a
// confirmation (the record is then reaped by the idle sweep).
func (h *Handler) cancelConfirmCap() time.Duration {
	extra := time.Duration(config.DefaultCancelConfirmCapExtraSeconds) * time.Second
	if h != nil && h.cfg != nil && h.cfg.CancelConfirmCapExtraSeconds > 0 {
		extra = time.Duration(h.cfg.CancelConfirmCapExtraSeconds) * time.Second
	}
	return 2*h.cancelGrace() + extra
}

func hasCancelConfirmation(state *sessionState) bool {
	return state != nil && state.CancelConfirmedAt > 0
}

// cancelEvictionDeadline reports when a cancelled session's SSE streams stop
// being served, keyed off the LATER of (cancel + grace) and (confirmation +
// grace). The hard cap bounds the UNCONFIRMED wait. A confirmation recorded
// before that cap gets one full grace interval so the durable catch-up loop is
// guaranteed a pass; a confirmation at/after the cap never reopens admission.
func (h *Handler) cancelEvictionDeadline(state *sessionState) (time.Time, bool) {
	if state == nil || state.Status != sessionStatusCancelled {
		return time.Time{}, false
	}
	grace := h.cancelGrace()
	// The hard cap is measured from the cancel. It bounds the unconfirmed wait;
	// once a terminal event was persisted before the cap, catch-up correctness
	// requires the configured full grace (> one SSE catch-up interval).
	baseSeconds := state.CancelledAt
	if baseSeconds == 0 {
		baseSeconds = state.UpdatedAt
	}
	baseTime := time.Unix(baseSeconds, 0)
	capDeadline := baseTime.Add(h.cancelConfirmCap())
	if hasCancelConfirmation(state) {
		confirmedAt := time.Unix(state.CancelConfirmedAt, 0)
		if confirmedAt.Before(capDeadline) {
			return confirmedAt.Add(grace), true
		}
		// Confirmation after the stream was already terminally closed only
		// triggers deletion; it cannot reopen SSE admission.
		return capDeadline, true
	}
	// Not yet confirmed: hold open until the hard cap measured from cancel.
	return capDeadline, true
}

// cancelCleanupDue reports whether a cancelled session whose device
// confirmation was persisted is past its eviction deadline and can be
// deleted by the reaper (review hardening round 5, P2 #4).
func (h *Handler) cancelCleanupDue(state *sessionState, now time.Time) bool {
	if state == nil || state.Status != sessionStatusCancelled || !hasCancelConfirmation(state) {
		return false
	}
	deadline, ok := h.cancelEvictionDeadline(state)
	return ok && !now.Before(deadline)
}

// cancelStreamRejected reports whether a cancelled session's SSE stream must
// be refused/closed at `now` (past its eviction deadline). A non-cancelled
// session is never rejected on this basis.
func (h *Handler) cancelStreamRejected(state *sessionState, now time.Time) bool {
	deadline, ok := h.cancelEvictionDeadline(state)
	return ok && now.After(deadline)
}

// isAttachmentClassFrame reports whether a session.message must be metered
// and rate limited as attachment traffic. True for the explicit `attachment`
// hint at any size, and for ANY frame whose observed body exceeds
// hintFreeBytes regardless of hint (hintFreeBytes == 0 means every non-empty
// frame). Body bytes are what the gateway observes itself; they bound the
// ciphertext from above, so counting them can only be stricter.
func isAttachmentClassFrame(kind string, bodyBytes, hintFreeBytes int64) bool {
	if kind == messageKindAttachment {
		return true
	}
	if hintFreeBytes < 0 {
		hintFreeBytes = 0
	}
	return bodyBytes > hintFreeBytes
}

// refuseIfCancelled is the guard every session mutator that changes status
// applies first: a cancelled record never leaves `cancelled`.
func refuseIfCancelled(sess *sessionState) error {
	if sess != nil && sess.Status == sessionStatusCancelled {
		return ErrSessionCancelled
	}
	return nil
}

// markSessionCancelled flips the record to `cancelled` at any handshake
// stage. Returns alreadyCancelled=true when it was cancelled before.
func (h *Handler) markSessionCancelled(ctx context.Context, sessionID string) (alreadyCancelled bool, err error) {
	_, err = h.store.UpdateSession(ctx, sessionID, func(sess *sessionState) error {
		if sess.Status == sessionStatusCancelled {
			alreadyCancelled = true
			return errNoStateChange
		}
		now := time.Now().UTC().Unix()
		sess.Status = sessionStatusCancelled
		sess.LastError = ""
		sess.UpdatedAt = now
		// Review hardening round 4 (P1 #5): remember when the cancel landed so
		// SSE eviction / new-stream rejection can hold streams open until the
		// device's later confirmation (bounded by the hard cap).
		sess.CancelledAt = now
		return nil
	})
	return alreadyCancelled, err
}

// markSessionCancelConfirmed stamps the time the device's `session.cancelled`
// frame was durably appended, without reviving the terminal record (review
// hardening round 4, P1 #5). Idempotent: only the first confirmation is
// recorded. The status stays `cancelled`, so the store's terminality guard is
// satisfied.
//
// Returns the persisted record and a nil error when the stamp is durable
// (round 5, P2 #4 — callers schedule cleanup only after this succeeds and
// retry it otherwise). A record that is not cancelled / not this device's
// is reported as errSessionNotLive.
func (h *Handler) markSessionCancelConfirmed(ctx context.Context, sessionID, deviceID string) (*sessionState, error) {
	updated, err := h.store.UpdateSession(ctx, sessionID, func(sess *sessionState) error {
		if sess.Status != sessionStatusCancelled {
			return errSessionNotLive
		}
		if sess.DeviceID != deviceID {
			return errSessionNotLive
		}
		if !hasCancelConfirmation(sess) {
			now := time.Now().UTC()
			sess.CancelConfirmedAt = now.Unix()
			sess.UpdatedAt = now.Unix()
		}
		return nil
	})
	if err != nil && !errors.Is(err, errSessionNotLive) && !errors.Is(err, ErrSessionCancelled) {
		slog.Warn("failed to stamp session cancel confirmation time", "session", sessionID, "err", err)
	}
	return updated, err
}

const (
	maxSupersessionRecoveryWorkers = 4
	maxSupersessionRecoveryQueue   = 4096
)

// startSupersessionRecoveryWorkers bounds supersession transport work even
// when many relays consume their full timeout. The durable SupersededBy marker
// remains the retry source of truth; this queue only prevents overlapping
// sweeps from starting duplicate work or unbounded goroutines.
func (h *Handler) startSupersessionRecoveryWorkers() {
	for range maxSupersessionRecoveryWorkers {
		if !h.goAgentWork(func(lifecycleCtx context.Context) {
			for {
				select {
				case <-lifecycleCtx.Done():
					return
				case sessionID := <-h.supersessionRecoveryQueue:
					h.recoverSupersededSession(lifecycleCtx, sessionID)
					h.supersessionRecoveryMu.Lock()
					delete(h.supersessionRecoveryPending, sessionID)
					h.supersessionRecoveryMu.Unlock()
				}
			}
		}) {
			return
		}
	}
}

// retireSupersededSessions finishes the transport half of an admission that
// already terminal-cancelled older records atomically in the store. Admission
// never waits for device I/O. A queued/in-flight session is deduplicated, and
// becomes eligible for a later periodic retry as soon as its attempt finishes.
func (h *Handler) retireSupersededSessions(sessionIDs []string) {
	dropped := 0
	for _, sessionID := range sessionIDs {
		if sessionID == "" {
			continue
		}
		// Deadline registration must not wait behind device I/O. The admission
		// time is a safe hard upper bound; recovery from a canonical record may
		// replace it with an earlier persisted deadline, but never a later one.
		h.scheduleCancelBackstopEviction(sessionID)
		h.supersessionRecoveryMu.Lock()
		if _, pending := h.supersessionRecoveryPending[sessionID]; pending {
			h.supersessionRecoveryMu.Unlock()
			continue
		}
		h.supersessionRecoveryPending[sessionID] = struct{}{}
		select {
		case h.supersessionRecoveryQueue <- sessionID:
			h.supersessionRecoveryMu.Unlock()
		case <-h.done:
			delete(h.supersessionRecoveryPending, sessionID)
			h.supersessionRecoveryMu.Unlock()
			return
		default:
			delete(h.supersessionRecoveryPending, sessionID)
			h.supersessionRecoveryMu.Unlock()
			dropped++
		}
	}
	if dropped > 0 {
		slog.Warn("supersession recovery queue full; periodic session sweep will retry", "dropped", dropped)
	}
}

func (h *Handler) recoverSupersededSession(lifecycleCtx context.Context, sessionID string) {
	ctx, cancel := context.WithTimeout(lifecycleCtx, 3*time.Second)
	state, found, err := h.store.GetSession(ctx, sessionID)
	if err != nil || !found || state == nil || state.Status != sessionStatusCancelled {
		cancel()
		return
	}
	h.forgetSessionFrameRate(sessionID)
	// Supersession is already durable, so retain its original absolute cancel
	// hard-cap across process restarts and periodic relay retries. Giving every
	// retry a fresh time.Now()+cap window would keep SSE state alive forever.
	backstopDeadline, hasBackstopDeadline := h.cancelEvictionDeadline(state)
	if hasBackstopDeadline {
		h.enqueueCancelDeadline(sessionID, backstopDeadline, false)
	}
	frame := buildSessionCancelFrame(state, state.RequesterUID, state.RequesterEmail, "superseded")
	err = h.sendToAgentForSession(ctx, sessionID, frame)
	cancel()
	if err == nil {
		return
	}
	code := relayFailureCode(err)
	if code == relayCodeAgentNotConnected || code == relayCodeSessionNotFound {
		// No device confirmation can arrive, so reclaim the retained record after
		// the normal grace, but never later than the persisted hard cap.
		cleanupDeadline := time.Now().Add(h.cancelGrace())
		if hasBackstopDeadline && backstopDeadline.Before(cleanupDeadline) {
			cleanupDeadline = backstopDeadline
		}
		h.enqueueCancelDeadline(sessionID, cleanupDeadline, true)
		return
	}
	slog.Warn("superseded session cancel delivery unconfirmed", "session", sessionID, "err", err)
}

// buildSessionCancelFrame is the plaintext `session.cancel` frame the gateway
// originates for the device (cancel frames are deliberately unencrypted so
// the gateway itself can send them, e.g. after a beacon-style cancel or
// when refusing a handshake ACK on a cancelled record).
func buildSessionCancelFrame(state *sessionState, requesterUID, requesterEmail, reason string) map[string]any {
	frame := map[string]any{
		"type":         "session.cancel",
		"session_id":   state.SessionID,
		"handshake_id": state.HandshakeID,
		"received_at":  time.Now().UTC().Format(time.RFC3339),
	}
	if uid := strings.TrimSpace(requesterUID); uid != "" {
		frame["requester_uid"] = uid
		frame["requester_email"] = strings.TrimSpace(requesterEmail)
	}
	if state.ConversationID != "" {
		frame["conversation_id"] = state.ConversationID
	}
	if reason != "" {
		frame["reason"] = reason
	}
	return frame
}

// normalizeMessageKind validates the optional `message_kind` hint. Returns the
// effective kind and ok=false when the value is present but not recognized.
func normalizeMessageKind(raw string) (string, bool) {
	kind := strings.ToLower(strings.TrimSpace(raw))
	switch kind {
	case "":
		return messageKindPrompt, true
	case messageKindPrompt, messageKindControl, messageKindAttachment:
		return kind, true
	default:
		return "", false
	}
}

//go:embed scripts/session_frame_rate.lua
var sessionFrameRateLuaScript string

var sessionFrameRateScript = redis.NewScript(sessionFrameRateLuaScript)

const (
	sessionFrameRateKeyPrefix = "gateway:ratelimit:session:"
	sessionFrameRateWindow    = time.Second

	// localFrameLimiterMaxEntries bounds the node-local limiter map. Entries
	// are evicted least-recently-used once the bound is reached, whatever
	// their age, so the map can never grow past it.
	localFrameLimiterMaxEntries = 20000
)

// frameRateMemberCounter feeds the fallback member id for callers that have
// no request-scoped identity (nothing on the request path today).
var frameRateMemberCounter uint64

// frameRateMember derives the Redis sliding-window member for one request
// from its idempotency identity, so the Lua call is idempotent under client
// retry (review hardening round 3): a go-redis retry of a timed-out EVALSHA
// (or a client re-POST of the same idempotency key inside the window) is
// recognised by the script as already admitted instead of counted again.
// The idempotency key is hashed so it never lands in Redis in the clear.
func frameRateMember(sessionID, requesterUID, idempotencyKey string) string {
	if strings.TrimSpace(idempotencyKey) == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(sessionID + "\x00" + requesterUID + "\x00" + idempotencyKey))
	return hex.EncodeToString(sum[:16])
}

// allowSessionFrame admits or refuses one frame of `class` for the session
// against `limit` frames per second. A limit <= 0 disables the check.
// `member` identifies the request (see frameRateMember); an empty member
// gets a process-unique id and is therefore NOT retry-safe.
//
// With Redis configured the window is a cross-node sliding window kept in
// Redis (Lua, server clock), so every node enforces the same budget. On a
// Redis error the node-local window is used instead: the limiter degrades
// to approximately limit×nodes rather than failing the request, because a
// rate limit — unlike usage accounting — has no correctness stake in a
// shared counter. The local window is a plain counter and cannot recognise
// a retry; that only matters while Redis is down.
func (h *Handler) allowSessionFrame(ctx context.Context, sessionID, class string, limit int, now time.Time, member string) bool {
	if limit <= 0 {
		return true
	}
	if member == "" {
		member = h.nodeID + ":" + strconv.FormatUint(atomic.AddUint64(&frameRateMemberCounter, 1), 10)
	}
	if h.rateLimitRedis != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		key := sessionFrameRateKeyPrefix + sessionID + ":" + class
		res, err := sessionFrameRateScript.Run(callCtx, h.rateLimitRedis, []string{key},
			strconv.Itoa(limit), strconv.FormatInt(sessionFrameRateWindow.Milliseconds(), 10), member).Int64()
		if err == nil {
			return res == 1
		}
		slog.Warn("redis frame rate limiter failed; using node-local window", "session", sessionID, "class", class, "err", err)
	}
	return h.frameRate.allow(sessionID+"|"+class, limit, now)
}

// localFrameLimiter is the node-local per-(session, class) one-second fixed
// window counter: the memory-backend limiter and the degraded fallback when
// the Redis limiter is unreachable.
//
// Review hardening round 3: one mutex guards the map, the LRU list and every
// counter (the previous layout read each window's lastSeen under the map
// lock while it was written under a per-window lock, and only swept entries
// older than a minute, so a burst of fresh sessions grew the map without
// bound). The map is capped at max entries with least-recently-used
// eviction, so memory is bounded regardless of traffic pattern; an evicted
// entry that comes back starts a fresh window, which can only under-count
// for the remainder of that second (degraded mode already tolerates that).
type localFrameLimiter struct {
	mu      sync.Mutex
	max     int
	entries map[string]*list.Element
	order   *list.List // front = most recently used
}

type localFrameWindow struct {
	key         string
	windowStart int64 // unix seconds
	count       int
}

func newLocalFrameLimiter(max int) *localFrameLimiter {
	if max <= 0 {
		max = localFrameLimiterMaxEntries
	}
	return &localFrameLimiter{max: max, entries: make(map[string]*list.Element), order: list.New()}
}

// allow admits one frame for key against limit per second.
func (l *localFrameLimiter) allow(key string, limit int, now time.Time) bool {
	if limit <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	el, ok := l.entries[key]
	if ok {
		l.order.MoveToFront(el)
	} else {
		for l.order.Len() >= l.max {
			oldest := l.order.Back()
			if oldest == nil {
				break
			}
			l.order.Remove(oldest)
			delete(l.entries, oldest.Value.(*localFrameWindow).key)
		}
		el = l.order.PushFront(&localFrameWindow{key: key})
		l.entries[key] = el
	}
	w := el.Value.(*localFrameWindow)
	sec := now.Unix()
	if w.windowStart != sec {
		w.windowStart = sec
		w.count = 0
	}
	if w.count >= limit {
		return false
	}
	w.count++
	return true
}

// forget drops the window for key (no-op when absent).
func (l *localFrameLimiter) forget(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if el, ok := l.entries[key]; ok {
		l.order.Remove(el)
		delete(l.entries, key)
	}
}

// len reports the number of tracked windows.
func (l *localFrameLimiter) len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

// forgetSessionFrameRate drops the per-session limiter state (called when a
// session is cancelled or deleted). Redis windows expire on their own.
func (h *Handler) forgetSessionFrameRate(sessionID string) {
	for _, class := range []string{frameClassAll, frameClassAttachment} {
		h.frameRate.forget(sessionID + "|" + class)
	}
}

// evictSessionSubscribers disconnects every local SSE subscriber for the
// session (used after the cancel grace period).
func (h *Handler) evictSessionSubscribers(sessionID string) {
	h.mu.RLock()
	subs := h.subs[sessionID]
	snapshot := make([]*sseSubscriber, 0, len(subs))
	for sub := range subs {
		snapshot = append(snapshot, sub)
	}
	h.mu.RUnlock()
	for _, sub := range snapshot {
		h.evictSubscriber(sessionID, sub)
	}
}

// scheduleCancelledSessionCleanup deletes the session record and its events
// after cancelGrace(), but only if the record is still in `cancelled`
// status at that time. Idempotent: multiple schedules for the same session
// converge on the same deletion.
func (h *Handler) scheduleCancelledSessionCleanup(sessionID string) {
	h.scheduleCancelledSessionCleanupAfter(sessionID, h.cancelGrace())
}

// scheduleCancelledSessionCleanupAfter is scheduleCancelledSessionCleanup
// with an explicit delay (clamped at zero): the confirmation path uses the
// remaining time to the eviction deadline. The hard cap bounds only an
// unconfirmed cancel; a pre-cap confirmation receives one full grace window.
func (h *Handler) scheduleCancelledSessionCleanupAfter(sessionID string, delay time.Duration) {
	if delay < 0 {
		delay = 0
	}
	h.enqueueCancelDeadline(sessionID, time.Now().Add(delay), true)
}

// scheduleCancelBackstopEviction evicts a cancelled session's SSE subscribers
// once the hard cap elapses IF the device never confirmed (review hardening
// round 4, P1 #5). When the device does confirm, scheduleCancelledSessionCleanup
// (confirmation + grace) evicts and deletes instead, so this backstop is a
// no-op in that case. The record itself is left to the idle sweep when the
// device never confirms; only the streams are freed here.
func (h *Handler) scheduleCancelBackstopEviction(sessionID string) {
	h.enqueueCancelDeadline(sessionID, time.Now().Add(h.cancelConfirmCap()), false)
}

// requesterFieldsForFrame returns the plaintext requester identity fields the
// gateway stamps on frames it originates for a session (handshake request).
// Empty values are emitted as nil to mirror the session.message stamping.
func requesterFieldsForFrame(uid, email, displayName string) map[string]any {
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return nil
	}
	var emailValue any
	if e := strings.TrimSpace(email); e != "" {
		emailValue = e
	}
	var nameValue any
	if n := strings.TrimSpace(displayName); n != "" {
		nameValue = n
	}
	return map[string]any{
		"requester_uid":          uid,
		"requester_email":        emailValue,
		"requester_display_name": nameValue,
		"requester": map[string]any{
			"uid":          uid,
			"email":        emailValue,
			"display_name": nameValue,
		},
	}
}
