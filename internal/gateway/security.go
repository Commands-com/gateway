package gateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"oss-commands-gateway/internal/config"
)

const (
	defaultIdempotencyTTL = 5 * time.Minute
	// JavaScript clients derive deterministic AES-GCM nonces from Number seqs.
	// Values above MAX_SAFE_INTEGER cannot be represented exactly and could map
	// distinct wire integers onto one nonce. Reject them at the gateway before
	// billing or relay; this helper also protects transport t_seq.
	maxSafeJavaScriptInteger int64 = 9007199254740991
	// defaultRetainedGuardTTL is the fallback retained-guard window when the
	// config leaves RetainedGuardTTLSeconds unset (hand-built test configs).
	defaultRetainedGuardTTL = 24 * time.Hour
)

var encryptedSessionFrameTypes = map[string]bool{
	"session.progress": true,
	"session.result":   true,
	"session.error":    true,
	"session.message":  true,
	// Spec 57: device → client control frames (history, conversation.state,
	// context, compact.result, attachment.ack) are encrypted and seq-numbered
	// exactly like session.result, so the relay hop enforces them the same way.
	"session.control": true,
}

// isPlaintextHandshakeNotEstablishedFrame recognizes the one lifecycle error
// that cannot be encrypted: the device no longer has the session keys, while
// the gateway still has the current session/handshake binding. Keep this shape
// deliberately closed so `session.error` cannot become a general plaintext
// bypass when REQUIRE_ENCRYPTED_FRAMES is enabled.
func isPlaintextHandshakeNotEstablishedFrame(frame map[string]any) bool {
	if firstStringMap(frame, "type") != "session.error" ||
		firstStringMap(frame, "error") != "handshake_not_established" {
		return false
	}
	rehandshake, ok := frame["rehandshake"].(bool)
	if !ok || !rehandshake {
		return false
	}
	if _, err := validateMessageID(firstStringMap(frame, "message_id")); err != nil {
		return false
	}

	allowed := map[string]bool{
		"type":            true,
		"session_id":      true,
		"handshake_id":    true,
		"message_id":      true,
		"conversation_id": true, // gateway-stamped from the bound session
		"error":           true,
		"rehandshake":     true,
	}
	for key := range frame {
		if !allowed[key] {
			return false
		}
	}
	return true
}

func validateEncryptedEnvelope(frame map[string]any) string {
	encrypted, _ := frame["encrypted"].(bool)
	if !encrypted {
		return "missing_encrypted_flag"
	}
	if firstStringMap(frame, "ciphertext") == "" {
		return "missing_ciphertext"
	}
	if firstStringMap(frame, "nonce") == "" {
		return "missing_nonce"
	}
	if firstStringMap(frame, "tag") == "" {
		return "missing_tag"
	}
	if _, ok := frame["seq"]; !ok {
		return "missing_seq"
	}
	seq, ok := extractPositiveInt(frame, "seq")
	if !ok || seq < 1 {
		return "invalid_seq"
	}
	return ""
}

func extractPositiveInt(frame map[string]any, key string) (int, bool) {
	raw, ok := frame[key]
	if !ok {
		return 0, false
	}
	switch v := raw.(type) {
	case float64:
		if v > float64(maxSafeJavaScriptInteger) {
			return 0, false
		}
		i := int(v)
		return i, v == float64(i) && i > 0
	case int:
		if v <= 0 || int64(v) > maxSafeJavaScriptInteger {
			return 0, false
		}
		return v, true
	case int64:
		if v > maxSafeJavaScriptInteger {
			return 0, false
		}
		i := int(v)
		return i, int64(i) == v && i > 0
	case json.Number:
		i64, err := v.Int64()
		if err != nil || i64 > maxSafeJavaScriptInteger {
			return 0, false
		}
		i := int(i64)
		return i, int64(i) == i64 && i > 0
	default:
		return 0, false
	}
}

func idempotencyCompoundKey(sessionID, requesterUID, idempotencyKey string) string {
	// Length prefixes make the tuple injective even when a legacy session id,
	// requester uid, or accepted idempotency key contains ':'. Plain delimiter
	// concatenation could make distinct callers share one retained guard.
	return fmt.Sprintf("%d:%s%d:%s%d:%s", len(sessionID), sessionID, len(requesterUID), requesterUID, len(idempotencyKey), idempotencyKey)
}

func (h *Handler) checkAndReserveIdempotencyKey(ctx context.Context, sessionID, requesterUID, idempotencyKey string) (bool, error) {
	ttl := effectiveIdempotencyTTL(h.cfg)
	return h.store.CheckAndReserveIdempotencyKey(ctx, idempotencyCompoundKey(sessionID, requesterUID, idempotencyKey), ttl)
}

func (h *Handler) releaseIdempotencyKey(ctx context.Context, sessionID, requesterUID, idempotencyKey, expectedAttempt string) error {
	released, err := h.store.ReleaseIdempotencyKey(ctx, idempotencyCompoundKey(sessionID, requesterUID, idempotencyKey), expectedAttempt)
	if err == nil && !released {
		return fmt.Errorf("idempotency attempt no longer owns key")
	}
	return err
}

// retainedGuardTTL is the durability of a poisoned (session, seq) marker and
// a retained idempotency key when a usage charge may stand but the relay did
// not complete (review hardening round 4, P1 #4). It never falls below the
// idempotency window.
func (h *Handler) retainedGuardTTL() time.Duration {
	ttl := defaultRetainedGuardTTL
	if h.cfg != nil && h.cfg.RetainedGuardTTLSeconds > 0 {
		ttl = time.Duration(h.cfg.RetainedGuardTTLSeconds) * time.Second
	}
	minimumTTL := effectiveIdempotencyTTL(h.cfg)
	if ttl < minimumTTL {
		// Hand-built configs can bypass Validate. Keep the poisoned guard at
		// least as durable as the active idempotency reservation, whose TTL is
		// derived from this same effective horizon.
		ttl = minimumTTL
	}
	return ttl
}

// poisonIdempotencyKey extends the request's idempotency key TTL to the
// retained-guard window so a same-key retry stays refused past the short
// idempotency window (review hardening round 4, P1 #4).
func (h *Handler) poisonIdempotencyKey(ctx context.Context, sessionID, requesterUID, idempotencyKey, expectedAttempt string) error {
	compound := idempotencyCompoundKey(sessionID, requesterUID, idempotencyKey)
	var retained bool
	var err error
	if scoped, ok := h.store.(ScopedIdempotencyStore); ok {
		retained, err = scoped.PoisonIdempotencyKeyScoped(ctx, compound, expectedAttempt, sessionID, requesterUID, h.retainedGuardTTL())
	} else {
		retained, err = h.store.PoisonIdempotencyKey(ctx, compound, expectedAttempt, h.retainedGuardTTL())
	}
	if err == nil && !retained {
		return fmt.Errorf("idempotency attempt no longer owns key")
	}
	return err
}

// reserveIdempotencyAttempt reserves the request's idempotency key with a
// fresh per-attempt nonce (review hardening round 5, P1 #4). The nonce is
// recorded as the key's value for as long as the key is held (including a
// retained/poisoned guard), and every usage reservation token of the request
// is derived from it: a later reservation under the same key — only possible
// after the key was released by a clean refund — gets a new nonce and can
// never read the earlier attempt's CHARGED outcome back.
func (h *Handler) reserveIdempotencyAttempt(ctx context.Context, sessionID, requesterUID, idempotencyKey string) (reserved bool, attempt string, err error) {
	ttl := effectiveIdempotencyTTL(h.cfg)
	nonce := h.newAttemptNonce()
	compound := idempotencyCompoundKey(sessionID, requesterUID, idempotencyKey)
	if scoped, ok := h.store.(ScopedIdempotencyStore); ok {
		return scoped.ReserveIdempotencyAttemptScoped(ctx, compound, nonce, sessionID, requesterUID, ttl)
	}
	return h.store.ReserveIdempotencyAttempt(ctx, compound, nonce, ttl)
}

func effectiveIdempotencyTTL(cfg *config.Config) time.Duration {
	ttl := defaultIdempotencyTTL
	if cfg != nil && cfg.IdempotencyTTLSeconds > 0 {
		ttl = time.Duration(cfg.IdempotencyTTLSeconds) * time.Second
	}
	minimumTTL := time.Duration(config.MinimumIdempotencyTTLSeconds) * time.Second
	if ttl < minimumTTL {
		// Defense in depth for hand-built configs that bypass Validate. The
		// durable guard must never expire while its first relay is unresolved.
		ttl = minimumTTL
	}
	return ttl
}

// newAttemptNonce mints a per-reservation-attempt nonce (tests inject a
// fixed one through Handler.attemptNonce).
func (h *Handler) newAttemptNonce() string {
	if h != nil && h.attemptNonce != nil {
		if n := strings.TrimSpace(h.attemptNonce()); n != "" {
			return n
		}
	}
	return randomAttemptNonce()
}

// randomAttemptNonce returns 128 bits of randomness as hex; on an entropy
// failure it falls back to a nanosecond timestamp so a token is still unique
// per attempt within a process.
func randomAttemptNonce() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(buf[:])
}

// reservationTokenBase derives the durable reservation-token base for a
// message POST from its idempotency identity AND the per-attempt nonce
// (review hardening round 4, P1 #3; round 5, P1 #4). The message and byte
// meters suffix it so their outcomes are recorded under distinct keys.
func reservationTokenBase(sessionID, requesterUID, idempotencyKey, attempt string) string {
	return idempotencyCompoundKey(sessionID, requesterUID, idempotencyKey) + ":" + attempt
}

func (h *Handler) validateAndAdvanceTransportFrame(deviceID string, connState *agentConn, frame map[string]any) string {
	return h.validateAndAdvanceTransportFrameAt(deviceID, connState, frame, time.Now())
}

func (h *Handler) validateAndAdvanceTransportFrameAt(deviceID string, connState *agentConn, frame map[string]any, receivedAt time.Time) string {
	if h.transportTokenIssuer == nil {
		return ""
	}
	transportToken := strings.TrimSpace(firstStringMap(frame, "transport_token"))
	if transportToken == "" {
		return "missing_transport_token"
	}
	if err := h.transportTokenIssuer.VerifyTokenAt(transportToken, deviceID, connState.connID, receivedAt); err != nil {
		return err.Error()
	}

	tSeq, ok := extractPositiveInt(frame, "t_seq")
	if !ok || tSeq < 1 {
		return "invalid_t_seq"
	}
	if tSeq <= connState.lastTransportSeq {
		return "transport_replay_detected"
	}
	connState.lastTransportSeq = tSeq
	return ""
}
