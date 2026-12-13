package gateway

import (
	"container/heap"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
)

const (
	usageEntitlementCacheTTL    = 5 * time.Minute
	usageEntitlementRedisPrefix = "gateway:entitlement:user:"
	usageDailyKeyTTL            = 48 * time.Hour
	usageDedupeKeyTTL           = 7 * 24 * time.Hour
	usageUpdatedAtKeyTTL        = 45 * 24 * time.Hour
	usageRedisKeyPrefix         = "gateway:usage:user:"
	usageRedisKeySeparator      = ":"
	// usageResKeyPrefix namespaces the durable, readable reservation tokens
	// (review hardening round 4, P1 #3). The Lua reserve scripts write the
	// outcome here BEFORE returning so an ambiguous (lost reply) round trip
	// can be resolved by reading the recorded outcome back.
	usageResKeyPrefix = "gateway:usage:res:"
	// Exact refund outcomes are durable tombstones keyed by the immutable
	// reservation bundle. Token absence alone is not a commit proof because
	// reservation tokens can expire or be evicted independently.
	usageRefundOutcomeKeyPrefix = "gateway:usage:refund:"
	// usageResReadAttempts / usageResReadBackoff bound the read-back of a
	// reservation token after an ambiguous reserve reply. A handful of short
	// retries covers a transient blip; if the token is still unreadable the
	// caller fails closed (no relay) with the guard kept.
	usageResReadAttempts = 4
	usageResReadBackoff  = 25 * time.Millisecond
	// Memory+Dynamo refunds have no Redis outbox. The correction itself is one
	// atomic DynamoDB update, and transient failures are retried synchronously
	// on a detached context before the reservation is left standing.
	usageRefundWriteAttempts = 5
	usageRefundWriteBackoff  = 50 * time.Millisecond
	// usageRecoveryTimeout bounds detached usage recovery work. Reservation
	// outcome read-back and corrective refunds must outlive the HTTP request
	// that initiated them: a client disconnect or request deadline can race a
	// Redis reply after the script already committed. Reusing that cancelled
	// request context would make the durable outcome token unreadable and
	// would prevent a provably-safe refund from running.
	usageRecoveryTimeout = 5 * time.Second
	// The process-local backend fails closed rather than evicting live quota
	// state once these caps are reached. Entries expire lazily after the UTC
	// charge day plus the longest refund/idempotency recovery horizon.
	usageMemoryDefaultMaxUsers        = 100_000
	usageMemoryDefaultMaxDailyEntries = 200_000
	usageMemoryDefaultMaxRefunds      = 200_000
)

type usageCounter struct {
	Day           string // Latest UTC charge day, used only for retention.
	TotalMessages int64
	UpdatedAt     time.Time
	// Version is the memory-backend counterpart of the Redis script
	// version (server time in microseconds): strictly increasing per
	// mutation, used as the compare-and-set guard on DynamoDB snapshots.
	Version int64
}

// The message and byte reservations for one request can straddle midnight.
// Keep both meters on the pinned UTC day, independent of the latest request.
type usageDailyCounter struct {
	Count               int64
	AttachmentBytes     int64
	MessagesInitialized bool
	RetainUntil         time.Time
}

type gatewaySubscriptionRecord struct {
	UserID    string `dynamodbav:"userId"`
	Tier      string `dynamodbav:"tier"`
	Status    string `dynamodbav:"status"`
	UpdatedAt int64  `dynamodbav:"updatedAt"`
}

type gatewayUsageRecord struct {
	UserID             string           `dynamodbav:"userId"`
	UsageCount         int64            `dynamodbav:"usageCount"`
	UsageVersion       int64            `dynamodbav:"usageVersion"`
	DailyUsage         map[string]int64 `dynamodbav:"dailyUsage"`
	DailyUsageVersions map[string]int64 `dynamodbav:"dailyUsageVersions"`
	UpdatedAt          string           `dynamodbav:"updatedAt"`
}

type gatewayEntitlement struct {
	Tier               string `json:"tier"`
	SubscriptionStatus string `json:"subscription_status"`
	DailyMessageLimit  int64  `json:"daily_message_limit"`
	IsSuperAdmin       bool   `json:"is_super_admin"`
	Source             string `json:"source"`
}

type usageSnapshot struct {
	Day           string
	MessagesToday int64
	TotalMessages int64
	UpdatedAt     string
}

type usageService struct {
	cfg          *config.Config
	redisClient  *redis.Client
	dynamoClient *dynamodb.Client
	usageScript  *messageUsageScript
	// refundScript reverses a reserved message charge after a relay that
	// failed outright; attachmentScript reserves/refunds payload bytes.
	// Both are atomic check-and-update steps on the Redis side.
	refundScript     *redis.Script
	attachmentScript *redis.Script
	// reserveClient runs the reserve/refund scripts. It is derived from
	// redisClient with client-side retries DISABLED: go-redis retries a
	// command whose reply timed out or whose connection dropped (EOF), which
	// for an INCR-style script means a second, invisible charge. A
	// reservation is sent exactly once; an ambiguous outcome is reported to
	// the caller as such (see usageBackendError) instead of being retried.
	reserveClient *redis.Client
	// now is the clock used for day bucketing; tests override it to drive a
	// reservation across the midnight boundary.
	now func() time.Time

	mu          sync.RWMutex
	usageByUser map[string]usageCounter
	// Daily entries survive until the last possible in-flight refund.
	dailyByUserDay map[string]usageDailyCounter
	// memoryRefundOutcomes makes an exact reservation receipt idempotent on
	// the process-local backend too. Entries live for the same recovery
	// horizon as Redis refund tombstones and are never evicted while live.
	memoryRefundOutcomes map[string]time.Time
	// These are service-local (rather than package globals) so tests can use
	// small deterministic caps without racing other services.
	memoryMaxUsers        int
	memoryMaxDailyEntries int
	memoryMaxRefunds      int
	memoryExpiries        usageExpiryHeap

	// snapshots is the bounded retry queue for forced DynamoDB snapshots
	// (review hardening round 5, P2 #6); nil until the first forced snapshot
	// or the startup sweep needs it.
	snapshots *usageSnapshotQueue
}

// ErrUsageUnavailable is returned (wrapped in a *usageBackendError) when the
// usage backend could not confirm a reservation or refund. In a Redis
// deployment the request path FAILS CLOSED on it (503 usage_unavailable):
// there is no fall back to node-local accounting, because a node-local
// counter cannot enforce a shared daily limit and would diverge from the
// shared counters once Redis is back.
var ErrUsageUnavailable = errors.New("usage_unavailable")

// errUsageLimitExceeded is returned by tryConsume* when the reservation
// would exceed the configured limit. Nothing was charged.
var errUsageLimitExceeded = errors.New("usage_limit_exceeded")

// usageBackendError describes a failed backend round-trip. Ambiguous is true
// when the command MAY have executed (reply timeout, context deadline,
// connection dropped after the send, unparseable reply): the caller must
// treat the reservation as consumed — never retry the increment and never
// refund it. A definite error (dial failure, closed client, an error reply
// from the server) means nothing was applied.
type usageBackendError struct {
	Op        string
	Ambiguous bool
	Err       error
}

func (e *usageBackendError) Error() string {
	kind := "definite"
	if e.Ambiguous {
		kind = "ambiguous"
	}
	return fmt.Sprintf("usage_unavailable: %s (%s): %v", e.Op, kind, e.Err)
}

func (e *usageBackendError) Unwrap() error { return e.Err }

// Is lets callers match errors.Is(err, ErrUsageUnavailable).
func (e *usageBackendError) Is(target error) bool { return target == ErrUsageUnavailable }

// isAmbiguousUsageError reports whether err leaves the caller unsure if the
// backend applied a reservation.
func isAmbiguousUsageError(err error) bool {
	var be *usageBackendError
	return errors.As(err, &be) && be.Ambiguous
}

// classifyRedisError decides whether a failed Redis call may have executed.
// Everything is ambiguous unless we can prove the command never reached the
// server: a dial failure or a closed client (nothing was sent).
//
// An explicit error reply from the server is AMBIGUOUS (review hardening
// round 5, P1 #7): Redis does not roll back the commands a failing script
// already executed, so a script that raised (WRONGTYPE, OOM, a Lua error,
// ...) after its first INCR has mutated state. The reserve scripts write the
// outcome token last, so the caller resolves such an error by reading the
// token back — present means every write landed, absent means fail closed.
func classifyRedisError(err error) (ambiguous bool) {
	if err == nil {
		return false
	}
	if errors.Is(err, redis.ErrClosed) {
		return false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return false
	}
	var redisErr redis.Error
	if errors.As(err, &redisErr) {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	return true
}

// usageReservation is the receipt for a successful tryConsume* call. It
// pins the day the charge landed on so a refund after midnight credits the
// day that was charged, never the new day. A zero reservation is a no-op
// for refund.
type usageReservation struct {
	UserID string
	Day    string
	Delta  int64
	// Ambiguous marks a reservation whose Redis round trip failed AFTER the
	// command was sent (review hardening round 3): the charge may or may
	// not have landed. The caller treats it as CONSUMED and proceeds; the
	// receipt is never refunded (a refund of a charge that did not land
	// would credit the owner for nothing — over-charge is the accepted
	// direction) and is logged for reconciliation.
	Ambiguous bool
	// Token is the per-attempt reservation token the outcome was recorded
	// under (review hardening round 5, P1 #4). A refund deletes it so a
	// later attempt can never read this charge's CHARGED outcome back.
	Token string
	// Process-local receipts must stop authorizing refunds once their
	// outcome could have expired. Redis checks its reservation key instead.
	memoryExpiresAt time.Time
}

func (r *usageReservation) empty() bool {
	return r == nil || r.Delta <= 0 || !isKnownUID(r.UserID) || r.Day == ""
}

// errRefundSkippedAmbiguous is returned by the refund functions for an
// ambiguous receipt: nothing was sent to the backend, the charge may stand,
// and the caller must keep its idempotency guard.
var errRefundSkippedAmbiguous = errors.New("usage_refund_skipped_ambiguous_reservation")

// usageVersionMemory returns a strictly increasing version for the memory
// backend: wall-clock microseconds, bumped past the previous value on a
// clock step or same-microsecond mutation. Caller holds s.mu.
func usageVersionMemory(previous int64, now time.Time) int64 {
	v := now.UnixMicro()
	if v <= previous {
		v = previous + 1
	}
	return v
}

// Close stops the snapshot retry worker, then releases both usage-owned Redis
// pools. The caller's base Redis client is never closed.
func (s *usageService) Close() {
	if s == nil {
		return
	}
	if s.snapshots != nil {
		s.snapshots.stop()
	}
	if s.reserveClient != nil {
		_ = s.reserveClient.Close()
	}
	if s.redisClient != nil {
		_ = s.redisClient.Close()
	}
}

//go:embed scripts/update_message_usage.lua
var updateMessageUsageLuaScript string

//go:embed scripts/refund_message_usage.lua
var refundMessageUsageLuaScript string

//go:embed scripts/adjust_attachment_bytes.lua
var adjustAttachmentBytesLuaScript string

type messageUsageScript struct {
	script *redis.Script
}

// Result codes returned in the first slot of update_message_usage.lua.
const (
	usageScriptCodeBootstrapRequired = -2
	usageScriptCodeLimited           = -1
	usageScriptCodeSkipped           = 0
	usageScriptCodeCharged           = 1
)

// messageUsageBootstrap is a consistently-read durable floor supplied to the
// Redis script when its counters (or its day-specific initialization marker)
// are missing. Ready distinguishes a confirmed missing DynamoDB item (a safe
// zero floor) from a DynamoDB read that has not completed.
type messageUsageBootstrap struct {
	Ready   bool
	Daily   int64
	Total   int64
	Version int64
}

func newUsageService(cfg *config.Config, redisClient *redis.Client, dynamoClient *dynamodb.Client) *usageService {
	usageRedisClient := newContextBoundRedisClient(redisClient)
	svc := &usageService{
		cfg:                   cfg,
		redisClient:           usageRedisClient,
		dynamoClient:          dynamoClient,
		usageByUser:           make(map[string]usageCounter),
		dailyByUserDay:        make(map[string]usageDailyCounter),
		memoryRefundOutcomes:  make(map[string]time.Time),
		memoryMaxUsers:        usageMemoryDefaultMaxUsers,
		memoryMaxDailyEntries: usageMemoryDefaultMaxDailyEntries,
		memoryMaxRefunds:      usageMemoryDefaultMaxRefunds,
		now:                   time.Now,
	}
	if usageRedisClient != nil {
		svc.usageScript = newMessageUsageScript()
		svc.refundScript = redis.NewScript(refundMessageUsageLuaScript)
		svc.attachmentScript = redis.NewScript(adjustAttachmentBytesLuaScript)
		svc.reserveClient = newNonRetryingRedisClient(usageRedisClient)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := svc.usageScript.LoadScript(ctx, usageRedisClient); err != nil {
			// Only the SHA preload failed; Script.Run falls back to EVAL.
			slog.Warn("usage lua script preload failed", "err", err)
		}
	}
	if dynamoClient != nil && svc.usageDynamoTableName() != "" {
		// Forced-snapshot retry queue + (Redis only) pending-intent sweep,
		// drained once at startup and then periodically (round 5, P2 #6).
		svc.snapshots = newUsageSnapshotQueue(svc)
		svc.snapshots.start()
	}
	return svc
}

// newContextBoundRedisClient derives an owned client that shares base's
// connection settings and always honors command contexts. A caller-supplied
// go-redis client may have ContextTimeoutEnabled disabled (the upstream
// default), which turns explicit gateway deadlines into background contexts.
func newContextBoundRedisClient(base *redis.Client) *redis.Client {
	if base == nil {
		return nil
	}
	opts := *base.Options()
	// go-redis normalizes an explicitly disabled MaxRetries (-1) to zero on
	// the live client's Options. Feeding that normalized zero back through
	// NewClient would restore the library default retry count. Preserve the
	// caller's no-retry behavior when deriving the context-bound client.
	if opts.MaxRetries == 0 {
		opts.MaxRetries = -1
	}
	opts.ContextTimeoutEnabled = true
	return redis.NewClient(&opts)
}

// newNonRetryingRedisClient additionally disables automatic command retries.
// These clients execute bounded, ambiguity-sensitive scripts and must neither
// replay a possibly committed mutation nor ignore caller cancellation.
func newNonRetryingRedisClient(base *redis.Client) *redis.Client {
	if base == nil {
		return nil
	}
	opts := *base.Options()
	opts.MaxRetries = -1
	opts.ContextTimeoutEnabled = true
	return redis.NewClient(&opts)
}

func (s *usageService) clock() time.Time {
	if s == nil || s.now == nil {
		return time.Now().UTC()
	}
	return s.now().UTC()
}

func usageDay(now time.Time) string {
	return now.UTC().Format("2006-01-02")
}

func usageMemoryDayKey(userID, day string) string {
	return userID + "\x00" + day
}

func (s *usageService) memoryUsageRecoveryHorizon() time.Duration {
	horizon := usageRecoveryTimeout
	if ttl := time.Duration(s.reservationTokenTTLSeconds()) * time.Second; ttl > horizon {
		horizon = ttl
	}
	return horizon
}

func usageDayEnd(day string) (time.Time, bool) {
	start, err := time.Parse("2006-01-02", strings.TrimSpace(day))
	if err != nil {
		return time.Time{}, false
	}
	return start.UTC().Add(24 * time.Hour), true
}

// memoryUsageRetainUntil keeps a charged day's exact counter through the
// later of the day boundary and the last mutation, plus the maximum interval
// in which an idempotent request/refund may still need that charged day.
func (s *usageService) memoryUsageRetainUntil(day string, touchedAt time.Time) time.Time {
	base := touchedAt.UTC()
	if end, ok := usageDayEnd(day); ok && end.After(base) {
		base = end
	}
	return base.Add(s.memoryUsageRecoveryHorizon())
}

// Keep one expiry per live key. A sweep throttled by a fixed interval can
// reject valid reservations at capacity, while scanning every map on each
// rejected request makes sustained pressure expensive. Hot counters can be
// extended in place: only reconsider their deadlines when first due.
type usageExpiryKind uint8

const (
	expireUsageOwner usageExpiryKind = iota
	expireUsageDay
	expireUsageRefund
)

type usageExpiry struct {
	kind usageExpiryKind
	key  string
	at   time.Time
}

type usageExpiryHeap []usageExpiry

func (h usageExpiryHeap) Len() int           { return len(h) }
func (h usageExpiryHeap) Less(i, j int) bool { return h[i].at.Before(h[j].at) }
func (h usageExpiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *usageExpiryHeap) Push(x any)        { *h = append(*h, x.(usageExpiry)) }
func (h *usageExpiryHeap) Pop() any {
	n := len(*h) - 1
	item := (*h)[n]
	(*h)[n] = usageExpiry{}
	*h = (*h)[:n]
	return item
}

// Caller holds s.mu for writing. Never evict a live counter to make room.
func (s *usageService) pruneMemoryUsageLocked(now time.Time) {
	for len(s.memoryExpiries) > 0 && !s.memoryExpiries[0].at.After(now) {
		entry := heap.Pop(&s.memoryExpiries).(usageExpiry)
		switch entry.kind {
		case expireUsageOwner:
			owner := s.usageByUser[entry.key]
			entry.at = s.memoryUsageRetainUntil(owner.Day, owner.UpdatedAt)
			if !entry.at.After(now) {
				delete(s.usageByUser, entry.key)
				continue
			}
		case expireUsageDay:
			entry.at = s.dailyByUserDay[entry.key].RetainUntil
			if !entry.at.After(now) {
				delete(s.dailyByUserDay, entry.key)
				continue
			}
		case expireUsageRefund:
			delete(s.memoryRefundOutcomes, entry.key)
			continue
		}
		heap.Push(&s.memoryExpiries, entry)
	}
}

func (s *usageService) ensureMemoryUsageCapacityLocked(userID, day string) error {
	if _, exists := s.usageByUser[userID]; !exists && s.memoryMaxUsers > 0 && len(s.usageByUser) >= s.memoryMaxUsers {
		return &usageBackendError{Op: "memory_usage_capacity", Err: errors.New("in-memory usage user capacity reached")}
	}
	key := usageMemoryDayKey(userID, day)
	if _, exists := s.dailyByUserDay[key]; !exists && s.memoryMaxDailyEntries > 0 && len(s.dailyByUserDay) >= s.memoryMaxDailyEntries {
		return &usageBackendError{Op: "memory_usage_daily_capacity", Err: errors.New("in-memory charged-day capacity reached")}
	}
	return nil
}

func (s *usageService) saveMemoryUsageLocked(userID, day string, owner usageCounter, daily usageDailyCounter, now time.Time) {
	if day > owner.Day {
		owner.Day = day
	}
	if now.After(owner.UpdatedAt) {
		owner.UpdatedAt = now
	}
	if until := s.memoryUsageRetainUntil(day, now); until.After(daily.RetainUntil) {
		daily.RetainUntil = until
	}
	if _, found := s.usageByUser[userID]; !found {
		heap.Push(&s.memoryExpiries, usageExpiry{expireUsageOwner, userID, s.memoryUsageRetainUntil(owner.Day, owner.UpdatedAt)})
	}
	dayKey := usageMemoryDayKey(userID, day)
	if _, found := s.dailyByUserDay[dayKey]; !found {
		heap.Push(&s.memoryExpiries, usageExpiry{expireUsageDay, dayKey, daily.RetainUntil})
	}
	s.usageByUser[userID] = owner
	s.dailyByUserDay[dayKey] = daily
}

func usageDayMapKey(day string) string {
	return strings.ReplaceAll(strings.TrimSpace(day), "-", "_")
}

func usageDailyKey(userID, day string) string {
	return usageRedisKeyPrefix + userID + usageRedisKeySeparator + "messages:daily:" + day
}

func usageTotalKey(userID string) string {
	return usageRedisKeyPrefix + userID + usageRedisKeySeparator + "messages:total"
}

func usageUpdatedAtKey(userID string) string {
	return usageRedisKeyPrefix + userID + usageRedisKeySeparator + "messages:updated_at"
}

func usageMessageBootstrapKey(userID, day string) string {
	return usageRedisKeyPrefix + userID + usageRedisKeySeparator + "messages:bootstrapped:" + day
}

func usageAttachmentDailyKey(userID, day string) string {
	return usageRedisKeyPrefix + userID + usageRedisKeySeparator + "attachment_bytes:daily:" + day
}

func usageResKey(token string) string {
	return usageResKeyPrefix + token
}

// reservationOutcome is the outcome of a reserve script, either read directly
// from its reply or recovered from the durable reservation token after an
// ambiguous round trip (review hardening round 4, P1 #3).
type reservationOutcome struct {
	code    int64
	daily   int64 // messages today (message reserve) or bytes today (byte reserve)
	total   int64 // all-time message total (message reserve only)
	version int64 // snapshot version (message reserve only)
}

const maxUsageCounter = int64(9_000_000_000_000_000)

func validMessageUsageOutcome(code, daily, total, version int64) bool {
	if code != usageScriptCodeBootstrapRequired && code != usageScriptCodeLimited && code != usageScriptCodeSkipped && code != usageScriptCodeCharged {
		return false
	}
	return daily >= 0 && total >= 0 && version >= 0 && daily <= maxUsageCounter && total <= maxUsageCounter && version <= maxUsageCounter && daily <= total
}

func validAttachmentUsageOutcome(code, daily int64) bool {
	return (code == usageScriptCodeLimited || code == usageScriptCodeCharged) && daily >= 0 && daily <= maxUsageCounter
}

// readReservationOutcome reads a reservation token back through the (retrying)
// read client and parses the recorded outcome. found=false means the token
// could not be read (still absent after bounded retries, or a hard read
// error): the caller must fail closed and keep its idempotency guard, because
// the charge MAY have landed. Message tokens are "code:daily:total:version";
// byte tokens are "code:bytesToday".
func (s *usageService) readReservationOutcome(_ context.Context, token string) (out reservationOutcome, found bool) {
	if s == nil || s.redisClient == nil || strings.TrimSpace(token) == "" {
		return reservationOutcome{}, false
	}
	// The reserve error may itself be context.Canceled/DeadlineExceeded after
	// Redis committed the script. Always recover through a fresh bounded
	// context instead of inheriting that terminal request context.
	ctx, cancel := context.WithTimeout(context.Background(), usageRecoveryTimeout)
	defer cancel()
	key := usageResKey(token)
	for attempt := 0; attempt < usageResReadAttempts; attempt++ {
		raw, err := s.redisClient.Get(ctx, key).Result()
		if err == nil {
			if parsed, ok := parseReservationToken(raw); ok {
				return parsed, true
			}
			// Present but unparseable: treat as unreadable (fail closed).
			return reservationOutcome{}, false
		}
		if !errors.Is(err, redis.Nil) {
			slog.Warn("reservation token read failed", "token", token, "attempt", attempt, "err", err)
		}
		// redis.Nil: the write may not be visible yet (or the script never
		// ran). Retry a few times, then give up (fail closed).
		if attempt < usageResReadAttempts-1 {
			select {
			case <-ctx.Done():
				return reservationOutcome{}, false
			case <-time.After(usageResReadBackoff):
			}
		}
	}
	return reservationOutcome{}, false
}

// parseReservationToken parses "a:b" or "a:b:c:d" colon-separated int fields.
func parseReservationToken(raw string) (reservationOutcome, bool) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) != 2 && len(parts) != 4 {
		return reservationOutcome{}, false
	}
	nums := make([]int64, len(parts))
	for i, p := range parts {
		v, err := strconv.ParseInt(strings.TrimSpace(p), 10, 64)
		if err != nil {
			return reservationOutcome{}, false
		}
		nums[i] = v
	}
	out := reservationOutcome{code: nums[0], daily: nums[1]}
	if len(nums) == 4 {
		out.total = nums[2]
		out.version = nums[3]
		// Durable outcome tokens are written only for a terminal reservation:
		// CHARGED or LIMITED. BOOTSTRAP_REQUIRED and SKIPPED are direct-script
		// control results and must never be accepted from a readback token.
		if (out.code != usageScriptCodeCharged && out.code != usageScriptCodeLimited) ||
			!validMessageUsageOutcome(out.code, out.daily, out.total, out.version) {
			return reservationOutcome{}, false
		}
	} else if !validAttachmentUsageOutcome(out.code, out.daily) {
		return reservationOutcome{}, false
	}
	return out, true
}

func usageMessageIDHash(messageID string) string {
	trimmed := strings.TrimSpace(messageID)
	if trimmed == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(trimmed))
	return hex.EncodeToString(sum[:])
}

func newMessageUsageScript() *messageUsageScript {
	return &messageUsageScript{
		script: redis.NewScript(updateMessageUsageLuaScript),
	}
}

func (s *messageUsageScript) LoadScript(ctx context.Context, client *redis.Client) error {
	if s == nil || s.script == nil || client == nil {
		return nil
	}
	return s.script.Load(ctx, client).Err()
}

// UpdateUsage runs the check-and-increment script. `limit` > 0 makes the
// increment conditional: the script refuses (code usageScriptCodeLimited)
// when the daily count would exceed it, in the same atomic step as the
// increment, so concurrent callers cannot collectively overshoot the limit.
func (s *messageUsageScript) UpdateUsage(
	ctx context.Context,
	client *redis.Client,
	userID string,
	day string,
	delta int64,
	messageIDHash string,
	updatedAtRFC3339 string,
	limit int64,
	reservationToken string,
	reservationTTLSeconds int64,
	bootstrapOpt ...messageUsageBootstrap,
) (code int64, messagesToday int64, totalMessages int64, version int64, err error) {
	if limit < 0 {
		limit = 0
	}
	if reservationTTLSeconds < 0 {
		reservationTTLSeconds = 0
	}
	// Keep the low-level helper backward compatible for script-only callers.
	// Admission paths always pass an explicit bootstrap state.
	bootstrap := messageUsageBootstrap{Ready: true}
	if len(bootstrapOpt) > 0 {
		bootstrap = bootstrapOpt[0]
	}
	if bootstrap.Daily < 0 || bootstrap.Total < 0 || bootstrap.Version < 0 {
		return 0, 0, 0, 0, errors.New("invalid negative usage bootstrap")
	}
	bootstrapReady := "0"
	if bootstrap.Ready {
		bootstrapReady = "1"
	}
	result, err := s.script.Run(
		ctx,
		client,
		[]string{},
		userID,
		day,
		strconv.FormatInt(delta, 10),
		messageIDHash,
		updatedAtRFC3339,
		strconv.FormatInt(int64(usageDailyKeyTTL/time.Second), 10),
		strconv.FormatInt(int64(usageDedupeKeyTTL/time.Second), 10),
		strconv.FormatInt(int64(usageUpdatedAtKeyTTL/time.Second), 10),
		strconv.FormatInt(limit, 10),
		reservationToken,
		strconv.FormatInt(reservationTTLSeconds, 10),
		bootstrapReady,
		strconv.FormatInt(bootstrap.Daily, 10),
		strconv.FormatInt(bootstrap.Total, 10),
		strconv.FormatInt(bootstrap.Version, 10),
	).Result()
	if err != nil {
		return 0, 0, 0, 0, fmt.Errorf("update usage lua failed: %w", err)
	}

	values, ok := result.([]interface{})
	if !ok || len(values) != 4 {
		return 0, 0, 0, 0, fmt.Errorf("unexpected update usage lua result type: %T", result)
	}

	code, err = parseLuaInt(values[0])
	if err != nil {
		return 0, 0, 0, 0, err
	}
	dailyCount, err := parseLuaInt(values[1])
	if err != nil {
		return 0, 0, 0, 0, err
	}
	totalCount, err := parseLuaInt(values[2])
	if err != nil {
		return 0, 0, 0, 0, err
	}
	version, err = parseLuaInt(values[3])
	if err != nil {
		return 0, 0, 0, 0, err
	}
	if !validMessageUsageOutcome(code, dailyCount, totalCount, version) {
		return 0, 0, 0, 0, fmt.Errorf("invalid update usage lua values: code=%d daily=%d total=%d version=%d", code, dailyCount, totalCount, version)
	}

	return code, dailyCount, totalCount, version, nil
}

func parseLuaInt(value interface{}) (int64, error) {
	switch v := value.(type) {
	case int64:
		return v, nil
	case int:
		return int64(v), nil
	case uint64:
		if v > math.MaxInt64 {
			return 0, fmt.Errorf("lua int overflow")
		}
		return int64(v), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v || v > math.MaxInt64 || v < math.MinInt64 {
			return 0, fmt.Errorf("invalid lua integer %v", v)
		}
		return int64(v), nil
	case string:
		parsed, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid lua int string %q: %w", v, err)
		}
		return parsed, nil
	case []byte:
		parsed, err := strconv.ParseInt(strings.TrimSpace(string(v)), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid lua int bytes %q: %w", string(v), err)
		}
		return parsed, nil
	default:
		return 0, fmt.Errorf("unsupported lua int result type: %T", value)
	}
}

func isKnownUID(uid string) bool {
	// Auth accepts every non-empty subject, including the literal "unknown".
	// Treating that valid UID as an internal sentinel here let the account skip
	// every message/byte reservation. Internal unauthenticated state must use
	// an empty UID; usage validity is exactly non-empty.
	return strings.TrimSpace(uid) != ""
}

func normalizeTier(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "PRO":
		return "PRO"
	case "ENTERPRISE":
		return "ENTERPRISE"
	default:
		return "FREE"
	}
}

func isSubscriptionActive(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "active", "trialing":
		return true
	default:
		return false
	}
}

func (s *usageService) freeDailyMessageLimit() int64 {
	if s == nil || s.cfg == nil {
		return 50
	}
	return s.cfg.FreeDailyMessageLimit
}

func (s *usageService) usageDynamoTableName() string {
	if s == nil || s.cfg == nil {
		return ""
	}
	return strings.TrimSpace(s.cfg.GatewayUsageTableName)
}

func (s *usageService) hasDurableUsageStore() bool {
	return s != nil && s.dynamoClient != nil && s.usageDynamoTableName() != ""
}

func (s *usageService) userSubscriptionsTableName() string {
	if s == nil || s.cfg == nil {
		return ""
	}
	return strings.TrimSpace(s.cfg.UserSubscriptionsTableName)
}

func (s *usageService) shouldFlushUsageToDynamo(totalMessages int64) bool {
	if s == nil || s.dynamoClient == nil || s.usageDynamoTableName() == "" || totalMessages <= 0 {
		return false
	}
	if s.cfg == nil || s.cfg.DynamoDBUpdateInterval <= 0 {
		return false
	}
	return totalMessages%int64(s.cfg.DynamoDBUpdateInterval) == 0
}

func (s *usageService) isSuperAdmin(uid string) bool {
	if s == nil || s.cfg == nil || !isKnownUID(uid) {
		return false
	}
	for _, superUID := range s.cfg.SuperAdminUIDs {
		if strings.TrimSpace(superUID) == strings.TrimSpace(uid) {
			return true
		}
	}
	return false
}

func (s *usageService) entitlementCacheKey(userID string) string {
	return usageEntitlementRedisPrefix + strings.TrimSpace(userID)
}

func (s *usageService) cacheEntitlement(ctx context.Context, userID string, entitlement gatewayEntitlement) {
	if s == nil || s.redisClient == nil || !isKnownUID(userID) {
		return
	}
	blob, err := json.Marshal(entitlement)
	if err != nil {
		return
	}
	if err := s.redisClient.Set(ctx, s.entitlementCacheKey(userID), blob, usageEntitlementCacheTTL).Err(); err != nil {
		slog.Warn("entitlement cache set failed", "user_id", userID, "err", err)
	}
}

func (s *usageService) readCachedEntitlement(ctx context.Context, userID string) (gatewayEntitlement, bool) {
	if s == nil || s.redisClient == nil || !isKnownUID(userID) {
		return gatewayEntitlement{}, false
	}
	raw, err := s.redisClient.Get(ctx, s.entitlementCacheKey(userID)).Result()
	if err != nil || strings.TrimSpace(raw) == "" {
		return gatewayEntitlement{}, false
	}
	var entitlement gatewayEntitlement
	if err := json.Unmarshal([]byte(raw), &entitlement); err != nil {
		return gatewayEntitlement{}, false
	}
	return entitlement, true
}

func (s *usageService) readGatewaySubscription(ctx context.Context, userID string) (gatewaySubscriptionRecord, bool, error) {
	tableName := s.userSubscriptionsTableName()
	if s == nil || s.dynamoClient == nil || tableName == "" || !isKnownUID(userID) {
		return gatewaySubscriptionRecord{}, false, nil
	}
	item, err := s.dynamoClient.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: aws.String(tableName),
		Key: map[string]types.AttributeValue{
			"userId": &types.AttributeValueMemberS{Value: strings.TrimSpace(userID)},
		},
	})
	if err != nil {
		return gatewaySubscriptionRecord{}, false, err
	}
	if len(item.Item) == 0 {
		return gatewaySubscriptionRecord{}, false, nil
	}
	var subscription gatewaySubscriptionRecord
	if err := attributevalue.UnmarshalMap(item.Item, &subscription); err != nil {
		return gatewaySubscriptionRecord{}, false, err
	}
	return subscription, true, nil
}

func (s *usageService) deriveGatewayEntitlement(
	userID string,
	subscription gatewaySubscriptionRecord,
	hasSubscription bool,
) gatewayEntitlement {
	freeLimit := s.freeDailyMessageLimit()

	if s.isSuperAdmin(userID) {
		return gatewayEntitlement{
			Tier:               "SUPER_ADMIN",
			SubscriptionStatus: "active",
			DailyMessageLimit:  0,
			IsSuperAdmin:       true,
			Source:             "super-admin",
		}
	}
	if !hasSubscription {
		return gatewayEntitlement{
			Tier:               "FREE",
			SubscriptionStatus: "none",
			DailyMessageLimit:  freeLimit,
			Source:             "default",
		}
	}

	tier := normalizeTier(subscription.Tier)
	status := strings.ToLower(strings.TrimSpace(subscription.Status))
	if status == "" {
		status = "unknown"
	}
	if !isSubscriptionActive(status) {
		return gatewayEntitlement{
			Tier:               "FREE",
			SubscriptionStatus: status,
			DailyMessageLimit:  freeLimit,
			Source:             "subscription-inactive",
		}
	}

	if tier == "PRO" || tier == "ENTERPRISE" {
		return gatewayEntitlement{
			Tier:               tier,
			SubscriptionStatus: status,
			DailyMessageLimit:  0,
			Source:             "subscription-active",
		}
	}

	return gatewayEntitlement{
		Tier:               "FREE",
		SubscriptionStatus: status,
		DailyMessageLimit:  freeLimit,
		Source:             "subscription-free",
	}
}

func (s *usageService) resolveGatewayEntitlement(ctx context.Context, userID string) gatewayEntitlement {
	freeLimit := s.freeDailyMessageLimit()
	if !isKnownUID(userID) {
		return gatewayEntitlement{
			Tier:               "FREE",
			SubscriptionStatus: "unknown_user",
			DailyMessageLimit:  freeLimit,
			Source:             "fallback",
		}
	}

	if s.isSuperAdmin(userID) {
		return gatewayEntitlement{
			Tier:               "SUPER_ADMIN",
			SubscriptionStatus: "active",
			DailyMessageLimit:  0,
			IsSuperAdmin:       true,
			Source:             "super-admin",
		}
	}

	if cached, ok := s.readCachedEntitlement(ctx, userID); ok {
		return cached
	}

	subscription, found, err := s.readGatewaySubscription(ctx, userID)
	if err != nil {
		// Transient lookup error. Only fail open (unlimited) for users who
		// have a cached paid entitlement — this prevents a DynamoDB outage
		// from silently granting unlimited access to all free-tier users.
		slog.Warn("entitlement lookup failed; checking cache for fallback", "user_id", userID, "err", err)

		// Try reading a stale/expired entitlement from the cache layer.
		// readCachedEntitlement may still return a value even if TTL-based
		// expiry is close, giving us a reasonable last-known state.
		if cached, ok := s.readCachedEntitlement(ctx, userID); ok {
			if cached.DailyMessageLimit == 0 {
				// User was previously known to have unlimited (paid) access.
				// Fail open for them to avoid false 402s during outages.
				cached.Source = "lookup_error_cached_paid"
				return cached
			}
			// User was on a limited plan; use their cached entitlement.
			cached.Source = "lookup_error_cached"
			return cached
		}

		// No cached data at all — apply the free-tier limit rather than
		// granting unlimited access to unknown users.
		return gatewayEntitlement{
			Tier:               "LOOKUP_ERROR",
			SubscriptionStatus: "lookup_error",
			DailyMessageLimit:  freeLimit,
			Source:             "lookup_error_safe_default",
		}
	}

	entitlement := s.deriveGatewayEntitlement(userID, subscription, found)
	s.cacheEntitlement(ctx, userID, entitlement)
	return entitlement
}

func (s *usageService) readMessageUsageRedis(
	ctx context.Context,
	userID string,
	day string,
) (messagesToday int64, totalMessages int64, updatedAt string, ok bool) {
	if s == nil || s.redisClient == nil || !isKnownUID(userID) {
		return 0, 0, "", false
	}
	values, err := s.redisClient.MGet(
		ctx,
		usageDailyKey(userID, day),
		usageTotalKey(userID),
		usageUpdatedAtKey(userID),
	).Result()
	if err != nil {
		slog.Warn("redis usage read failed", "user_id", userID, "err", err)
		return 0, 0, "", false
	}
	if len(values) != 3 {
		return 0, 0, "", false
	}

	dailyCount, err := parseRedisInt(values[0])
	if err != nil {
		slog.Warn("redis daily usage parse failed", "user_id", userID, "err", err)
		return 0, 0, "", false
	}
	totalCount, err := parseRedisInt(values[1])
	if err != nil {
		slog.Warn("redis total usage parse failed", "user_id", userID, "err", err)
		return 0, 0, "", false
	}

	updated := ""
	if values[2] != nil {
		switch v := values[2].(type) {
		case string:
			updated = strings.TrimSpace(v)
		case []byte:
			updated = strings.TrimSpace(string(v))
		default:
			return 0, 0, "", false
		}
	}
	return dailyCount, totalCount, updated, true
}

func parseRedisInt(raw interface{}) (int64, error) {
	if raw == nil {
		return 0, nil
	}
	switch v := raw.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return 0, nil
		}
		return strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	case []byte:
		if strings.TrimSpace(string(v)) == "" {
			return 0, nil
		}
		return strconv.ParseInt(strings.TrimSpace(string(v)), 10, 64)
	default:
		return 0, fmt.Errorf("unexpected redis int type: %T", raw)
	}
}

func (s *usageService) readMessageUsageDynamo(
	ctx context.Context,
	userID string,
	day string,
) (messagesToday int64, totalMessages int64, updatedAt string, version int64, ok bool) {
	messagesToday, totalMessages, updatedAt, version, ok, err := s.readMessageUsageDynamoResult(ctx, userID, day, false)
	if err != nil {
		slog.Warn("dynamodb usage read failed", "user_id", userID, "err", err)
		return 0, 0, "", 0, false
	}
	return messagesToday, totalMessages, updatedAt, version, ok
}

// readMessageUsageDynamoConsistent is the durability boundary used before a
// memory counter is initialized or a missing Redis counter is admitted. It
// keeps "record definitely absent" separate from a read/unmarshal error so a
// backend outage can never be mistaken for zero usage.
func (s *usageService) readMessageUsageDynamoConsistent(
	ctx context.Context,
	userID string,
	day string,
) (messagesToday int64, totalMessages int64, updatedAt string, version int64, found bool, err error) {
	return s.readMessageUsageDynamoResult(ctx, userID, day, true)
}

func (s *usageService) readMessageUsageDynamoResult(
	ctx context.Context,
	userID string,
	day string,
	consistent bool,
) (messagesToday int64, totalMessages int64, updatedAt string, version int64, found bool, err error) {
	tableName := s.usageDynamoTableName()
	if s == nil || s.dynamoClient == nil || tableName == "" || !isKnownUID(userID) {
		return 0, 0, "", 0, false, nil
	}

	input := &dynamodb.GetItemInput{
		TableName: aws.String(tableName),
		Key: map[string]types.AttributeValue{
			"userId": &types.AttributeValueMemberS{Value: strings.TrimSpace(userID)},
		},
	}
	if consistent {
		input.ConsistentRead = aws.Bool(true)
	}
	result, err := s.dynamoClient.GetItem(ctx, input)
	if err != nil {
		return 0, 0, "", 0, false, fmt.Errorf("get durable usage: %w", err)
	}
	if len(result.Item) == 0 {
		return 0, 0, "", 0, false, nil
	}

	var record gatewayUsageRecord
	if err := attributevalue.UnmarshalMap(result.Item, &record); err != nil {
		return 0, 0, "", 0, false, fmt.Errorf("decode durable usage: %w", err)
	}

	dailyCount := int64(0)
	dayKey := usageDayMapKey(day)
	if record.DailyUsage != nil {
		if value, exists := record.DailyUsage[dayKey]; exists {
			dailyCount = value
		} else if value, exists := record.DailyUsage[day]; exists {
			dailyCount = value
		}
	}
	version = record.UsageVersion
	if record.DailyUsageVersions != nil {
		if dailyVersion := record.DailyUsageVersions[dayKey]; dailyVersion > version {
			version = dailyVersion
		} else if dailyVersion := record.DailyUsageVersions[day]; dailyVersion > version {
			version = dailyVersion
		}
	}

	if dailyCount < 0 || record.UsageCount < 0 || version < 0 {
		return 0, 0, "", 0, false, errors.New("durable usage contains negative counters")
	}

	return dailyCount, record.UsageCount, strings.TrimSpace(record.UpdatedAt), version, true, nil
}

func (s *usageService) readCurrentMessageUsage(ctx context.Context, userID string) usageSnapshot {
	now := s.clock()
	day := usageDay(now)

	if redisDaily, redisTotal, redisUpdated, ok := s.readMessageUsageRedis(ctx, userID, day); ok {
		return usageSnapshot{
			Day:           day,
			MessagesToday: redisDaily,
			TotalMessages: redisTotal,
			UpdatedAt:     redisUpdated,
		}
	}
	if dynamoDaily, dynamoTotal, dynamoUpdated, _, ok := s.readMessageUsageDynamo(ctx, userID, day); ok {
		return usageSnapshot{
			Day:           day,
			MessagesToday: dynamoDaily,
			TotalMessages: dynamoTotal,
			UpdatedAt:     dynamoUpdated,
		}
	}

	s.mu.Lock()
	s.pruneMemoryUsageLocked(now)
	counter, counterExists := s.usageByUser[userID]
	daily := s.dailyByUserDay[usageMemoryDayKey(userID, day)]
	s.mu.Unlock()

	snapshot := usageSnapshot{Day: day}
	if counterExists {
		snapshot.TotalMessages = counter.TotalMessages
		snapshot.MessagesToday = daily.Count
		if !counter.UpdatedAt.IsZero() {
			snapshot.UpdatedAt = counter.UpdatedAt.UTC().Format(time.RFC3339)
		}
	}
	return snapshot
}

func (s *usageService) incrementMessageUsageRedis(ctx context.Context, userID, messageID string, delta int64) bool {
	if s == nil || s.redisClient == nil || s.usageScript == nil || !isKnownUID(userID) || delta <= 0 {
		return false
	}
	now := time.Now().UTC()
	day := usageDay(now)
	bootstrap := messageUsageBootstrap{Ready: !s.hasDurableUsageStore()}
	if s.hasDurableUsageStore() {
		daily, total, _, version, _, err := s.readMessageUsageDynamoConsistent(ctx, userID, day)
		if err != nil {
			slog.Warn("durable usage bootstrap failed", "backend", "redis", "user_id", userID, "err", err)
			return false
		}
		bootstrap = messageUsageBootstrap{Ready: true, Daily: daily, Total: total, Version: version}
	}

	code, dailyCount, totalCount, version, err := s.usageScript.UpdateUsage(
		ctx,
		s.redisClient,
		userID,
		day,
		delta,
		usageMessageIDHash(messageID),
		now.Format(time.RFC3339),
		0,
		"", // no reservation token: this fire-and-forget path never fails closed
		0,
		bootstrap,
	)
	if err != nil {
		slog.Warn("redis usage update failed", "user_id", userID, "err", err)
		return false
	}

	if code == usageScriptCodeCharged {
		s.enqueueUsageSnapshotWrite(userID, day, dailyCount, totalCount, version, false)
	}
	return true
}

// enqueueUsageSnapshotWrite persists the counters to DynamoDB in the
// background. `version` is the backend's strictly increasing mutation
// version; the write is a compare-and-set on it and the bounded snapshot
// worker coalesces repeated owner/day updates to the newest version.
//
// Charges are SAMPLED (every DynamoDBUpdateInterval messages) to bound
// DynamoDB write volume. Refunds pass force=true to BYPASS the sampling gate
// (review hardening round 4, P2): a refund that landed on a non-sampled total
// would otherwise never be persisted, leaving DynamoDB permanently
// overcounted. The version guard still prevents a forced refund snapshot from
// clobbering a newer charge.
//
// Forced snapshots are DURABLE (review hardening round 5, P2 #6): they go
// through the bounded retry queue in usage_snapshot_queue.go, and in a Redis
// deployment the intent is persisted under gateway:usage:snapshot:pending:<uid>:<day>
// before the write is attempted, so a crash or a transient DynamoDB failure
// cannot leave the overcount in place — the startup/periodic sweep drains
// whatever is still pending. Sampled charge snapshots stay best-effort and
// share the same bounded, single-writer queue without creating one goroutine
// per sampling boundary; the next sampled charge re-persists the counters.
func (s *usageService) enqueueUsageSnapshotWrite(userID, day string, messagesToday, totalMessages, version int64, force bool) {
	if !isKnownUID(userID) {
		return
	}
	if s == nil || s.dynamoClient == nil || s.usageDynamoTableName() == "" {
		return
	}
	if force {
		if messagesToday < 0 || totalMessages < 0 {
			return
		}
		s.enqueueForcedSnapshot(usageSnapshotIntent{
			UserID: userID, Day: day, MessagesToday: messagesToday, TotalMessages: totalMessages, Version: version,
		})
		return
	} else if !s.shouldFlushUsageToDynamo(totalMessages) {
		return
	}
	s.enqueueSampledSnapshot(usageSnapshotIntent{
		UserID: userID, Day: day, MessagesToday: messagesToday, TotalMessages: totalMessages, Version: version,
	})
}

// isStaleSnapshotError reports whether a DynamoDB update was refused by the
// usageVersion compare-and-set (a newer snapshot is already stored).
func isStaleSnapshotError(err error) bool {
	var ccf *types.ConditionalCheckFailedException
	return errors.As(err, &ccf)
}

func isInvalidDocumentPathError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "The document path provided in the update expression is invalid") ||
		strings.Contains(msg, "The provided expression refers to an attribute that does not exist")
}

// writeUsageSnapshotToDynamo selects the durability strategy for the active
// accounting backend. Memory-backed snapshots have no outbox, so all logical
// fields are one DynamoDB UpdateItem. Redis-backed snapshots have a durable
// per-owner+day corrective intent and use independent total/day version
// domains so a delayed day-1 correction survives a newer day-2 total.
func (s *usageService) writeUsageSnapshotToDynamo(
	ctx context.Context,
	userID string,
	day string,
	messagesToday int64,
	totalMessages int64,
	version int64,
	updatedAt time.Time,
) error {
	if s != nil && s.redisClient == nil {
		return s.writeUsageSnapshotToDynamoAtomic(ctx, userID, day, messagesToday, totalMessages, version, updatedAt)
	}
	return s.writeUsageSnapshotToDynamoSplit(ctx, userID, day, messagesToday, totalMessages, version, updatedAt)
}

// writeUsageSnapshotToDynamoAtomic is used by the memory backend. DynamoDB
// applies the total, this day's count, and both version markers in one item
// update, so a crash or HTTP failure cannot expose half a refund/charge on a
// later process restart.
func (s *usageService) writeUsageSnapshotToDynamoAtomic(
	ctx context.Context,
	userID string,
	day string,
	messagesToday int64,
	totalMessages int64,
	version int64,
	updatedAt time.Time,
) error {
	tableName := s.usageDynamoTableName()
	if s == nil || s.dynamoClient == nil || tableName == "" || !isKnownUID(userID) {
		return nil
	}
	if totalMessages < 0 || messagesToday < 0 {
		return nil
	}

	dayKey := usageDayMapKey(day)
	if dayKey == "" {
		dayKey = usageDayMapKey(usageDay(updatedAt))
	}

	key := map[string]types.AttributeValue{
		"userId": &types.AttributeValueMemberS{Value: userID},
	}
	values := map[string]types.AttributeValue{
		":usageCount": &types.AttributeValueMemberN{Value: strconv.FormatInt(totalMessages, 10)},
		":dailyUsage": &types.AttributeValueMemberN{Value: strconv.FormatInt(messagesToday, 10)},
		":updatedAt":  &types.AttributeValueMemberS{Value: updatedAt.Format(time.RFC3339)},
	}
	expr := "SET usageCount = :usageCount, updatedAt = :updatedAt, dailyUsage.#d = :dailyUsage"
	var condition *string
	if version > 0 {
		expr += ", usageVersion = :version, dailyUsageVersions.#d = :version"
		values[":version"] = &types.AttributeValueMemberN{Value: strconv.FormatInt(version, 10)}
		condition = aws.String("(attribute_not_exists(usageVersion) OR usageVersion < :version) AND (attribute_not_exists(dailyUsageVersions.#d) OR dailyUsageVersions.#d < :version)")
	}
	input := &dynamodb.UpdateItemInput{
		TableName:                 aws.String(tableName),
		Key:                       key,
		UpdateExpression:          aws.String(expr),
		ConditionExpression:       condition,
		ExpressionAttributeNames:  map[string]string{"#d": dayKey},
		ExpressionAttributeValues: values,
	}
	write := func() error {
		_, err := s.dynamoClient.UpdateItem(ctx, input)
		if isStaleSnapshotError(err) {
			slog.Debug("stale atomic usage snapshot dropped", "user_id", userID, "day", day, "version", version)
			return nil
		}
		return err
	}
	if err := write(); err != nil {
		if !isInvalidDocumentPathError(err) {
			return fmt.Errorf("update atomic usage snapshot failed: %w", err)
		}
		if err := s.ensureUsageMaps(ctx, tableName, key); err != nil {
			return err
		}
		if err := write(); err != nil {
			return fmt.Errorf("retry atomic usage snapshot update failed: %w", err)
		}
	}
	return nil
}

// writeUsageSnapshotToDynamoSplit is used only with Redis accounting. The
// Redis corrective outbox remains pending until both writes succeed.
func (s *usageService) writeUsageSnapshotToDynamoSplit(
	ctx context.Context,
	userID string,
	day string,
	messagesToday int64,
	totalMessages int64,
	version int64,
	updatedAt time.Time,
) error {
	tableName := s.usageDynamoTableName()
	if s == nil || s.dynamoClient == nil || tableName == "" || !isKnownUID(userID) {
		return nil
	}
	if totalMessages < 0 || messagesToday < 0 {
		return nil
	}
	dayKey := usageDayMapKey(day)
	if dayKey == "" {
		dayKey = usageDayMapKey(usageDay(updatedAt))
	}
	key := map[string]types.AttributeValue{
		"userId": &types.AttributeValueMemberS{Value: userID},
	}

	// Daily and total counters have independent version domains. A single
	// global condition used to discard a delayed day-1 refund after a newer
	// day-2 snapshot advanced usageVersion, even though day 1 had never been
	// corrected. Updating the two fields separately makes each monotonic in the
	// dimension it protects.
	totalValues := map[string]types.AttributeValue{
		":usageCount": &types.AttributeValueMemberN{Value: strconv.FormatInt(totalMessages, 10)},
		":updatedAt":  &types.AttributeValueMemberS{Value: updatedAt.Format(time.RFC3339)},
	}
	totalExpr := "SET usageCount = :usageCount, updatedAt = :updatedAt"
	var totalCondition *string
	if version > 0 {
		totalExpr += ", usageVersion = :version"
		totalValues[":version"] = &types.AttributeValueMemberN{Value: strconv.FormatInt(version, 10)}
		totalCondition = aws.String("attribute_not_exists(usageVersion) OR usageVersion < :version")
	}
	_, totalErr := s.dynamoClient.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName:                 aws.String(tableName),
		Key:                       key,
		UpdateExpression:          aws.String(totalExpr),
		ConditionExpression:       totalCondition,
		ExpressionAttributeValues: totalValues,
	})
	if isStaleSnapshotError(totalErr) {
		// A newer global mutation may belong to another day. It supersedes the
		// total, but must not suppress this day's independent correction below.
		slog.Debug("stale total usage snapshot dropped", "user_id", userID, "version", version)
		totalErr = nil
	}
	if totalErr != nil {
		return fmt.Errorf("update total usage snapshot failed: %w", totalErr)
	}

	dailyInput := &dynamodb.UpdateItemInput{
		TableName: aws.String(tableName),
		Key:       key,
		ExpressionAttributeNames: map[string]string{
			"#d": dayKey,
		},
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":dailyUsage": &types.AttributeValueMemberN{Value: strconv.FormatInt(messagesToday, 10)},
		},
	}
	if version > 0 {
		dailyInput.UpdateExpression = aws.String("SET dailyUsage.#d = :dailyUsage, dailyUsageVersions.#d = :version")
		dailyInput.ConditionExpression = aws.String("attribute_not_exists(dailyUsageVersions.#d) OR dailyUsageVersions.#d < :version")
		dailyInput.ExpressionAttributeValues[":version"] = &types.AttributeValueMemberN{Value: strconv.FormatInt(version, 10)}
	} else {
		dailyInput.UpdateExpression = aws.String("SET dailyUsage.#d = :dailyUsage")
	}

	writeDaily := func() error {
		_, err := s.dynamoClient.UpdateItem(ctx, dailyInput)
		if isStaleSnapshotError(err) {
			slog.Debug("stale daily usage snapshot dropped", "user_id", userID, "day", day, "version", version)
			return nil
		}
		return err
	}
	if err := writeDaily(); err != nil {
		if !isInvalidDocumentPathError(err) {
			return fmt.Errorf("update daily usage snapshot failed: %w", err)
		}
		if err := s.ensureUsageMaps(ctx, tableName, key); err != nil {
			return err
		}
		if retryErr := writeDaily(); retryErr != nil {
			return fmt.Errorf("retry daily usage snapshot update failed: %w", retryErr)
		}
	}

	return nil
}

func (s *usageService) ensureUsageMaps(ctx context.Context, tableName string, key map[string]types.AttributeValue) error {
	_, err := s.dynamoClient.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: aws.String(tableName),
		Key:       key,
		UpdateExpression: aws.String(
			"SET dailyUsage = if_not_exists(dailyUsage, :emptyMap), dailyUsageVersions = if_not_exists(dailyUsageVersions, :emptyMap)",
		),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":emptyMap": &types.AttributeValueMemberM{Value: map[string]types.AttributeValue{}},
		},
	})
	if err != nil {
		return fmt.Errorf("create daily usage maps failed: %w", err)
	}
	return nil
}

// readCurrentAttachmentBytes returns the owner's encrypted payload bytes
// metered so far today (Spec 57 follow-up 2). Redis is authoritative when
// configured; the in-memory counter is only consulted on the memory backend.
func (s *usageService) readCurrentAttachmentBytes(ctx context.Context, userID string) int64 {
	if s == nil || !isKnownUID(userID) {
		return 0
	}
	if ctx == nil {
		ctx = context.Background()
	}
	day := usageDay(s.clock())
	if s.redisClient != nil {
		raw, err := s.redisClient.Get(ctx, usageAttachmentDailyKey(userID, day)).Result()
		if err == nil {
			if n, parseErr := parseRedisInt(raw); parseErr == nil {
				return n
			}
		} else if !errors.Is(err, redis.Nil) {
			slog.Warn("redis attachment usage read failed", "user_id", userID, "err", err)
		}
		return 0
	}
	s.mu.Lock()
	s.pruneMemoryUsageLocked(s.clock())
	usage := s.dailyByUserDay[usageMemoryDayKey(userID, day)]
	s.mu.Unlock()
	return usage.AttachmentBytes
}

// tryConsumeMessage atomically charges `delta` messages to the owner unless
// the daily limit (0 = unlimited) would be exceeded. Check and increment are
// a single step on every backend (Lua on Redis, one critical section in
// memory) so concurrent requests cannot collectively overshoot the limit.
//
// Returns a reservation receipt (for refundMessage) and today's count.
// `token` is a per-reservation identifier (the request's idempotency key,
// suffixed for the message meter): the Lua script records the outcome under a
// readable key so an ambiguous (lost reply) round trip can be resolved
// definitively rather than assumed (review hardening round 4, P1 #3).
// Errors:
//   - errUsageLimitExceeded: nothing charged; `current` is today's count.
//   - *usageBackendError (errors.Is ErrUsageUnavailable): the Redis round
//     trip failed. When the reply was lost (ambiguous) the recorded outcome
//     is read back: a recorded LIMITED becomes errUsageLimitExceeded (no
//     relay), a recorded CHARGED becomes a normal receipt (the charge is
//     durable), and an unreadable token fails closed with the error marked
//     Ambiguous so the caller KEEPS its idempotency guard (the charge may
//     stand). A DEFINITE error (nil receipt, not ambiguous) means nothing
//     was applied and the caller may release the guard and retry. There is
//     NO fall back to in-memory accounting in a Redis deployment.
//
// Callers reserve BEFORE relaying and refund only on a definite relay
// failure; an ambiguous delivery stays charged (every accepted POST costs a
// message).
func (s *usageService) tryConsumeMessage(ctx context.Context, userID string, delta, limit int64, token string) (*usageReservation, int64, error) {
	chargeAt := time.Now().UTC()
	if s != nil {
		chargeAt = s.clock()
	}
	return s.tryConsumeMessageAt(ctx, userID, delta, limit, token, chargeAt)
}

// tryConsumeMessageAt pins the request's charge day. A caller that reserves
// more than one meter for the same POST must pass the same chargeAt to each
// reservation so midnight cannot split one refundable bundle across days.
func (s *usageService) tryConsumeMessageAt(ctx context.Context, userID string, delta, limit int64, token string, chargeAt time.Time) (*usageReservation, int64, error) {
	if s == nil || !isKnownUID(userID) || delta <= 0 {
		return &usageReservation{}, 0, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if limit < 0 {
		limit = 0
	}
	now := chargeAt
	if now.IsZero() {
		now = s.clock()
	}
	day := usageDay(now)
	if strings.TrimSpace(token) == "" {
		// Every reservation needs an immutable receipt token so an exact refund
		// cannot credit the same charge twice. Production supplies a request-
		// scoped token; internal callers receive an equally unique fallback.
		token = "internal:" + randomAttemptNonce() + ":m"
	}
	receipt := &usageReservation{UserID: userID, Day: day, Delta: delta, Token: token}

	if s.redisClient != nil {
		if s.usageScript == nil || s.reserveClient == nil {
			return nil, 0, &usageBackendError{Op: "reserve_message", Err: errors.New("usage scripts not configured")}
		}
		resTTL := s.reservationTokenTTLSeconds()
		runReserve := func(bootstrap messageUsageBootstrap) (code, dailyCount, totalCount, version int64, runErr error) {
			code, dailyCount, totalCount, version, runErr = s.usageScript.UpdateUsage(
				ctx, s.reserveClient, userID, day, delta, "", now.Format(time.RFC3339), limit, token, resTTL, bootstrap,
			)
			if runErr == nil {
				return code, dailyCount, totalCount, version, nil
			}

			if !classifyRedisError(runErr) {
				slog.Warn("redis usage reserve failed definitely; failing closed", "user_id", userID, "err", runErr)
				return 0, 0, 0, 0, &usageBackendError{Op: "reserve_message", Err: runErr}
			}
			// Ambiguous round trip: resolve the outcome from the durable
			// reservation token instead of assuming it charged.
			if token == "" {
				slog.Warn("redis usage reserve ambiguous and no token; caller treats it as consumed", "user_id", userID, "day", day, "delta", delta, "err", runErr)
				return 0, 0, 0, 0, &usageBackendError{Op: "reserve_message", Ambiguous: true, Err: runErr}
			}
			outcome, found := s.readReservationOutcome(ctx, token)
			if !found {
				slog.Warn("redis usage reserve ambiguous and token unreadable; failing closed with guard kept", "user_id", userID, "day", day, "delta", delta, "err", runErr)
				return 0, 0, 0, 0, &usageBackendError{Op: "reserve_message", Ambiguous: true, Err: fmt.Errorf("reservation token unreadable after ambiguous reserve: %w", runErr)}
			}
			slog.Info("redis usage reserve ambiguous; resolved from durable token", "user_id", userID, "day", day, "code", outcome.code)
			return outcome.code, outcome.daily, outcome.total, outcome.version, nil
		}

		bootstrap := messageUsageBootstrap{Ready: !s.hasDurableUsageStore()}
		code, dailyCount, totalCount, version, err := runReserve(bootstrap)
		if err != nil {
			if token == "" && isAmbiguousUsageError(err) {
				receipt.Ambiguous = true
				return receipt, 0, err
			}
			return nil, 0, err
		}
		if code == usageScriptCodeBootstrapRequired {
			seedDaily, seedTotal, _, seedVersion, _, seedErr := s.readMessageUsageDynamoConsistent(ctx, userID, day)
			if seedErr != nil {
				slog.Warn("durable usage bootstrap failed; failing closed", "backend", "redis", "user_id", userID, "err", seedErr)
				return nil, dailyCount, &usageBackendError{Op: "bootstrap_message", Err: seedErr}
			}
			bootstrap = messageUsageBootstrap{Ready: true, Daily: seedDaily, Total: seedTotal, Version: seedVersion}
			code, dailyCount, totalCount, version, err = runReserve(bootstrap)
			if err != nil {
				if token == "" && isAmbiguousUsageError(err) {
					receipt.Ambiguous = true
					return receipt, 0, err
				}
				return nil, 0, err
			}
			if code == usageScriptCodeBootstrapRequired {
				return nil, dailyCount, &usageBackendError{Op: "bootstrap_message", Err: errors.New("redis rejected a confirmed durable usage seed")}
			}
		}
		switch code {
		case usageScriptCodeCharged:
			s.enqueueUsageSnapshotWrite(userID, day, dailyCount, totalCount, version, false)
			return receipt, dailyCount, nil
		case usageScriptCodeLimited:
			return nil, dailyCount, errUsageLimitExceeded
		}
		// This admission path never supplies a message-id dedupe hash, so a
		// SKIPPED reply (or any other control code) is malformed. The script
		// may already have mutated counters; fail closed and retain the guard.
		return nil, dailyCount, &usageBackendError{
			Op:        "reserve_message",
			Ambiguous: true,
			Err:       fmt.Errorf("unexpected message reservation code: %d", code),
		}
	}

	// Memory backend. Seed today's count from a strongly consistent DynamoDB
	// read (if configured) the first time we see this owner today. A failed
	// read is not equivalent to a missing item: fail closed before creating a
	// zero counter, otherwise a transient outage could reset the quota and a
	// later sampled write could overwrite the durable count.
	var seedDaily, seedTotal, seedVersion int64
	seeded := false
	s.mu.RLock()
	dayKey := usageMemoryDayKey(userID, day)
	initialized := s.dailyByUserDay[dayKey].MessagesInitialized
	s.mu.RUnlock()
	if !initialized && s.hasDurableUsageStore() {
		d, t, _, v, _, seedErr := s.readMessageUsageDynamoConsistent(ctx, userID, day)
		if seedErr != nil {
			// A concurrent request may have completed the same bootstrap while
			// this read was in flight. That initialized counter is safe to use;
			// otherwise no request is admitted on an ambiguous durable state.
			s.mu.RLock()
			initialized = s.dailyByUserDay[dayKey].MessagesInitialized
			s.mu.RUnlock()
			if !initialized {
				slog.Warn("durable usage bootstrap failed; failing closed", "backend", "memory", "user_id", userID, "err", seedErr)
				return nil, 0, &usageBackendError{Op: "bootstrap_message", Err: seedErr}
			}
		} else {
			// found=false is a confirmed absence from a consistent read and is
			// therefore a safe zero seed.
			seedDaily, seedTotal, seedVersion, seeded = d, t, v, true
		}
	}

	s.mu.Lock()
	touchedAt := s.clock()
	s.pruneMemoryUsageLocked(touchedAt)
	counter := s.usageByUser[userID]
	daily := s.dailyByUserDay[dayKey]
	if err := s.ensureMemoryUsageCapacityLocked(userID, day); err != nil {
		s.mu.Unlock()
		return nil, daily.Count, err
	}
	if !daily.MessagesInitialized && seeded {
		daily.Count = seedDaily
		counter.TotalMessages = max(counter.TotalMessages, seedTotal)
		counter.Version = max(counter.Version, seedVersion)
	}
	daily.MessagesInitialized = true
	if limit > 0 && daily.Count+delta > limit {
		s.saveMemoryUsageLocked(userID, day, counter, daily, touchedAt)
		s.mu.Unlock()
		return nil, daily.Count, errUsageLimitExceeded
	}
	receipt.memoryExpiresAt = touchedAt.Add(s.memoryUsageRecoveryHorizon())
	daily.Count += delta
	counter.TotalMessages += delta
	counter.Version = usageVersionMemory(counter.Version, touchedAt)
	s.saveMemoryUsageLocked(userID, day, counter, daily, touchedAt)
	messagesToday, totalMessages, version := daily.Count, counter.TotalMessages, counter.Version
	// Memory has no durable outbox. Serialize sampled Dynamo snapshots under
	// the same mutation lock so version v+1 can never reach Dynamo before v
	// and make the atomic (global AND per-day) condition discard v wholesale.
	// This is intentionally synchronous only at sampling boundaries; Redis
	// deployments retain the asynchronous, outbox-backed split writer above.
	if s.dynamoClient != nil && s.usageDynamoTableName() != "" && s.shouldFlushUsageToDynamo(totalMessages) {
		writeCtx, cancel := context.WithTimeout(context.Background(), usageSnapshotWriteTimeout)
		if err := s.writeUsageSnapshotToDynamoAtomic(writeCtx, userID, day, messagesToday, totalMessages, version, now); err != nil {
			slog.Warn("failed to persist ordered memory usage snapshot", "user_id", userID, "day", day,
				"daily", messagesToday, "total", totalMessages, "version", version, "err", err)
		}
		cancel()
	}
	s.mu.Unlock()

	return receipt, messagesToday, nil
}

// reservationTokenTTLSeconds is the lifetime of a durable reservation token.
// It must be >= the idempotency window so a token is still readable across an
// ambiguous reserve's bounded read-back (and a client retry inside the same
// window). Defaults to 300s when no config is present (hand-built tests).
func (s *usageService) reservationTokenTTLSeconds() int64 {
	ttl := int64(config.MinimumIdempotencyTTLSeconds)
	if s != nil && s.cfg != nil && int64(s.cfg.IdempotencyTTLSeconds) > ttl {
		ttl = int64(s.cfg.IdempotencyTTLSeconds)
	}
	return ttl
}

// refundUsage reverses both reservations made for one POST as a single
// corrective operation. The production relay path must use this bundle:
// separately refunding messages and bytes leaves a process-crash window in
// which only one meter is corrected.
func (s *usageService) refundUsage(_ context.Context, messageRes, bytesRes *usageReservation) error {
	if s == nil {
		return nil
	}
	messageActive := !messageRes.empty()
	bytesActive := !bytesRes.empty()
	if !messageActive && !bytesActive {
		return nil
	}
	if (messageActive && messageRes.Ambiguous) || (bytesActive && bytesRes.Ambiguous) {
		return errRefundSkippedAmbiguous
	}

	userID, day := "", ""
	if messageActive {
		userID, day = messageRes.UserID, messageRes.Day
	}
	if bytesActive {
		if userID == "" {
			userID, day = bytesRes.UserID, bytesRes.Day
		} else if bytesRes.UserID != userID || bytesRes.Day != day {
			return &usageBackendError{Op: "refund_usage_bundle", Ambiguous: true, Err: errors.New("refund receipts do not share owner/day")}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), usageRecoveryTimeout)
	defer cancel()
	messageDelta, byteDelta := int64(0), int64(0)
	messageToken, byteToken := "", ""
	if messageActive {
		messageDelta, messageToken = messageRes.Delta, messageRes.Token
	}
	if bytesActive {
		byteDelta, byteToken = bytesRes.Delta, bytesRes.Token
	}
	refundID := usageRefundOutcomeID(userID, day, messageDelta, messageToken, byteDelta, byteToken)

	if s.redisClient != nil {
		if s.refundScript == nil || s.reserveClient == nil {
			return &usageBackendError{Op: "refund_usage_bundle", Err: errors.New("usage scripts not configured")}
		}
		persistSnapshot := messageActive && s.snapshots != nil
		persistFlag := "0"
		if persistSnapshot {
			persistFlag = "1"
		}
		result, err := s.refundScript.Run(ctx, s.reserveClient, []string{},
			userID, day,
			strconv.FormatInt(messageDelta, 10), messageToken, persistFlag,
			strconv.FormatInt(byteDelta, 10), byteToken,
			refundID, s.reservationTokenTTLSeconds(),
		).Result()
		if err != nil {
			if committed, readErr := s.refundOutcomeCommitted(refundID); committed {
				slog.Info("redis usage refund lost reply resolved from exact outcome", "user_id", userID, "day", day)
				return nil
			} else if readErr != nil {
				err = errors.Join(err, fmt.Errorf("read refund outcome: %w", readErr))
			}
			be := &usageBackendError{Op: "refund_usage_bundle", Ambiguous: classifyRedisError(err), Err: err}
			slog.Warn("redis usage refund bundle failed; charge may stand", "user_id", userID, "day", day, "ambiguous", be.Ambiguous, "err", err)
			return be
		}
		values, ok := result.([]interface{})
		if !ok || len(values) != 4 {
			parseErr := fmt.Errorf("unexpected refund reply: %v", result)
			if committed, readErr := s.refundOutcomeCommitted(refundID); committed {
				return nil
			} else if readErr != nil {
				parseErr = errors.Join(parseErr, fmt.Errorf("read refund outcome: %w", readErr))
			}
			return &usageBackendError{Op: "refund_usage_bundle", Ambiguous: true, Err: parseErr}
		}
		dailyCount, dErr := parseLuaInt(values[0])
		totalCount, tErr := parseLuaInt(values[1])
		version, vErr := parseLuaInt(values[2])
		bytesCount, bErr := parseLuaInt(values[3])
		if dErr != nil || tErr != nil || vErr != nil || bErr != nil ||
			dailyCount < 0 || totalCount < 0 || version < 0 || bytesCount < 0 ||
			dailyCount > maxUsageCounter || totalCount > maxUsageCounter || version > maxUsageCounter || bytesCount > maxUsageCounter ||
			dailyCount > totalCount || (messageActive && version <= 0) {
			parseErr := fmt.Errorf("invalid refund reply: %v", result)
			if committed, readErr := s.refundOutcomeCommitted(refundID); committed {
				return nil
			} else if readErr != nil {
				parseErr = errors.Join(parseErr, fmt.Errorf("read refund outcome: %w", readErr))
			}
			return &usageBackendError{Op: "refund_usage_bundle", Ambiguous: true, Err: parseErr}
		}
		if persistSnapshot {
			s.enqueuePersistedForcedSnapshot(usageSnapshotIntent{
				UserID: userID, Day: day, MessagesToday: dailyCount, TotalMessages: totalCount, Version: version,
			})
		}
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	s.pruneMemoryUsageLocked(now)
	if _, refunded := s.memoryRefundOutcomes[refundID]; refunded {
		return nil
	}
	// A missing outcome after the recovery window is not evidence that
	// this receipt has not already been credited.
	if (messageActive && !messageRes.memoryExpiresAt.After(now)) || (bytesActive && !bytesRes.memoryExpiresAt.After(now)) {
		return &usageBackendError{Op: "refund_usage_bundle", Ambiguous: true, Err: errors.New("memory reservation expired")}
	}
	if s.memoryMaxRefunds > 0 && len(s.memoryRefundOutcomes) >= s.memoryMaxRefunds {
		return &usageBackendError{Op: "memory_refund_capacity", Err: errors.New("in-memory refund outcome capacity reached")}
	}
	counter, ok := s.usageByUser[userID]
	if !ok {
		return nil
	}
	daily, found := s.dailyByUserDay[usageMemoryDayKey(userID, day)]
	if !found || (messageActive && !daily.MessagesInitialized) {
		return &usageBackendError{Op: "refund_usage_bundle_snapshot", Ambiguous: true, Err: errors.New("charged day no longer available in memory")}
	}
	if messageActive {
		daily.Count = max(0, daily.Count-messageDelta)
		counter.TotalMessages = max(0, counter.TotalMessages-messageDelta)
		counter.Version = usageVersionMemory(counter.Version, now)
	}
	if bytesActive {
		daily.AttachmentBytes = max(0, daily.AttachmentBytes-byteDelta)
	}

	if messageActive && s.dynamoClient != nil && s.usageDynamoTableName() != "" {
		if err := s.writeMemoryRefundSnapshotWithRetry(
			ctx, userID, day, daily.Count, counter.TotalMessages, counter.Version, now,
		); err != nil {
			return &usageBackendError{Op: "refund_usage_bundle_snapshot", Ambiguous: true, Err: err}
		}
	}
	s.saveMemoryUsageLocked(userID, day, counter, daily, now)
	expires := now.Add(s.memoryUsageRecoveryHorizon())
	s.memoryRefundOutcomes[refundID] = expires
	heap.Push(&s.memoryExpiries, usageExpiry{expireUsageRefund, refundID, expires})
	return nil
}

func usageRefundOutcomeID(userID, day string, messageDelta int64, messageToken string, byteDelta int64, byteToken string) string {
	digest := sha256.Sum256([]byte(strings.Join([]string{
		userID,
		day,
		strconv.FormatInt(messageDelta, 10),
		messageToken,
		strconv.FormatInt(byteDelta, 10),
		byteToken,
	}, "\x00")))
	return hex.EncodeToString(digest[:])
}

// refundOutcomeCommitted requires the exact bundle tombstone written last by
// the refund script. Reservation-token absence is not sufficient: tokens can
// expire or be deleted before a refund ever executes.
func (s *usageService) refundOutcomeCommitted(refundID string) (bool, error) {
	if s == nil || s.redisClient == nil || strings.TrimSpace(refundID) == "" {
		return false, nil
	}
	recoveryCtx, cancel := context.WithTimeout(context.Background(), usageRecoveryTimeout)
	defer cancel()
	raw, err := s.redisClient.Get(recoveryCtx, usageRefundOutcomeKeyPrefix+refundID).Result()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var values []float64
	if err := json.Unmarshal([]byte(raw), &values); err != nil || len(values) != 4 {
		if err == nil {
			err = fmt.Errorf("unexpected refund outcome length %d", len(values))
		}
		return false, err
	}
	for _, value := range values {
		if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || value > float64(maxUsageCounter) {
			return false, fmt.Errorf("invalid refund outcome value %v", value)
		}
	}
	return true, nil
}

// writeMemoryRefundSnapshotWithRetry is the production recovery path for the
// non-Redis backend. Total + per-day message counters and their versions are
// written by writeUsageSnapshotToDynamoAtomic in one UpdateItem, so a process
// cannot persist half of the correction. The detached caller context outlives
// the HTTP request and these bounded retries absorb transient Dynamo failures;
// a process crash after Dynamo accepts the UpdateItem is safe because the
// correction is already durable. Payload bytes are memory-only on this
// backend, so a process crash clears (rather than strands) that reservation.
func (s *usageService) writeMemoryRefundSnapshotWithRetry(
	ctx context.Context,
	userID, day string,
	messagesToday, totalMessages, version int64,
	updatedAt time.Time,
) error {
	backoff := usageRefundWriteBackoff
	var lastErr error
	for attempt := 1; attempt <= usageRefundWriteAttempts; attempt++ {
		lastErr = s.writeUsageSnapshotToDynamoAtomic(
			ctx, userID, day, messagesToday, totalMessages, version, updatedAt,
		)
		if lastErr == nil {
			return nil
		}
		if attempt == usageRefundWriteAttempts {
			break
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return fmt.Errorf("refund snapshot retry interrupted: %w", errors.Join(lastErr, ctx.Err()))
		case <-timer.C:
		}
		backoff *= 2
	}
	return fmt.Errorf("refund snapshot failed after %d attempts: %w", usageRefundWriteAttempts, lastErr)
}

func (s *usageService) refundMessage(ctx context.Context, res *usageReservation) error {
	return s.refundUsage(ctx, res, nil)
}

// tryConsumeAttachmentBytes atomically adds n payload bytes to the owner's
// daily meter unless the daily limit (0 = unlimited) would be exceeded. Same
// contract as tryConsumeMessage: a receipt on success, errUsageLimitExceeded
// (nothing charged), or a *usageBackendError. `token` lets an ambiguous
// reserve be resolved from the durable reservation outcome (review hardening
// round 4, P1 #3) instead of being assumed consumed: a recorded LIMITED
// becomes errUsageLimitExceeded (no relay), a recorded applied becomes a
// normal receipt, and an unreadable token fails closed with the error marked
// Ambiguous so the caller keeps its idempotency guard.
func (s *usageService) tryConsumeAttachmentBytes(ctx context.Context, userID string, n, limit int64, token string) (*usageReservation, int64, error) {
	chargeAt := time.Now().UTC()
	if s != nil {
		chargeAt = s.clock()
	}
	return s.tryConsumeAttachmentBytesAt(ctx, userID, n, limit, token, chargeAt)
}

func (s *usageService) tryConsumeAttachmentBytesAt(ctx context.Context, userID string, n, limit int64, token string, chargeAt time.Time) (*usageReservation, int64, error) {
	if s == nil || !isKnownUID(userID) || n <= 0 {
		return &usageReservation{}, 0, nil
	}
	if limit < 0 {
		limit = 0
	}
	if strings.TrimSpace(token) == "" {
		token = "internal:" + randomAttemptNonce() + ":b"
	}
	if chargeAt.IsZero() {
		chargeAt = s.clock()
	}
	day := usageDay(chargeAt)
	code, bytesToday, err := s.adjustAttachmentBytes(ctx, userID, day, n, limit, token)
	if err != nil {
		if !isAmbiguousUsageError(err) {
			return nil, 0, err
		}
		// Ambiguous round trip: resolve from the durable token.
		if token == "" {
			// No token (not the request path): legacy treat-as-consumed.
			return &usageReservation{UserID: userID, Day: day, Delta: n, Ambiguous: true}, 0, err
		}
		outcome, found := s.readReservationOutcome(ctx, token)
		if !found {
			// Unreadable: the reserve may have landed. Fail closed, keep the
			// guard (Ambiguous=true).
			return nil, 0, err
		}
		code, bytesToday = outcome.code, outcome.daily
	}
	if code == usageScriptCodeLimited {
		return nil, bytesToday, errUsageLimitExceeded
	}
	receipt := &usageReservation{UserID: userID, Day: day, Delta: n, Token: token}
	if s.redisClient == nil {
		receipt.memoryExpiresAt = s.clock().Add(s.memoryUsageRecoveryHorizon())
	}
	return receipt, bytesToday, nil
}

// refundAttachmentBytes reverses a tryConsumeAttachmentBytes reservation
// after a relay that failed outright. Targets the receipt's day; backend
// errors are logged and returned, never retried.
func (s *usageService) refundAttachmentBytes(ctx context.Context, res *usageReservation) error {
	return s.refundUsage(ctx, nil, res)
}

// adjustAttachmentBytes applies delta (positive reserve with optional
// limit, negative refund clamped at zero) to the given day's meter as one
// atomic step. Redis when configured (no memory fall back), else memory.
// `token` records a reserve's outcome under a readable key so an ambiguous
// reserve can be resolved (round 4, P1 #3); on a refund it names the charge
// whose recorded outcome is deleted (round 5, P1 #4).
func (s *usageService) adjustAttachmentBytes(ctx context.Context, userID, day string, delta, limit int64, token string) (code int64, bytesToday int64, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	now := s.clock()
	op := "reserve_bytes"
	if delta < 0 {
		op = "refund_bytes"
	}

	if s.redisClient != nil {
		if s.attachmentScript == nil || s.reserveClient == nil {
			return 0, 0, &usageBackendError{Op: op, Err: errors.New("usage scripts not configured")}
		}
		result, runErr := s.attachmentScript.Run(
			ctx, s.reserveClient,
			[]string{usageAttachmentDailyKey(userID, day)},
			strconv.FormatInt(delta, 10),
			strconv.FormatInt(limit, 10),
			strconv.FormatInt(int64(usageDailyKeyTTL/time.Second), 10),
			token,
			strconv.FormatInt(s.reservationTokenTTLSeconds(), 10),
		).Result()
		if runErr == nil {
			if values, ok := result.([]interface{}); ok && len(values) == 2 {
				c, cErr := parseLuaInt(values[0])
				b, bErr := parseLuaInt(values[1])
				if cErr == nil && bErr == nil && validAttachmentUsageOutcome(c, b) {
					return c, b, nil
				}
			}
			// The script ran (we got a reply) but the reply is unusable:
			// the write may have been applied, so this is ambiguous.
			be := &usageBackendError{Op: op, Ambiguous: true, Err: fmt.Errorf("unexpected attachment bytes lua result: %v", result)}
			slog.Warn("redis payload byte meter returned an unusable reply; failing closed", "user_id", userID, "err", be.Err)
			return 0, 0, be
		}
		be := &usageBackendError{Op: op, Ambiguous: classifyRedisError(runErr), Err: runErr}
		slog.Warn("redis payload byte meter update failed; failing closed", "user_id", userID, "op", op, "ambiguous", be.Ambiguous, "err", runErr)
		return 0, 0, be
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneMemoryUsageLocked(now)
	counter := s.usageByUser[userID]
	daily, found := s.dailyByUserDay[usageMemoryDayKey(userID, day)]
	if delta < 0 && !found {
		return usageScriptCodeCharged, 0, nil
	}
	if delta > 0 && limit > 0 && daily.AttachmentBytes+delta > limit {
		return usageScriptCodeLimited, daily.AttachmentBytes, nil
	}
	if err := s.ensureMemoryUsageCapacityLocked(userID, day); err != nil {
		return 0, daily.AttachmentBytes, err
	}
	daily.AttachmentBytes = max(0, daily.AttachmentBytes+delta)
	s.saveMemoryUsageLocked(userID, day, counter, daily, now)
	return usageScriptCodeCharged, daily.AttachmentBytes, nil
}
