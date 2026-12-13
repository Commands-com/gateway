package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// Forced usage snapshots (refunds; review hardening round 4 P2) used to be a
// single untracked goroutine with one attempt: a crash or a transient
// DynamoDB failure left DynamoDB overcounted indefinitely. Round 5 (P2 #6)
// routes them through a bounded retry queue and, when Redis is the usage
// backend, persists the intent under usageSnapshotPendingPrefix+<uid>:<day> BEFORE
// the write is attempted. The intent is cleared only after the write lands
// (or is dropped as stale by the version guard, which is equivalent: a newer
// snapshot is stored). The startup and periodic sweeps re-enqueue whatever is
// still pending, so the overcount is bounded by the sweep interval after
// DynamoDB recovers, not by the next sampled charge.

const (
	// usageSnapshotPendingPrefix namespaces persisted forced-snapshot intents
	// (one per owner+day; a newer version supersedes an older pending intent
	// for that same day without discarding another day's correction).
	usageSnapshotPendingPrefix = "gateway:usage:snapshot:pending:"
	// usageSnapshotQueueSize bounds the number of distinct owner/day keys in
	// the in-process queue. Repeated snapshots for the same key coalesce to the
	// newest version, so a hot account cannot consume the whole queue. When it
	// is full a durable intent is still persisted (Redis) and picked up by the
	// sweep; a sampled intent is best-effort and may be dropped.
	usageSnapshotQueueSize = 1024
	// usageSnapshotRetryAttempts bounds the attempts per dequeued intent.
	usageSnapshotRetryAttempts = 5
	// usageSnapshotWriteTimeout caps one DynamoDB attempt.
	usageSnapshotWriteTimeout = 5 * time.Second
)

var (
	// usageSnapshotRetryBackoff is the first retry delay (doubled per
	// attempt); usageSnapshotSweepInterval is how often pending intents are
	// re-enqueued. Package-level so tests can shorten them.
	usageSnapshotRetryBackoff  = 200 * time.Millisecond
	usageSnapshotSweepInterval = 5 * time.Minute
)

// usageSnapshotIntent is one forced snapshot to persist.
type usageSnapshotIntent struct {
	UserID        string `json:"user_id"`
	Day           string `json:"day"`
	MessagesToday int64  `json:"messages_today"`
	TotalMessages int64  `json:"total_messages"`
	Version       int64  `json:"version"`
}

type usageSnapshotWork struct {
	intent  usageSnapshotIntent
	durable bool
}

func usageSnapshotPendingKey(userID, day string) string {
	return usageSnapshotPendingPrefix + strings.TrimSpace(userID) + ":" + strings.TrimSpace(day)
}

// usageSnapshotQueue is the bounded, coalescing writer for sampled snapshots
// and the retry worker for durable forced snapshots.
type usageSnapshotQueue struct {
	svc  *usageService
	wake chan struct{}
	done chan struct{}

	mu       sync.Mutex
	pending  map[string]usageSnapshotWork
	capacity int

	startOnce sync.Once
	stopOnce  sync.Once
	wg        sync.WaitGroup
}

func newUsageSnapshotQueue(svc *usageService) *usageSnapshotQueue {
	return &usageSnapshotQueue{
		svc:      svc,
		wake:     make(chan struct{}, 1),
		done:     make(chan struct{}),
		pending:  make(map[string]usageSnapshotWork),
		capacity: usageSnapshotQueueSize,
	}
}

// start launches the worker and, with Redis configured, the pending-intent
// sweeper (one immediate drain, then periodic). Idempotent.
func (q *usageSnapshotQueue) start() {
	if q == nil {
		return
	}
	q.startOnce.Do(func() {
		q.wg.Add(1)
		go q.worker()
		if q.svc != nil && q.svc.redisClient != nil {
			q.wg.Add(1)
			go q.sweeper()
		}
	})
}

// stop halts the worker and sweeper. Idempotent.
func (q *usageSnapshotQueue) stop() {
	if q == nil {
		return
	}
	q.stopOnce.Do(func() { close(q.done) })
	q.wg.Wait()
}

func (q *usageSnapshotQueue) worker() {
	defer q.wg.Done()
	for {
		select {
		case <-q.done:
			return
		case <-q.wake:
			for {
				work, ok := q.pop()
				if !ok {
					break
				}
				q.process(work)
				select {
				case <-q.done:
					return
				default:
				}
			}
		}
	}
}

func usageSnapshotWorkKey(intent usageSnapshotIntent) string {
	return strings.TrimSpace(intent.UserID) + "\x00" + strings.TrimSpace(intent.Day)
}

// enqueue coalesces snapshots by owner/day. The newest version wins, while
// durability is sticky: if a persisted refund intent is superseded by a newer
// sampled charge, successfully writing the newer counters also satisfies (and
// clears) the older correction intent. One worker is the only Dynamo writer,
// so blocked writes cannot create an unbounded goroutine backlog.
func (q *usageSnapshotQueue) enqueue(intent usageSnapshotIntent, durable bool) bool {
	if q == nil || !isKnownUID(intent.UserID) || strings.TrimSpace(intent.Day) == "" {
		return false
	}
	key := usageSnapshotWorkKey(intent)
	q.mu.Lock()
	if current, ok := q.pending[key]; ok {
		if intent.Version > current.intent.Version {
			current.intent = intent
		}
		current.durable = current.durable || durable
		q.pending[key] = current
		q.mu.Unlock()
		q.signal()
		return true
	}
	capacity := q.capacity
	if capacity <= 0 {
		capacity = usageSnapshotQueueSize
	}
	if len(q.pending) >= capacity {
		if durable {
			// Durable work gets priority over sampled work. Evicting a sampled
			// snapshot is safe: a later sampling boundary will refresh it.
			for candidate, work := range q.pending {
				if !work.durable {
					delete(q.pending, candidate)
					break
				}
			}
		}
		if len(q.pending) >= capacity {
			q.mu.Unlock()
			return false
		}
	}
	q.pending[key] = usageSnapshotWork{intent: intent, durable: durable}
	q.mu.Unlock()
	q.signal()
	return true
}

func (q *usageSnapshotQueue) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// pop gives durable corrections priority, then returns any sampled item. Map
// order is deliberately irrelevant because Dynamo's version guards impose the
// final order for different keys and enqueue coalesces versions of one key.
func (q *usageSnapshotQueue) pop() (usageSnapshotWork, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for key, work := range q.pending {
		if work.durable {
			delete(q.pending, key)
			return work, true
		}
	}
	for key, work := range q.pending {
		delete(q.pending, key)
		return work, true
	}
	return usageSnapshotWork{}, false
}

func (q *usageSnapshotQueue) sweeper() {
	defer q.wg.Done()
	// Startup drain: intents left by a previous process.
	q.drainPending()
	ticker := time.NewTicker(usageSnapshotSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-q.done:
			return
		case <-ticker.C:
			q.drainPending()
		}
	}
}

// enqueueForcedSnapshot persists the intent (Redis) and queues it for the
// worker. A full queue is logged; the persisted intent is drained later.
func (s *usageService) enqueueForcedSnapshot(intent usageSnapshotIntent) {
	s.enqueueForcedSnapshotInternal(intent, true)
}

// enqueuePersistedForcedSnapshot queues an intent that the Redis refund Lua
// already wrote atomically with the counter correction.
func (s *usageService) enqueuePersistedForcedSnapshot(intent usageSnapshotIntent) {
	s.enqueueForcedSnapshotInternal(intent, false)
}

func (s *usageService) enqueueForcedSnapshotInternal(intent usageSnapshotIntent, persist bool) {
	if s == nil || s.snapshots == nil {
		return
	}
	s.snapshots.start()
	if persist {
		s.persistPendingSnapshot(context.Background(), intent)
	}
	if !s.snapshots.enqueue(intent, true) {
		slog.Warn("usage snapshot queue full; pending intent left for the sweep",
			"user_id", intent.UserID, "version", intent.Version)
	}
}

// enqueueSampledSnapshot is best-effort but bounded. Unlike the old
// goroutine-per-boundary path, a blocked Dynamo writer leaves at most one
// coalesced item per owner/day and never increases write concurrency.
func (s *usageService) enqueueSampledSnapshot(intent usageSnapshotIntent) {
	if s == nil || s.snapshots == nil {
		return
	}
	s.snapshots.start()
	if !s.snapshots.enqueue(intent, false) {
		slog.Warn("sampled usage snapshot queue full; snapshot dropped until a later boundary",
			"user_id", intent.UserID, "day", intent.Day, "version", intent.Version)
	}
}

// luaPersistPendingSnapshot stores the intent unless a pending intent with a
// version >= the new one is already recorded. Returns 1 when stored.
var luaPersistPendingSnapshot = redis.NewScript(`
local key = KEYS[1]
local newVersion = tonumber(ARGV[2])
local existing = redis.call('GET', key)
if existing then
  local ok, cur = pcall(cjson.decode, existing)
  if ok and type(cur) == 'table' and tonumber(cur.version) and tonumber(cur.version) >= newVersion then
    return 0
  end
end
-- Corrective intents have no TTL. They are the write-ahead record for a
-- refund and are deleted only after DynamoDB accepted (or superseded) it.
redis.call('SET', key, ARGV[1])
return 1
`)

// luaClearPendingSnapshot deletes the intent only if its version is <= the
// version that was just persisted (a newer pending intent stays).
var luaClearPendingSnapshot = redis.NewScript(`
local key = KEYS[1]
local doneVersion = tonumber(ARGV[1])
local existing = redis.call('GET', key)
if not existing then return 0 end
local ok, cur = pcall(cjson.decode, existing)
if ok and type(cur) == 'table' and tonumber(cur.version) and tonumber(cur.version) > doneVersion then
  return 0
end
redis.call('DEL', key)
return 1
`)

// persistPendingSnapshot records the intent in Redis (no-op without Redis).
// Failures are logged: the in-process retry still runs, and the next forced
// snapshot or sampled charge re-persists the counters.
func (s *usageService) persistPendingSnapshot(ctx context.Context, intent usageSnapshotIntent) {
	if s == nil || s.redisClient == nil || !isKnownUID(intent.UserID) {
		return
	}
	blob, err := json.Marshal(intent)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := luaPersistPendingSnapshot.Run(ctx, s.redisClient, []string{usageSnapshotPendingKey(intent.UserID, intent.Day)},
		blob, intent.Version).Err(); err != nil {
		slog.Warn("failed to persist pending usage snapshot intent", "user_id", intent.UserID, "version", intent.Version, "err", err)
	}
}

// clearPendingSnapshot removes the intent once its snapshot landed (or was
// superseded), unless a newer intent is pending.
func (s *usageService) clearPendingSnapshot(ctx context.Context, intent usageSnapshotIntent) {
	if s == nil || s.redisClient == nil || !isKnownUID(intent.UserID) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := luaClearPendingSnapshot.Run(ctx, s.redisClient, []string{usageSnapshotPendingKey(intent.UserID, intent.Day)}, intent.Version).Err(); err != nil {
		slog.Warn("failed to clear pending usage snapshot intent", "user_id", intent.UserID, "version", intent.Version, "err", err)
	}
}

// process writes one intent. Durable corrections receive bounded retries and
// remain in Redis for the sweep on exhaustion. Sampled work gets one
// best-effort attempt so it cannot delay a queued correction for a full retry
// cycle.
func (q *usageSnapshotQueue) process(work usageSnapshotWork) {
	intent := work.intent
	backoff := usageSnapshotRetryBackoff
	var lastErr error
	attempts := 1
	if work.durable {
		attempts = usageSnapshotRetryAttempts
	}
	for attempt := 1; attempt <= attempts; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), usageSnapshotWriteTimeout)
		err := q.svc.writeUsageSnapshotToDynamo(ctx, intent.UserID, intent.Day, intent.MessagesToday, intent.TotalMessages, intent.Version, time.Now().UTC())
		cancel()
		if err == nil {
			if work.durable {
				q.svc.clearPendingSnapshot(context.Background(), intent)
			}
			return
		}
		lastErr = err
		if attempt == attempts {
			break
		}
		select {
		case <-q.done:
			slog.Warn("usage snapshot retry interrupted by shutdown; intent left pending",
				"user_id", intent.UserID, "version", intent.Version, "err", err)
			return
		case <-time.After(backoff):
		}
		backoff *= 2
	}
	if !work.durable {
		slog.Warn("failed to persist sampled usage snapshot; a later boundary will retry",
			"user_id", intent.UserID, "day", intent.Day, "daily", intent.MessagesToday,
			"total", intent.TotalMessages, "version", intent.Version, "err", lastErr)
		return
	}
	slog.Warn("failed to persist forced usage snapshot after retries; intent left pending for the sweep",
		"user_id", intent.UserID, "day", intent.Day, "daily", intent.MessagesToday, "total", intent.TotalMessages,
		"version", intent.Version, "attempts", usageSnapshotRetryAttempts, "err", lastErr)
}

// drainPending re-enqueues every persisted intent (Redis only). Safe to call
// at any time; a duplicate enqueue is harmless (version-guarded write, and
// the clear is version-checked).
func (q *usageSnapshotQueue) drainPending() int {
	if q == nil || q.svc == nil || q.svc.redisClient == nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	enqueued := 0
	var cursor uint64
	for {
		keys, next, err := q.svc.redisClient.Scan(ctx, cursor, usageSnapshotPendingPrefix+"*", 200).Result()
		if err != nil {
			slog.Warn("pending usage snapshot scan failed", "err", err)
			return enqueued
		}
		for _, key := range keys {
			raw, err := q.svc.redisClient.Get(ctx, key).Result()
			if err != nil {
				if !errors.Is(err, redis.Nil) {
					slog.Warn("pending usage snapshot read failed", "key", key, "err", err)
				}
				continue
			}
			var intent usageSnapshotIntent
			if err := json.Unmarshal([]byte(raw), &intent); err != nil || !isKnownUID(intent.UserID) {
				// This key is the write-ahead record for a correction whose Redis
				// counters may already have changed. Never erase an unreadable intent
				// automatically: retaining it fails closed and leaves evidence for an
				// operator (or a future decoder) to reconcile.
				slog.Error("pending usage snapshot intent unreadable; retaining for manual reconciliation", "key", key, "err", err)
				continue
			}
			if q.enqueue(intent, true) {
				enqueued++
			} else {
				slog.Warn("usage snapshot queue full during sweep; remaining intents wait for the next sweep")
				return enqueued
			}
		}
		if next == 0 {
			return enqueued
		}
		cursor = next
	}
}
