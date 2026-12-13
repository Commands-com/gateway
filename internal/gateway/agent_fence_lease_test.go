package gateway

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

type agentFenceAcquireOutcomeHook struct {
	mu          sync.Mutex
	injected    bool
	returnFalse bool
	cancel      context.CancelFunc
}

type redisEvalCounterHook struct {
	mu    sync.Mutex
	count int
}

func (h *redisEvalCounterHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *redisEvalCounterHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *redisEvalCounterHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		name := strings.ToLower(cmd.Name())
		if name == "eval" || name == "evalsha" {
			h.mu.Lock()
			h.count++
			h.mu.Unlock()
		}
		return next(ctx, cmd)
	}
}
func (h *redisEvalCounterHook) reset() {
	h.mu.Lock()
	h.count = 0
	h.mu.Unlock()
}
func (h *redisEvalCounterHook) value() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.count
}

func newTestRedisStateStore(t *testing.T, rdb *redis.Client) *RedisStateStore {
	t.Helper()
	store := NewRedisStateStore(rdb)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func (h *agentFenceAcquireOutcomeHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *agentFenceAcquireOutcomeHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *agentFenceAcquireOutcomeHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		if err != nil {
			return err
		}
		args := cmd.Args()
		if len(args) < 2 {
			return nil
		}
		scriptID := fmt.Sprint(args[1])
		isAcquire := scriptID == luaAcquireAgentFenceWithIntent.Hash() ||
			strings.Contains(scriptID, "local intentRaw = redis.call('GET', KEYS[3])")
		if !isAcquire {
			return nil
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.injected {
			return nil
		}
		h.injected = true
		if h.cancel != nil {
			h.cancel()
		}
		if h.returnFalse {
			if resultCmd, ok := cmd.(*redis.Cmd); ok {
				resultCmd.SetVal(int64(0))
			}
			return nil
		}
		return errors.New("injected lost fence-acquire reply")
	}
}

type agentFenceRegistrationErrorHook struct{}

func (h *agentFenceRegistrationErrorHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *agentFenceRegistrationErrorHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *agentFenceRegistrationErrorHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		if err != nil {
			return err
		}
		args := cmd.Args()
		if len(args) < 2 {
			return nil
		}
		scriptID := fmt.Sprint(args[1])
		if scriptID != luaRegisterAgentFenceAttempt.Hash() && !strings.Contains(scriptID, "redis.call('HGETALL', KEYS[1])") {
			return nil
		}
		return errors.New("injected lost fence-registration reply")
	}
}

type agentFenceCancelUntilDrainHook struct {
	drain <-chan struct{}
}

func (h *agentFenceCancelUntilDrainHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *agentFenceCancelUntilDrainHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *agentFenceCancelUntilDrainHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		args := cmd.Args()
		if len(args) >= 2 {
			scriptID := fmt.Sprint(args[1])
			isCancel := scriptID == luaCancelAgentFenceAcquire.Hash() ||
				(strings.Contains(scriptID, "redis.call('HDEL', KEYS[2], ARGV[1])") && strings.Contains(scriptID, "return 1"))
			if isCancel {
				select {
				case <-h.drain:
				default:
					return errors.New("injected cleanup outage before drain")
				}
			}
		}
		return next(ctx, cmd)
	}
}

type agentFenceReleaseErrorHook struct {
	mu       sync.Mutex
	injected bool
}

type agentFenceClaimCommitLossHook struct {
	rdb      *redis.Client
	deviceID string
	mu       sync.Mutex
	injected bool
}

func (h *agentFenceClaimCommitLossHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *agentFenceClaimCommitLossHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *agentFenceClaimCommitLossHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		if err != nil {
			return err
		}
		args := cmd.Args()
		if len(args) < 2 {
			return nil
		}
		scriptID := fmt.Sprint(args[1])
		if scriptID != luaClaimAgentOwnership.Hash() && !strings.Contains(scriptID, "return prev") {
			return nil
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.injected {
			return nil
		}
		h.injected = true
		return h.rdb.Set(context.Background(), rKeyAgentFence+h.deviceID, "successor-fence-token", time.Minute).Err()
	}
}

func (h *agentFenceReleaseErrorHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *agentFenceReleaseErrorHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *agentFenceReleaseErrorHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		err := next(ctx, cmd)
		if err != nil {
			return err
		}
		args := cmd.Args()
		if len(args) < 2 {
			return nil
		}
		scriptID := fmt.Sprint(args[1])
		isRelease := scriptID == luaReleaseAgentFence.Hash() || strings.Contains(scriptID, "redis.call('DEL', KEYS[1])")
		if !isRelease {
			return nil
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.injected {
			return nil
		}
		h.injected = true
		return errors.New("injected lost fence-release reply")
	}
}

func TestInMemoryAgentFenceLeaseReportsReleaseValidity(t *testing.T) {
	store := NewInMemoryStateStore()
	lease, err := store.acquireAgentFenceToken(context.Background(), "memory-lease-device")
	if err != nil {
		t.Fatal(err)
	}
	if err := lease.Check(context.Background()); err != nil {
		t.Fatalf("live lease check: %v", err)
	}
	select {
	case <-lease.Lost():
		t.Fatal("live in-memory lease reported loss")
	default:
	}
	if held, err := lease.Release(); err != nil || !held {
		t.Fatalf("release: held=%v err=%v", held, err)
	}
	if held, err := lease.Release(); err != nil || !held {
		t.Fatalf("idempotent release: held=%v err=%v", held, err)
	}
	select {
	case <-lease.Lost():
		t.Fatal("normal release must not masquerade as lease loss")
	default:
	}
	if err := lease.Check(context.Background()); !errors.Is(err, ErrAgentOwnershipFenceLost) {
		t.Fatalf("check after release: want ErrAgentOwnershipFenceLost, got %v", err)
	}
}

func TestRedisStateStoreCloseOwnsDerivedClientsOnly(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	stateRDB := store.rdb
	fenceRDB := store.agentFenceRDB
	if err := store.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("idempotent close: %v", err)
	}
	if err := fenceRDB.Ping(context.Background()).Err(); err == nil {
		t.Fatal("store-owned fence client remained usable after Close")
	}
	if err := stateRDB.Ping(context.Background()).Err(); err == nil {
		t.Fatal("store-owned state client remained usable after Close")
	}
	if err := rdb.Ping(context.Background()).Err(); err != nil {
		t.Fatalf("Close also closed externally owned base client: %v", err)
	}
}

func TestRedisLifecycleMutationScriptsUseAtMostOnceClient(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	ctx := context.Background()
	const deviceID = "event-client-device"
	const sessionID = "event-client-session"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	if created, err := store.CreateSession(ctx, &sessionState{
		SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", Status: "pending_agent_ack", Version: 1,
	}); err != nil || !created {
		t.Fatalf("create session: created=%v err=%v", created, err)
	}

	retrying := &redisEvalCounterHook{}
	atMostOnce := &redisEvalCounterHook{}
	store.rdb.AddHook(retrying)
	store.agentFenceRDB.AddHook(atMostOnce)
	if _, err := store.AppendSessionEvent(ctx, sessionID, []byte(`{"type":"lifecycle"}`), 16); err != nil {
		t.Fatal(err)
	}
	if retrying.value() != 0 || atMostOnce.value() == 0 {
		t.Fatalf("generic lifecycle mutation used wrong Redis client: retrying evals=%d at-most-once evals=%d", retrying.value(), atMostOnce.value())
	}

	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node", "conn", time.Minute); err != nil {
		t.Fatal(err)
	}
	lease, valid, err := store.AcquireAgentOwnershipFence(ctx, deviceID, "owner", "node", "conn")
	if err != nil || !valid {
		t.Fatalf("acquire fence: valid=%v err=%v", valid, err)
	}
	defer func() { _, _ = lease.Release() }()
	retrying.reset()
	atMostOnce.reset()
	_, _, err = store.UpdateSessionAndAppendLifecycleEventFenced(
		ctx, sessionID, deviceID, []byte(`{"type":"session.handshake.ack"}`), 16,
		"owner", "", "node", "conn", lease.Token(),
		func(sess *sessionState) error {
			sess.Status = "agent_acknowledged"
			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if retrying.value() != 0 || atMostOnce.value() == 0 {
		t.Fatalf("atomic handshake mutation used wrong Redis client: retrying evals=%d at-most-once evals=%d", retrying.value(), atMostOnce.value())
	}
}

func TestLifecycleEventAttemptTokenIsExactAndDoesNotCollapseEqualEvents(t *testing.T) {
	runForEachStore(t, "LifecycleAttemptToken", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const deviceID = "lifecycle-token-device"
		const sessionID = "lifecycle-token-session"
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, &sessionState{
			SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", Status: "agent_acknowledged", Version: 1,
		}); err != nil || !created {
			t.Fatalf("create session: created=%v err=%v", created, err)
		}
		if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node", "conn", time.Minute); err != nil {
			t.Fatal(err)
		}
		lease, valid, err := store.AcquireAgentOwnershipFence(ctx, deviceID, "owner", "node", "conn")
		if err != nil || !valid {
			t.Fatalf("acquire fence: valid=%v err=%v", valid, err)
		}
		defer func() { _, _ = lease.Release() }()
		payload := []byte(`{"type":"session.cancelled","reason":"idle_timeout"}`)
		if _, err := store.AppendLifecycleSessionEventFenced(ctx, sessionID, deviceID, payload, 16, "owner", "node", "conn", lease.Token(), ""); !errors.Is(err, ErrIdempotencyAttemptMismatch) {
			t.Fatalf("empty attempt token: want ErrIdempotencyAttemptMismatch, got %v", err)
		}
		first, err := store.AppendLifecycleSessionEventFenced(ctx, sessionID, deviceID, payload, 16, "owner", "node", "conn", lease.Token(), "attempt-one")
		if err != nil || first.ID == "" {
			t.Fatalf("first append: event=%+v err=%v", first, err)
		}
		retry, err := store.AppendLifecycleSessionEventFenced(ctx, sessionID, deviceID, payload, 16, "owner", "node", "conn", lease.Token(), "attempt-one")
		if err != nil || retry.ID != first.ID {
			t.Fatalf("same-attempt retry: first=%+v retry=%+v err=%v", first, retry, err)
		}
		if _, err := store.AppendLifecycleSessionEventFenced(ctx, sessionID, deviceID, []byte("different"), 16, "owner", "node", "conn", lease.Token(), "attempt-one"); !errors.Is(err, ErrIdempotencyAttemptMismatch) {
			t.Fatalf("same token with different payload: want ErrIdempotencyAttemptMismatch, got %v", err)
		}
		second, err := store.AppendLifecycleSessionEventFenced(ctx, sessionID, deviceID, payload, 16, "owner", "node", "conn", lease.Token(), "attempt-two")
		if err != nil || second.ID == "" || second.ID == first.ID {
			t.Fatalf("distinct equal-payload attempt collapsed: first=%+v second=%+v err=%v", first, second, err)
		}
		events, err := store.ListSessionEvents(ctx, sessionID)
		if err != nil || len(events) != 2 {
			t.Fatalf("attempt backlog: events=%+v err=%v", events, err)
		}
	})
}

func TestRedisAgentFenceLossIsProactiveAndStaleClaimCannotCommit(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	store.agentFenceLeaseTTL = 250 * time.Millisecond
	store.agentFenceRenewEvery = 20 * time.Millisecond
	store.agentFenceRetryDelay = time.Millisecond
	ctx := context.Background()
	const deviceID = "redis-lost-fence-device"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}

	lease, err := store.acquireRedisAgentFence(ctx, deviceID)
	if err != nil {
		t.Fatal(err)
	}
	// Model a successor that acquired the Redis mutex after this holder was
	// paused past its TTL, and then committed a new connection generation.
	if err := rdb.Set(ctx, lease.key, "successor-token", time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	if err := rdb.Set(ctx, rKeyAgentOwner+deviceID, "node-b:conn-b", time.Minute).Err(); err != nil {
		t.Fatal(err)
	}

	_, err = luaClaimAgentOwnership.Run(ctx, rdb,
		[]string{rKeyAgentOwner + deviceID, rKeyDevice + deviceID, lease.key, lease.registryKey},
		"node-a:conn-a", time.Minute.Milliseconds(), "owner", lease.token,
	).Result()
	if err == nil || !strings.Contains(err.Error(), "agent_fence_lost") {
		t.Fatalf("stale claim was not rejected by the atomic fence token: %v", err)
	}
	owner, err := rdb.Get(ctx, rKeyAgentOwner+deviceID).Result()
	if err != nil || owner != "node-b:conn-b" {
		t.Fatalf("stale claim overwrote successor: owner=%q err=%v", owner, err)
	}

	select {
	case <-lease.Lost():
	case <-time.After(time.Second):
		t.Fatal("renewal loop did not proactively report the replaced token")
	}
	if err := lease.Err(); !errors.Is(err, ErrAgentOwnershipFenceLost) {
		t.Fatalf("loss cause: want ErrAgentOwnershipFenceLost, got %v", err)
	}
	if held, err := lease.Release(); held || !errors.Is(err, ErrAgentOwnershipFenceLost) {
		t.Fatalf("lost release: held=%v err=%v", held, err)
	}
	fenceToken, err := rdb.Get(ctx, lease.key).Result()
	if err != nil || fenceToken != "successor-token" {
		t.Fatalf("stale release removed successor token: token=%q err=%v", fenceToken, err)
	}
}

func TestRedisAgentFenceCancelsTokenAfterLostAcquireReply(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	ctx := context.Background()
	const deviceID = "redis-ambiguous-setnx-device"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node", "conn", time.Minute); err != nil {
		t.Fatal(err)
	}
	hook := &agentFenceAcquireOutcomeHook{}
	store.agentFenceRDB.AddHook(hook)
	lease, valid, err := store.AcquireAgentOwnershipFence(ctx, deviceID, "owner", "node", "conn")
	if err == nil || valid || lease != nil {
		t.Fatalf("ambiguous acquire must cancel instead of adopting: lease=%v valid=%v err=%v", lease, valid, err)
	}
	if exists, err := rdb.Exists(ctx, rKeyAgentFence+deviceID).Result(); err != nil || exists != 0 {
		t.Fatalf("cancelled ambiguous acquire left a fence: exists=%d err=%v", exists, err)
	}
	if fields, err := rdb.HLen(ctx, rKeyAgentFenceRegistry+deviceID).Result(); err != nil || fields != 0 {
		t.Fatalf("cancelled ambiguous acquire left a registry field: fields=%d err=%v", fields, err)
	}
}

func TestRedisAgentFenceAdoptsSelfTokenAfterRetriedSetNXReturnsFalse(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	ctx := context.Background()
	const deviceID = "redis-false-setnx-device"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node", "conn", time.Minute); err != nil {
		t.Fatal(err)
	}
	store.agentFenceRDB.AddHook(&agentFenceAcquireOutcomeHook{returnFalse: true})
	lease, valid, err := store.AcquireAgentOwnershipFence(ctx, deviceID, "owner", "node", "conn")
	if err != nil || !valid || lease == nil {
		t.Fatalf("self-contended false SET NX was not reconciled: lease=%v valid=%v err=%v", lease, valid, err)
	}
	if held, err := lease.Release(); err != nil || !held {
		t.Fatalf("release reconciled false-result lease: held=%v err=%v", held, err)
	}
	// Successful no-retry acquisitions and normal releases remove their exact
	// registry field and create no per-attempt keys.
	fields, err := rdb.HLen(ctx, rKeyAgentFenceRegistry+deviceID).Result()
	if err != nil || fields != 0 {
		t.Fatalf("normal release left registry artifacts: fields=%d err=%v", fields, err)
	}
}

func TestRedisAgentFenceReleaseCleanupAmbiguityPreservesFinalValidity(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	ctx := context.Background()
	const deviceID = "redis-release-cleanup-ambiguity-device"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node", "conn", time.Minute); err != nil {
		t.Fatal(err)
	}
	lease, valid, err := store.AcquireAgentOwnershipFence(ctx, deviceID, "owner", "node", "conn")
	if err != nil || !valid || lease == nil {
		t.Fatalf("acquire: lease=%v valid=%v err=%v", lease, valid, err)
	}
	store.agentFenceRDB.AddHook(&agentFenceReleaseErrorHook{})
	if held, releaseErr := lease.Release(); releaseErr != nil || !held {
		t.Fatalf("cleanup-only ambiguity changed final validity: held=%v err=%v", held, releaseErr)
	}
	if exists, err := rdb.Exists(ctx, rKeyAgentFence+deviceID).Result(); err != nil || exists != 0 {
		t.Fatalf("committed cleanup was not visible: exists=%d err=%v", exists, err)
	}
}

func TestRedisClaimAgentOwnershipFailsClosedWhenFinalFenceIsLost(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	ctx := context.Background()
	const deviceID = "redis-claim-final-fence-loss-device"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node-old", "conn-old", time.Minute); err != nil {
		t.Fatalf("claim old generation: %v", err)
	}
	store.agentFenceRDB.AddHook(&agentFenceClaimCommitLossHook{rdb: rdb, deviceID: deviceID})
	prevNode, prevConn, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node-new", "conn-new", time.Minute)
	if !errors.Is(err, ErrAgentOwnershipFenceLost) {
		t.Fatalf("claim after commit-time fence loss: previous=%s:%s err=%v", prevNode, prevConn, err)
	}
	if prevNode != "" || prevConn != "" {
		t.Fatalf("failed claim exposed successful previous owner: %s:%s", prevNode, prevConn)
	}
	nodeID, connID, found, ownerErr := store.GetAgentOwner(ctx, deviceID)
	if ownerErr != nil || !found || nodeID != "node-new" || connID != "conn-new" {
		t.Fatalf("committed owner readback: found=%v owner=%s:%s err=%v", found, nodeID, connID, ownerErr)
	}
	if token, tokenErr := rdb.Get(ctx, rKeyAgentFence+deviceID).Result(); tokenErr != nil || token != "successor-fence-token" {
		t.Fatalf("failed release removed successor fence: token=%q err=%v", token, tokenErr)
	}
}

func TestInMemoryClaimAgentOwnershipFailsClosedOnAccountChangeBeforeRelease(t *testing.T) {
	store := NewInMemoryStateStore()
	ctx := context.Background()
	const deviceID = "memory-claim-final-account-change-device"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner-a"}); err != nil {
		t.Fatal(err)
	}
	prevNode, prevConn, err := store.claimAgentOwnership(ctx, deviceID, "owner-a", "node-new", "conn-new", func() {
		if updateErr := store.UpdateDeviceIdentity(ctx, deviceID, func(dev *deviceRecord) {
			dev.OwnerUID = "owner-b"
		}); updateErr != nil {
			t.Errorf("transfer account before final release: %v", updateErr)
		}
	})
	if !errors.Is(err, ErrAgentOwnershipLost) {
		t.Fatalf("claim after account change: previous=%s:%s err=%v", prevNode, prevConn, err)
	}
	if prevNode != "" || prevConn != "" {
		t.Fatalf("failed claim exposed successful previous owner: %s:%s", prevNode, prevConn)
	}
}

func TestRedisFenceAcquireCancelOrdersLateAcquire(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	ctx := context.Background()
	const (
		deviceID = "redis-delayed-cleanup-device"
		token    = "delayed-ambiguous-token"
	)
	key := rKeyAgentFence + deviceID
	registryKey := rKeyAgentFenceRegistry + deviceID
	registryTTL := agentFenceRegistryTTL(time.Second)
	if registered, err := luaRegisterAgentFenceAttempt.Run(ctx, store.agentFenceRDB, []string{registryKey}, token, redisAgentFenceRegistryMaxFields, registryTTL.Milliseconds()).Int64(); err != nil || registered != 1 {
		t.Fatalf("register acquire attempt: registered=%d err=%v", registered, err)
	}
	confirmed, err := store.cancelAmbiguousAgentFenceAcquire(ctx, key, registryKey, token, time.Second, 10*time.Millisecond)
	if err != nil || !confirmed {
		t.Fatalf("cancel acquire attempt: confirmed=%v err=%v", confirmed, err)
	}
	// Model the original acquire arriving after cancellation on an old
	// connection. A missing registry field permanently refuses it.
	outcome, err := luaAcquireAgentFenceWithIntent.Run(ctx, rdb, []string{key, registryKey, rKeyAgentFenceIntent + deviceID}, token, time.Second.Milliseconds(), registryTTL.Milliseconds(), "", agentFenceIntentTTL().Milliseconds()).Int64()
	if err != nil || outcome != -1 {
		t.Fatalf("late acquire after cancel: outcome=%d err=%v", outcome, err)
	}
	if exists, err := rdb.Exists(ctx, key).Result(); err != nil || exists != 0 {
		t.Fatalf("late acquire recreated cancelled fence: exists=%d err=%v", exists, err)
	}
}

func TestRedisFenceRegistryExpiryRejectsArbitrarilyDelayedAcquire(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	ctx := context.Background()
	const deviceID = "redis-expired-registry-device"
	const token = "expired-registry-token"
	key := rKeyAgentFence + deviceID
	registryKey := rKeyAgentFenceRegistry + deviceID
	const registryTTL = 30 * time.Millisecond
	if registered, err := luaRegisterAgentFenceAttempt.Run(ctx, rdb, []string{registryKey}, token, redisAgentFenceRegistryMaxFields, registryTTL.Milliseconds()).Int64(); err != nil || registered != 1 {
		t.Fatalf("register: registered=%d err=%v", registered, err)
	}
	time.Sleep(50 * time.Millisecond)
	outcome, err := luaAcquireAgentFenceWithIntent.Run(ctx, store.agentFenceRDB, []string{key, registryKey, rKeyAgentFenceIntent + deviceID}, token, time.Second.Milliseconds(), time.Second.Milliseconds(), "", agentFenceIntentTTL().Milliseconds()).Int64()
	if err != nil || outcome != -1 {
		t.Fatalf("expired registry admitted delayed acquire: outcome=%d err=%v", outcome, err)
	}
	if exists, err := rdb.Exists(ctx, key).Result(); err != nil || exists != 0 {
		t.Fatalf("expired delayed acquire created fence: exists=%d err=%v", exists, err)
	}
}

func TestRedisFenceRegistrationAmbiguityHasBoundedCardinality(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	store.agentFenceRDB.AddHook(&agentFenceRegistrationErrorHook{})
	ctx := context.Background()
	const deviceID = "redis-registration-cap-device"
	for i := 0; i < redisAgentFenceRegistryMaxFields+20; i++ {
		lease, err := store.acquireRedisAgentFence(ctx, deviceID)
		if err == nil || lease != nil {
			t.Fatalf("ambiguous registration %d unexpectedly advanced to a lease: lease=%v err=%v", i, lease, err)
		}
	}
	registryKey := rKeyAgentFenceRegistry + deviceID
	fields, err := rdb.HLen(ctx, registryKey).Result()
	if err != nil || fields != redisAgentFenceRegistryMaxFields {
		t.Fatalf("registry cardinality: fields=%d want=%d err=%v", fields, redisAgentFenceRegistryMaxFields, err)
	}
	if keys, err := rdb.Keys(ctx, rKeyAgentFenceRegistry+deviceID+"*").Result(); err != nil || len(keys) != 1 {
		t.Fatalf("registration ambiguity created per-attempt keys: keys=%v err=%v", keys, err)
	}
	if exists, err := rdb.Exists(ctx, rKeyAgentFence+deviceID).Result(); err != nil || exists != 0 {
		t.Fatalf("ambiguous registration granted fence: exists=%d err=%v", exists, err)
	}
}

func TestRedisCanceledFenceContendersDoNotFillRegistry(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	store.agentFenceRetryDelay = 50 * time.Millisecond
	ctx := context.Background()
	const deviceID = "redis-cancelled-contenders-device"

	holder, err := store.acquireRedisAgentFence(ctx, deviceID)
	if err != nil {
		t.Fatalf("acquire holder: %v", err)
	}
	defer func() { _, _ = holder.Release() }()
	registryKey := rKeyAgentFenceRegistry + deviceID
	for i := 0; i < redisAgentFenceRegistryMaxFields+8; i++ {
		attemptCtx, cancel := context.WithTimeout(ctx, 15*time.Millisecond)
		lease, acquireErr := store.acquireRedisAgentFence(attemptCtx, deviceID)
		cancel()
		if lease != nil {
			_, _ = lease.Release()
			t.Fatalf("cancelled contender %d acquired behind live holder", i)
		}
		if !errors.Is(acquireErr, context.DeadlineExceeded) {
			t.Fatalf("cancelled contender %d: want deadline exceeded, got %v", i, acquireErr)
		}
		deadline := time.Now().Add(500 * time.Millisecond)
		for {
			fields, fieldErr := rdb.HLen(ctx, registryKey).Result()
			if fieldErr == nil && fields == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("cancelled contender %d leaked registry field after async cleanup: fields=%d err=%v", i, fields, fieldErr)
			}
			time.Sleep(time.Millisecond)
		}
	}
	if held, releaseErr := holder.Release(); releaseErr != nil || !held {
		t.Fatalf("release holder: held=%v err=%v", held, releaseErr)
	}
	if fields, err := rdb.HLen(ctx, registryKey).Result(); err != nil || fields != 0 {
		t.Fatalf("holder release left registry fields: fields=%d err=%v", fields, err)
	}
}

func TestRedisReconnectIntentBeatsOldGenerationReacquireLoop(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	store.agentFenceRetryDelay = time.Millisecond
	ctx := context.Background()
	const (
		deviceID = "redis-reconnect-intent-priority-device"
		ownerUID = "owner"
	)
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, ownerUID, "node-old", "conn-old", time.Minute); err != nil {
		t.Fatalf("claim old generation: %v", err)
	}
	holder, valid, err := store.AcquireAgentOwnershipFence(ctx, deviceID, ownerUID, "node-old", "conn-old")
	if err != nil || !valid || holder == nil {
		t.Fatalf("acquire old holder: lease=%v valid=%v err=%v", holder, valid, err)
	}
	defer func() { _, _ = holder.Release() }()

	claimCtx, cancelClaim := context.WithTimeout(ctx, 3*time.Second)
	defer cancelClaim()
	type claimResult struct {
		previousNode string
		previousConn string
		err          error
	}
	claimDone := make(chan claimResult, 1)
	go func() {
		prevNode, prevConn, claimErr := store.ClaimAgentOwnership(claimCtx, deviceID, ownerUID, "node-new", "conn-new", time.Minute)
		claimDone <- claimResult{previousNode: prevNode, previousConn: prevConn, err: claimErr}
	}()

	intentKey := rKeyAgentFenceIntent + deviceID
	deadline := time.Now().Add(time.Second)
	for {
		exists, existsErr := rdb.Exists(ctx, intentKey).Result()
		if existsErr != nil {
			t.Fatalf("read reconnect intent: %v", existsErr)
		}
		if exists == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("new generation did not install reconnect intent")
		}
		time.Sleep(time.Millisecond)
	}

	stopOld := make(chan struct{})
	oldWon := make(chan struct{}, 1)
	oldLoopDone := make(chan struct{})
	go func() {
		defer close(oldLoopDone)
		for {
			select {
			case <-stopOld:
				return
			default:
			}
			attemptCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
			lease, attemptValid, acquireErr := store.AcquireAgentOwnershipFence(attemptCtx, deviceID, ownerUID, "node-old", "conn-old")
			cancel()
			if lease != nil {
				_, _ = lease.Release()
			}
			if acquireErr == nil && attemptValid {
				select {
				case oldWon <- struct{}{}:
				default:
				}
				return
			}
			if acquireErr != nil && !errors.Is(acquireErr, ErrAgentOwnershipLost) &&
				!errors.Is(acquireErr, context.DeadlineExceeded) && !errors.Is(acquireErr, context.Canceled) {
				select {
				case oldWon <- struct{}{}:
				default:
				}
				return
			}
		}
	}()

	// Ensure both the reconnect and an ordinary old-generation operation are
	// registered behind the current holder before it drains.
	registryKey := rKeyAgentFenceRegistry + deviceID
	deadline = time.Now().Add(time.Second)
	for {
		fields, fieldErr := rdb.HLen(ctx, registryKey).Result()
		if fieldErr != nil {
			t.Fatalf("read fence registry: %v", fieldErr)
		}
		if fields >= 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiters did not register behind holder: fields=%d", fields)
		}
		time.Sleep(time.Millisecond)
	}
	if held, releaseErr := holder.Release(); releaseErr != nil || !held {
		t.Fatalf("release old holder: held=%v err=%v", held, releaseErr)
	}

	var result claimResult
	select {
	case result = <-claimDone:
	case <-time.After(2 * time.Second):
		t.Fatal("new generation claim did not win after current holder drained")
	}
	close(stopOld)
	select {
	case <-oldLoopDone:
	case <-time.After(time.Second):
		t.Fatal("old-generation reacquire loop did not stop")
	}
	select {
	case <-oldWon:
		t.Fatal("old generation reacquired while reconnect intent was waiting")
	default:
	}
	if result.err != nil || result.previousNode != "node-old" || result.previousConn != "conn-old" {
		t.Fatalf("new claim: previous=%s:%s err=%v", result.previousNode, result.previousConn, result.err)
	}
	nodeID, connID, found, err := store.GetAgentOwner(ctx, deviceID)
	if err != nil || !found || nodeID != "node-new" || connID != "conn-new" {
		t.Fatalf("durable owner after reconnect: found=%v owner=%s:%s err=%v", found, nodeID, connID, err)
	}
	if exists, err := rdb.Exists(ctx, intentKey).Result(); err != nil || exists != 0 {
		t.Fatalf("successful claim left reconnect intent: exists=%d err=%v", exists, err)
	}
}

func TestInMemoryReconnectIntentRejectsQueuedOldReacquire(t *testing.T) {
	store := NewInMemoryStateStore()
	ctx := context.Background()
	const (
		deviceID = "memory-reconnect-intent-priority-device"
		ownerUID = "owner"
	)
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, ownerUID, "node-old", "conn-old", time.Minute); err != nil {
		t.Fatalf("claim old generation: %v", err)
	}
	holder, valid, err := store.AcquireAgentOwnershipFence(ctx, deviceID, ownerUID, "node-old", "conn-old")
	if err != nil || !valid || holder == nil {
		t.Fatalf("acquire old holder: lease=%v valid=%v err=%v", holder, valid, err)
	}
	defer func() { _, _ = holder.Release() }()

	// Queue an ordinary old-generation waiter before the reconnect intent is
	// installed. This is the deterministic starvation ordering: without the
	// post-channel intent recheck, this waiter receives the token first.
	oldDone := make(chan error, 1)
	go func() {
		lease, oldValid, acquireErr := store.AcquireAgentOwnershipFence(ctx, deviceID, ownerUID, "node-old", "conn-old")
		if lease != nil {
			_, _ = lease.Release()
		}
		if acquireErr == nil && oldValid {
			oldDone <- errors.New("old generation reacquired")
			return
		}
		oldDone <- acquireErr
	}()
	deadline := time.Now().Add(time.Second)
	for {
		store.agentFenceMu.Lock()
		entry := store.agentFences[deviceID]
		refs := 0
		if entry != nil {
			refs = entry.refs
		}
		store.agentFenceMu.Unlock()
		if refs >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("old waiter did not queue behind holder: refs=%d", refs)
		}
		time.Sleep(time.Millisecond)
	}

	type claimResult struct {
		previousNode string
		previousConn string
		err          error
	}
	claimDone := make(chan claimResult, 1)
	go func() {
		prevNode, prevConn, claimErr := store.ClaimAgentOwnership(ctx, deviceID, ownerUID, "node-new", "conn-new", time.Minute)
		claimDone <- claimResult{previousNode: prevNode, previousConn: prevConn, err: claimErr}
	}()
	deadline = time.Now().Add(time.Second)
	for {
		store.agentFenceMu.Lock()
		intent := store.agentClaimIntents[deviceID]
		store.agentFenceMu.Unlock()
		if intent != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("new generation did not install reconnect intent")
		}
		time.Sleep(time.Millisecond)
	}

	if held, releaseErr := holder.Release(); releaseErr != nil || !held {
		t.Fatalf("release old holder: held=%v err=%v", held, releaseErr)
	}
	select {
	case oldErr := <-oldDone:
		if !errors.Is(oldErr, ErrAgentOwnershipLost) {
			t.Fatalf("queued old generation was not rejected by intent: %v", oldErr)
		}
	case <-time.After(time.Second):
		t.Fatal("queued old-generation acquisition did not finish")
	}
	select {
	case result := <-claimDone:
		if result.err != nil || result.previousNode != "node-old" || result.previousConn != "conn-old" {
			t.Fatalf("new claim: previous=%s:%s err=%v", result.previousNode, result.previousConn, result.err)
		}
	case <-time.After(time.Second):
		t.Fatal("new generation claim did not win after holder drained")
	}
}

func TestRedisStateStoreCloseWaitsForActiveFenceLease(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	lease, err := store.acquireRedisAgentFence(context.Background(), "redis-close-active-lease-device")
	if err != nil {
		t.Fatalf("acquire active lease: %v", err)
	}
	defer func() { _, _ = lease.Release() }()
	closeDone := make(chan error, 1)
	go func() { closeDone <- store.Close() }()
	select {
	case err := <-closeDone:
		t.Fatalf("Close returned while active lease could still use cloned client: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if held, releaseErr := lease.Release(); releaseErr != nil || !held {
		t.Fatalf("release during Close: held=%v err=%v", held, releaseErr)
	}
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close after release: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not finish after active lease released")
	}
	if err := rdb.Ping(context.Background()).Err(); err != nil {
		t.Fatalf("Close closed externally owned base client: %v", err)
	}
}

func TestRedisStateStoreCloseDrainsAdmittedFenceCleanup(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	ctx := context.Background()
	const deviceID = "redis-close-drain-device"
	const token = "close-drain-token"
	key := rKeyAgentFence + deviceID
	registryKey := rKeyAgentFenceRegistry + deviceID
	registryTTL := agentFenceRegistryTTL(time.Second)
	if registered, err := luaRegisterAgentFenceAttempt.Run(ctx, rdb, []string{registryKey}, token, redisAgentFenceRegistryMaxFields, registryTTL.Milliseconds()).Int64(); err != nil || registered != 1 {
		t.Fatalf("register: registered=%d err=%v", registered, err)
	}
	if acquired, err := luaAcquireAgentFenceWithIntent.Run(ctx, rdb, []string{key, registryKey, rKeyAgentFenceIntent + deviceID}, token, time.Second.Milliseconds(), registryTTL.Milliseconds(), "", agentFenceIntentTTL().Milliseconds()).Int64(); err != nil || acquired != 1 {
		t.Fatalf("acquire: acquired=%d err=%v", acquired, err)
	}
	store.agentFenceRDB.AddHook(&agentFenceCancelUntilDrainHook{drain: store.agentFenceCancelDrain})
	confirmed, err := store.cancelAmbiguousAgentFenceAcquire(ctx, key, registryKey, token, time.Second, time.Millisecond)
	if err == nil || confirmed {
		t.Fatalf("pre-drain cleanup unexpectedly confirmed: confirmed=%v err=%v", confirmed, err)
	}
	start := time.Now()
	if err := store.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if elapsed := time.Since(start); elapsed > redisAgentFenceCloseDrainTimeout {
		t.Fatalf("close exceeded bounded drain: %v", elapsed)
	}
	if exists, err := rdb.Exists(ctx, key).Result(); err != nil || exists != 0 {
		t.Fatalf("Close left admitted fence cleanup: exists=%d err=%v", exists, err)
	}
	if fields, err := rdb.HLen(ctx, registryKey).Result(); err != nil || fields != 0 {
		t.Fatalf("Close left admitted registry cleanup: fields=%d err=%v", fields, err)
	}
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatalf("Close closed shared base client: %v", err)
	}
}

func TestRedisAmbiguousAcquireCancellationRespectsExpiredCallerBudget(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	ctx, cancel := context.WithCancel(context.Background())
	store.agentFenceRDB.AddHook(&agentFenceAcquireOutcomeHook{cancel: cancel})
	start := time.Now()
	lease, err := store.acquireRedisAgentFence(ctx, "redis-cancel-budget-device")
	elapsed := time.Since(start)
	if err == nil || lease != nil {
		t.Fatalf("cancelled acquire unexpectedly succeeded: lease=%v err=%v", lease, err)
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("expired setup budget was extended by synchronous cancellation: %v", elapsed)
	}
	deadline := time.Now().Add(time.Second)
	for {
		fields, fieldErr := rdb.HLen(context.Background(), rKeyAgentFenceRegistry+"redis-cancel-budget-device").Result()
		if fieldErr == nil && fields == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("detached cancellation did not remove registry field: fields=%d err=%v", fields, fieldErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRedisAgentFenceRenewalBudgetStartsAfterCommandLock(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	store.agentFenceLeaseTTL = 500 * time.Millisecond
	store.agentFenceRenewEvery = 20 * time.Millisecond
	lease, err := store.acquireRedisAgentFence(context.Background(), "redis-renew-lock-contention-device")
	if err != nil {
		t.Fatal(err)
	}
	// Hold the serialization lock for several renewal intervals. The previous
	// implementation created the renewal context before this wait, so it woke
	// with an expired budget and invalidated a token that was still healthy.
	lease.commandMu.Lock()
	time.Sleep(90 * time.Millisecond)
	lease.commandMu.Unlock()
	time.Sleep(60 * time.Millisecond)
	select {
	case <-lease.Lost():
		t.Fatalf("healthy lease was lost under local command contention: %v", lease.Err())
	default:
	}
	if err := lease.Check(context.Background()); err != nil {
		t.Fatalf("lease did not renew after command contention: %v", err)
	}
	if held, err := lease.Release(); err != nil || !held {
		t.Fatalf("release after command contention: held=%v err=%v", held, err)
	}
}

func TestRedisAgentFenceCheckFailsClosedWhenValidityIsUncertain(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	store.agentFenceLeaseTTL = time.Minute
	store.agentFenceRenewEvery = 10 * time.Second
	lease, err := store.acquireRedisAgentFence(context.Background(), "redis-uncertain-fence-device")
	if err != nil {
		t.Fatal(err)
	}

	unavailable := redis.NewClient(&redis.Options{
		Addr:         "127.0.0.1:1",
		DialTimeout:  10 * time.Millisecond,
		ReadTimeout:  10 * time.Millisecond,
		WriteTimeout: 10 * time.Millisecond,
		MaxRetries:   0,
	})
	originalFenceRDB := store.agentFenceRDB
	store.agentFenceRDB = unavailable
	checkCtx, checkCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	err = lease.Check(checkCtx)
	checkCancel()
	store.agentFenceRDB = originalFenceRDB
	_ = unavailable.Close()
	if !errors.Is(err, ErrAgentOwnershipFenceUncertain) {
		t.Fatalf("unverifiable check: want ErrAgentOwnershipFenceUncertain, got %v", err)
	}
	select {
	case <-lease.Lost():
	default:
		t.Fatal("unverifiable check did not proactively signal lease loss")
	}
	if held, err := lease.Release(); held || !errors.Is(err, ErrAgentOwnershipFenceUncertain) {
		t.Fatalf("uncertain release: held=%v err=%v", held, err)
	}
	if exists, err := rdb.Exists(context.Background(), lease.key).Result(); err != nil || exists != 0 {
		t.Fatalf("best-effort release did not remove the original token: exists=%d err=%v", exists, err)
	}
}

func TestRedisRenewalContextFailureAlwaysSignalsLoss(t *testing.T) {
	lease := &redisAgentFenceLease{lost: make(chan struct{})}
	err := lease.terminalizeRenewalError(context.DeadlineExceeded)
	if !errors.Is(err, ErrAgentOwnershipFenceUncertain) {
		t.Fatalf("renewal context failure: want ErrAgentOwnershipFenceUncertain, got %v", err)
	}
	select {
	case <-lease.Lost():
	default:
		t.Fatal("renewal context failure left Lost open")
	}
	if !errors.Is(lease.Err(), ErrAgentOwnershipFenceUncertain) {
		t.Fatalf("stable renewal loss cause: %v", lease.Err())
	}
}

func TestAcquiredAgentFenceBindsAccountAndGenerationThroughRelease(t *testing.T) {
	runForEachStore(t, "BoundFenceAccountTransfer", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const deviceID = "bound-fence-transfer-device"
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner-a"}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner-a", "node-a", "conn-a", time.Minute); err != nil {
			t.Fatal(err)
		}
		lease, valid, err := store.AcquireAgentOwnershipFence(ctx, deviceID, "owner-a", "node-a", "conn-a")
		if err != nil || !valid {
			t.Fatalf("acquire bound lease: valid=%v err=%v", valid, err)
		}
		if err := store.UpdateDeviceIdentity(ctx, deviceID, func(dev *deviceRecord) {
			dev.OwnerUID = "owner-b"
		}); err != nil {
			t.Fatal(err)
		}
		if err := store.SetDeviceOnlineFenced(ctx, deviceID, "owner-a", "node-a", "conn-a", lease.Token(), time.Now().UTC(), time.Minute); !errors.Is(err, ErrAgentOwnershipLost) {
			t.Fatalf("account-transferred presence: want ErrAgentOwnershipLost, got %v", err)
		}
		if err := lease.Check(ctx); !errors.Is(err, ErrAgentOwnershipLost) {
			t.Fatalf("account-transferred Check: want ErrAgentOwnershipLost, got %v", err)
		}
		select {
		case <-lease.Lost():
		default:
			t.Fatal("account transfer did not proactively signal the bound lease")
		}
		if held, err := lease.Release(); held || !errors.Is(err, ErrAgentOwnershipLost) {
			t.Fatalf("account-transferred release: held=%v err=%v", held, err)
		}

		// Invalid release must still delete its own short token, otherwise an
		// account transfer can wedge this device until TTL/process exit.
		claimCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if _, _, err := store.ClaimAgentOwnership(claimCtx, deviceID, "owner-b", "node-b", "conn-b", time.Minute); err != nil {
			t.Fatalf("successor claim after invalid release: %v", err)
		}
	})
}

func TestRedisShortFenceRejectsOldCommitsBeforeSuccessorClaim(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	store.agentFenceRenewEvery = 10 * time.Second
	ctx := context.Background()
	const (
		deviceID        = "preclaim-fence-device"
		liveSessionID   = "preclaim-live-session"
		cancelSessionID = "preclaim-cancel-session"
	)
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node-a", "conn-a", time.Minute); err != nil {
		t.Fatal(err)
	}
	if created, err := store.CreateSession(ctx, &sessionState{
		SessionID: liveSessionID, DeviceID: deviceID, OwnerUID: "owner", HandshakeID: "handshake-a",
		Status: "agent_acknowledged", Version: 1,
	}); err != nil || !created {
		t.Fatalf("create live session: created=%v err=%v", created, err)
	}
	if created, err := store.CreateSession(ctx, &sessionState{
		SessionID: cancelSessionID, DeviceID: deviceID, OwnerUID: "owner",
		Status: sessionStatusCancelled, Version: 1,
	}); err != nil || !created {
		t.Fatalf("create cancelled session: created=%v err=%v", created, err)
	}
	lease, valid, err := store.AcquireAgentOwnershipFence(ctx, deviceID, "owner", "node-a", "conn-a")
	if err != nil || !valid {
		t.Fatalf("acquire old bound lease: valid=%v err=%v", valid, err)
	}
	oldToken := lease.Token()
	const successorToken = "successor-short-fence"
	if err := rdb.Set(ctx, rKeyAgentFence+deviceID, successorToken, time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	if owner, err := rdb.Get(ctx, rKeyAgentOwner+deviceID).Result(); err != nil || owner != "node-a:conn-a" {
		t.Fatalf("test precondition: durable owner changed before successor Claim: owner=%q err=%v", owner, err)
	}

	assertFenceLost := func(label string, err error) {
		t.Helper()
		if !errors.Is(err, ErrAgentOwnershipFenceLost) {
			t.Fatalf("%s: want ErrAgentOwnershipFenceLost, got %v", label, err)
		}
	}
	_, err = store.UpdateSessionFenced(ctx, liveSessionID, deviceID, "owner", "node-a", "conn-a", oldToken, func(sess *sessionState) error {
		sess.LastError = "stale-commit"
		return nil
	})
	assertFenceLost("session update", err)
	_, err = store.AppendLifecycleSessionEventFenced(ctx, liveSessionID, deviceID, []byte("stale-lifecycle"), 16, "owner", "node-a", "conn-a", oldToken, "stale-attempt")
	assertFenceLost("lifecycle append", err)
	_, _, err = store.UpdateSessionAndAppendLifecycleEventFenced(ctx, liveSessionID, deviceID, []byte("stale-atomic-lifecycle"), 16, "owner", "", "node-a", "conn-a", oldToken, func(sess *sessionState) error {
		sess.LastError = "stale-atomic-commit"
		return nil
	})
	assertFenceLost("atomic session+lifecycle commit", err)
	_, _, err = store.AppendSessionEventAndAdvanceAgentSeqFenced(ctx, liveSessionID, deviceID, "handshake-a", 1, []byte("stale-result"), 16, 1, "owner", "node-a", "conn-a", oldToken)
	assertFenceLost("agent-seq append", err)
	_, _, err = store.AppendSessionCancelEventFenced(ctx, cancelSessionID, deviceID, []byte("stale-cancel"), 16, 1, "owner", "node-a", "conn-a", oldToken)
	assertFenceLost("cancel append", err)
	assertFenceLost("presence", store.SetDeviceOnlineFenced(ctx, deviceID, "owner", "node-a", "conn-a", oldToken, time.Now().UTC(), time.Minute))

	live, found, err := store.GetSession(ctx, liveSessionID)
	if err != nil || !found || live.LastError != "" || live.SeqAgentToClient != 0 {
		t.Fatalf("stale short-token commit changed live session: state=%+v found=%v err=%v", live, found, err)
	}
	cancelled, found, err := store.GetSession(ctx, cancelSessionID)
	if err != nil || !found || cancelled.CancelEventID != "" || cancelled.CancelConfirmedAt != 0 {
		t.Fatalf("stale short-token commit changed cancelled session: state=%+v found=%v err=%v", cancelled, found, err)
	}
	if events, err := store.ListSessionEvents(ctx, liveSessionID); err != nil || len(events) != 0 {
		t.Fatalf("stale short-token commits appended live events: events=%+v err=%v", events, err)
	}
	if events, err := store.ListSessionEvents(ctx, cancelSessionID); err != nil || len(events) != 0 {
		t.Fatalf("stale short-token commits appended cancel events: events=%+v err=%v", events, err)
	}
	if held, err := lease.Release(); held || !errors.Is(err, ErrAgentOwnershipFenceLost) {
		t.Fatalf("replaced lease release: held=%v err=%v", held, err)
	}
	if token, err := rdb.Get(ctx, rKeyAgentFence+deviceID).Result(); err != nil || token != successorToken {
		t.Fatalf("old release deleted successor fence: token=%q err=%v", token, err)
	}
}

func TestAgentFencedSessionAndLifecycleMutationsRejectSupersededGeneration(t *testing.T) {
	runForEachStore(t, "FencedSessionAndLifecycle", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const deviceID = "fenced-mutation-device"
		const sessionID = "fenced-mutation-session"
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node-a", "conn-a", time.Minute); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, &sessionState{
			SessionID: sessionID,
			DeviceID:  deviceID,
			OwnerUID:  "owner",
			Status:    "pending_agent_ack",
			Version:   1,
		}); err != nil || !created {
			t.Fatalf("create session: created=%v err=%v", created, err)
		}
		lease, valid, err := store.AcquireAgentOwnershipFence(ctx, deviceID, "owner", "node-a", "conn-a")
		if err != nil || !valid {
			t.Fatalf("acquire current fence: valid=%v err=%v", valid, err)
		}
		if _, err := store.UpdateSessionFenced(ctx, sessionID, deviceID, "owner", "node-a", "conn-a", lease.Token(), func(sess *sessionState) error {
			sess.LastError = "generation-a"
			return nil
		}); err != nil {
			t.Fatalf("current generation update: %v", err)
		}
		if _, err := store.AppendLifecycleSessionEventFenced(ctx, sessionID, deviceID, []byte("generation-a"), 16, "owner", "node-a", "conn-a", lease.Token(), "generation-a-attempt"); err != nil {
			t.Fatalf("current generation append: %v", err)
		}
		staleToken := lease.Token()
		if held, err := lease.Release(); err != nil || !held {
			t.Fatalf("release current fence: held=%v err=%v", held, err)
		}

		if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node-b", "conn-b", time.Minute); err != nil {
			t.Fatal(err)
		}
		if _, err := store.UpdateSessionFenced(ctx, sessionID, deviceID, "owner", "node-a", "conn-a", staleToken, func(sess *sessionState) error {
			sess.LastError = "stale-generation-a"
			return nil
		}); !errors.Is(err, ErrAgentOwnershipFenceLost) {
			t.Fatalf("stale generation update: want ErrAgentOwnershipFenceLost, got %v", err)
		}
		if _, err := store.AppendLifecycleSessionEventFenced(ctx, sessionID, deviceID, []byte("stale-generation-a"), 16, "owner", "node-a", "conn-a", staleToken, "stale-generation-attempt"); !errors.Is(err, ErrAgentOwnershipFenceLost) {
			t.Fatalf("stale generation append: want ErrAgentOwnershipFenceLost, got %v", err)
		}

		state, found, err := store.GetSession(ctx, sessionID)
		if err != nil || !found || state == nil || state.LastError != "generation-a" {
			t.Fatalf("stale update changed session: state=%+v found=%v err=%v", state, found, err)
		}
		events, err := store.ListSessionEvents(ctx, sessionID)
		if err != nil || len(events) != 1 || string(events[0].Data) != "generation-a" {
			t.Fatalf("stale append changed backlog: events=%+v err=%v", events, err)
		}
	})
}

func TestUpdateSessionAndAppendLifecycleEventFencedCommitsBoth(t *testing.T) {
	runForEachStore(t, "AtomicSessionLifecycleCommit", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const deviceID = "atomic-lifecycle-device"
		const sessionID = "atomic-lifecycle-session"
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node", "conn", time.Minute); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, &sessionState{
			SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", Status: "pending_agent_ack", Version: 1,
		}); err != nil || !created {
			t.Fatalf("create session: created=%v err=%v", created, err)
		}
		lease, valid, err := store.AcquireAgentOwnershipFence(ctx, deviceID, "owner", "node", "conn")
		if err != nil || !valid {
			t.Fatalf("acquire fence: valid=%v err=%v", valid, err)
		}
		defer func() { _, _ = lease.Release() }()
		updated, event, err := store.UpdateSessionAndAppendLifecycleEventFenced(
			ctx, sessionID, deviceID, []byte("handshake-ack"), 16,
			"owner", "", "node", "conn", lease.Token(),
			func(sess *sessionState) error {
				sess.Status = "agent_acknowledged"
				sess.LastError = "committed-with-event"
				return nil
			},
		)
		if err != nil || updated == nil || updated.Status != "agent_acknowledged" || updated.HandshakeAckEventID != event.ID || event.ID == "" || event.Data == nil {
			t.Fatalf("atomic commit: state=%+v event=%+v err=%v", updated, event, err)
		}
		firstVersion := updated.Version
		exactState, exactEvent, err := store.UpdateSessionAndAppendLifecycleEventFenced(
			ctx, sessionID, deviceID, []byte("handshake-ack"), 16,
			"owner", "", "node", "conn", lease.Token(),
			func(sess *sessionState) error {
				sess.Status = "agent_acknowledged"
				sess.LastError = "committed-with-event"
				return nil
			},
		)
		if err != nil || exactState == nil || exactState.Version != firstVersion ||
			exactEvent.ID != event.ID || exactEvent.Data != nil {
			t.Fatalf("exact idempotent duplicate: state=%+v event=%+v err=%v", exactState, exactEvent, err)
		}
		duplicateState, duplicateEvent, err := store.UpdateSessionAndAppendLifecycleEventFenced(
			ctx, sessionID, deviceID, []byte("conflicting-duplicate"), 16,
			"owner", "", "node", "conn", lease.Token(),
			func(sess *sessionState) error {
				sess.LastError = "duplicate-must-not-mutate"
				return nil
			},
		)
		if !errors.Is(err, ErrHandshakeAckConflict) || duplicateState != nil || duplicateEvent.ID != "" {
			t.Fatalf("conflicting duplicate: state=%+v event=%+v err=%v", duplicateState, duplicateEvent, err)
		}
		persisted, found, err := store.GetSession(ctx, sessionID)
		if err != nil || !found || persisted.Status != "agent_acknowledged" || persisted.LastError != "committed-with-event" {
			t.Fatalf("persisted atomic state: state=%+v found=%v err=%v", persisted, found, err)
		}
		events, err := store.ListSessionEvents(ctx, sessionID)
		if err != nil || len(events) != 1 || events[0].ID != event.ID || string(events[0].Data) != "handshake-ack" {
			t.Fatalf("persisted atomic event: events=%+v err=%v", events, err)
		}
	})
}

func TestUpdateSessionAndAppendLifecycleEventChecksPrincipalAtomically(t *testing.T) {
	runForEachStore(t, "PrincipalAtomicSessionLifecycleCommit", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const deviceID = "principal-atomic-device"
		const sessionID = "principal-atomic-session"
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner-a"}); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, &sessionState{
			SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner-a", Status: "pending_agent_ack", Version: 1,
		}); err != nil || !created {
			t.Fatalf("create session: created=%v err=%v", created, err)
		}
		if err := store.UpdateDeviceIdentity(ctx, deviceID, func(dev *deviceRecord) {
			dev.OwnerUID = "owner-b"
		}); err != nil {
			t.Fatal(err)
		}
		_, _, err := store.UpdateSessionAndAppendLifecycleEvent(
			ctx, sessionID, deviceID, "owner-a", "", []byte("stale-principal-ack"), 16,
			func(sess *sessionState) error {
				sess.Status = "agent_acknowledged"
				return nil
			},
		)
		if !errors.Is(err, ErrAgentOwnershipLost) {
			t.Fatalf("transferred principal commit: want ErrAgentOwnershipLost, got %v", err)
		}
		state, found, err := store.GetSession(ctx, sessionID)
		if err != nil || !found || state.Status != "pending_agent_ack" || state.HandshakeAckEventID != "" || state.Version != 1 {
			t.Fatalf("transferred principal changed state: state=%+v found=%v err=%v", state, found, err)
		}
		if events, err := store.ListSessionEvents(ctx, sessionID); err != nil || len(events) != 0 {
			t.Fatalf("transferred principal appended event: events=%+v err=%v", events, err)
		}
	})
}

func TestUpdateSessionAndAppendLifecycleEventChecksDeviceIdentityAtomically(t *testing.T) {
	runForEachStore(t, "IdentityAtomicSessionLifecycleCommit", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const deviceID = "identity-atomic-device"
		const sessionID = "identity-atomic-session"
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner", IdentityKey: "identity-old"}); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, &sessionState{
			SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", Status: "pending_agent_ack", Version: 1,
		}); err != nil || !created {
			t.Fatalf("create session: created=%v err=%v", created, err)
		}
		if err := store.UpdateDeviceIdentity(ctx, deviceID, func(dev *deviceRecord) {
			dev.IdentityKey = "identity-new"
		}); err != nil {
			t.Fatal(err)
		}
		_, _, err := store.UpdateSessionAndAppendLifecycleEvent(
			ctx, sessionID, deviceID, "owner", "identity-old", []byte("stale-identity-ack"), 16,
			func(sess *sessionState) error {
				sess.Status = "agent_acknowledged"
				return nil
			},
		)
		if !errors.Is(err, ErrDeviceIdentityMismatch) {
			t.Fatalf("rotated identity commit: want ErrDeviceIdentityMismatch, got %v", err)
		}
		state, found, err := store.GetSession(ctx, sessionID)
		if err != nil || !found || state.Status != "pending_agent_ack" || state.HandshakeAckEventID != "" || state.Version != 1 {
			t.Fatalf("rotated identity changed state: state=%+v found=%v err=%v", state, found, err)
		}
		if events, err := store.ListSessionEvents(ctx, sessionID); err != nil || len(events) != 0 {
			t.Fatalf("rotated identity appended event: events=%+v err=%v", events, err)
		}
	})
}

func TestRedisAtomicSessionLifecycleRejectsIdentityRotationAtCommit(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	ctx := context.Background()
	const deviceID = "identity-race-device"
	const sessionID = "identity-race-session"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner", IdentityKey: "identity-old"}); err != nil {
		t.Fatal(err)
	}
	if created, err := store.CreateSession(ctx, &sessionState{
		SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", Status: "pending_agent_ack", Version: 1,
	}); err != nil || !created {
		t.Fatalf("create session: created=%v err=%v", created, err)
	}
	_, _, err := store.UpdateSessionAndAppendLifecycleEvent(
		ctx, sessionID, deviceID, "owner", "identity-old", []byte("stale-identity-ack"), 16,
		func(sess *sessionState) error {
			return store.UpdateDeviceIdentity(ctx, deviceID, func(dev *deviceRecord) {
				dev.IdentityKey = "identity-new"
			})
		},
	)
	if !errors.Is(err, ErrDeviceIdentityMismatch) {
		t.Fatalf("identity rotation between snapshot and commit: want ErrDeviceIdentityMismatch, got %v", err)
	}
	state, found, err := store.GetSession(ctx, sessionID)
	if err != nil || !found || state.Status != "pending_agent_ack" || state.Version != 1 || state.HandshakeAckEventID != "" {
		t.Fatalf("identity race changed state: state=%+v found=%v err=%v", state, found, err)
	}
	if events, err := store.ListSessionEvents(ctx, sessionID); err != nil || len(events) != 0 {
		t.Fatalf("identity race appended event: events=%+v err=%v", events, err)
	}
}

func TestAtomicSessionLifecyclePrefersCancelledTerminality(t *testing.T) {
	runForEachStore(t, "CancelledAtomicSessionLifecycleCommit", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const deviceID = "cancelled-atomic-device"
		const sessionID = "cancelled-atomic-session"
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner", IdentityKey: "identity"}); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, &sessionState{
			SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", Status: sessionStatusCancelled, Version: 2,
		}); err != nil || !created {
			t.Fatalf("create cancelled session: created=%v err=%v", created, err)
		}
		_, _, err := store.UpdateSessionAndAppendLifecycleEvent(
			ctx, sessionID, deviceID, "owner", "identity", []byte("late-ack"), 16,
			func(sess *sessionState) error {
				sess.Status = "agent_acknowledged"
				return nil
			},
		)
		if !errors.Is(err, ErrSessionCancelled) {
			t.Fatalf("cancelled handshake ACK: want ErrSessionCancelled, got %v", err)
		}
		if events, err := store.ListSessionEvents(ctx, sessionID); err != nil || len(events) != 0 {
			t.Fatalf("cancelled handshake ACK appended event: events=%+v err=%v", events, err)
		}
	})
}

func TestRedisAtomicSessionLifecycleCancelWinsVersionRace(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	ctx := context.Background()
	const deviceID = "cancel-race-device"
	const sessionID = "cancel-race-session"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner", IdentityKey: "identity"}); err != nil {
		t.Fatal(err)
	}
	if created, err := store.CreateSession(ctx, &sessionState{
		SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", Status: "pending_agent_ack", Version: 1,
	}); err != nil || !created {
		t.Fatalf("create session: created=%v err=%v", created, err)
	}
	_, _, err := store.UpdateSessionAndAppendLifecycleEvent(
		ctx, sessionID, deviceID, "owner", "identity", []byte("late-ack"), 16,
		func(sess *sessionState) error {
			_, updateErr := store.UpdateSession(ctx, sessionID, func(current *sessionState) error {
				current.Status = sessionStatusCancelled
				return nil
			})
			return updateErr
		},
	)
	if !errors.Is(err, ErrSessionCancelled) {
		t.Fatalf("cancel-vs-ACK race: want ErrSessionCancelled, got %v", err)
	}
	state, found, err := store.GetSession(ctx, sessionID)
	if err != nil || !found || state.Status != sessionStatusCancelled || state.HandshakeAckEventID != "" {
		t.Fatalf("cancel race state: state=%+v found=%v err=%v", state, found, err)
	}
	if events, err := store.ListSessionEvents(ctx, sessionID); err != nil || len(events) != 0 {
		t.Fatalf("cancel race appended event: events=%+v err=%v", events, err)
	}
}

func TestRenewAgentConnectionFencedParity(t *testing.T) {
	runForEachStore(t, "RenewAgentConnectionFenced", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const deviceID = "renew-agent-connection-device"
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node", "conn", time.Minute); err != nil {
			t.Fatal(err)
		}
		lease, valid, err := store.AcquireAgentOwnershipFence(ctx, deviceID, "owner", "node", "conn")
		if err != nil || !valid || lease == nil {
			t.Fatalf("acquire: lease=%v valid=%v err=%v", lease, valid, err)
		}
		at := time.Unix(1_800_000_000, 0).UTC()
		if err := store.SetDeviceOnlineFenced(ctx, deviceID, "owner", "node", "conn", lease.Token(), at.Add(-time.Minute), time.Minute); err != nil {
			t.Fatalf("set online: %v", err)
		}
		if err := store.RenewAgentConnectionFenced(ctx, deviceID, "owner", "node", "conn", lease.Token(), at, time.Minute, 2*time.Minute); err != nil {
			t.Fatalf("renew current generation: %v", err)
		}
		device, found, err := store.GetDevice(ctx, deviceID)
		if err != nil || !found || device.LastSeenAt != at.Unix() || device.PresenceExpiresAt != at.Add(2*time.Minute).Unix() {
			t.Fatalf("renewed presence: device=%+v found=%v err=%v", device, found, err)
		}
		if err := store.UpdateDeviceIdentity(ctx, deviceID, func(dev *deviceRecord) {
			dev.ConnectedConnID = "successor-conn"
		}); err != nil {
			t.Fatal(err)
		}
		if err := store.RenewAgentConnectionFenced(ctx, deviceID, "owner", "node", "conn", lease.Token(), at.Add(time.Minute), time.Minute, 2*time.Minute); !errors.Is(err, ErrAgentOwnershipLost) {
			t.Fatalf("renew superseded presence: want ErrAgentOwnershipLost, got %v", err)
		}
		if err := store.UpdateDeviceIdentity(ctx, deviceID, func(dev *deviceRecord) {
			dev.ConnectedConnID = "conn"
		}); err != nil {
			t.Fatal(err)
		}
		staleToken := lease.Token()
		if held, err := lease.Release(); err != nil || !held {
			t.Fatalf("release: held=%v err=%v", held, err)
		}
		if err := store.RenewAgentConnectionFenced(ctx, deviceID, "owner", "node", "conn", staleToken, at.Add(time.Minute), time.Minute, 2*time.Minute); !errors.Is(err, ErrAgentOwnershipFenceLost) {
			t.Fatalf("renew released token: want ErrAgentOwnershipFenceLost, got %v", err)
		}
	})
}

func TestFinalizeAgentConnectionParity(t *testing.T) {
	runForEachStore(t, "FinalizeAgentConnection", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const (
			deviceID = "finalize-agent-connection-device"
			ownerUID = "owner"
		)
		if err := store.SaveDevice(ctx, deviceRecord{
			DeviceID: deviceID, OwnerUID: ownerUID,
			Connected: true, ConnectedNodeID: "node-stale", ConnectedConnID: "conn-stale",
			ConnectedAt: 10, PresenceExpiresAt: 100,
		}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, ownerUID, "node-new", "conn-new", time.Minute); err != nil {
			t.Fatalf("claim new generation: %v", err)
		}
		dev, found, err := store.GetDevice(ctx, deviceID)
		if err != nil || !found {
			t.Fatalf("get after claim: found=%v err=%v", found, err)
		}
		if dev.Connected || dev.ConnectedNodeID != "" || dev.ConnectedConnID != "" || dev.ConnectedAt != 0 || dev.PresenceExpiresAt != 0 {
			t.Fatalf("new generation became visible before finalize: %+v", dev)
		}

		finalizedAt := time.Unix(500, 0).UTC()
		if err := store.FinalizeAgentConnection(ctx, deviceID, ownerUID, "node-new", "conn-new", finalizedAt, time.Minute, 30*time.Second); err != nil {
			t.Fatalf("finalize exact generation: %v", err)
		}
		dev, _, err = store.GetDevice(ctx, deviceID)
		if err != nil || !dev.Connected || dev.ConnectedNodeID != "node-new" || dev.ConnectedConnID != "conn-new" ||
			dev.ConnectedAt != finalizedAt.Unix() || dev.LastSeenAt != finalizedAt.Unix() || dev.PresenceExpiresAt != finalizedAt.Add(30*time.Second).Unix() {
			t.Fatalf("finalized presence: dev=%+v err=%v", dev, err)
		}

		// Idempotently claiming the already-published generation must not create
		// an offline window.
		if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, ownerUID, "node-new", "conn-new", time.Minute); err != nil {
			t.Fatalf("idempotent same-generation claim: %v", err)
		}
		dev, _, err = store.GetDevice(ctx, deviceID)
		if err != nil || !dev.Connected || dev.ConnectedNodeID != "node-new" || dev.ConnectedConnID != "conn-new" {
			t.Fatalf("same-generation claim cleared ready presence: dev=%+v err=%v", dev, err)
		}

		if err := store.FinalizeAgentConnection(ctx, deviceID, "wrong-owner", "node-new", "conn-new", finalizedAt.Add(time.Second), time.Minute, 30*time.Second); !errors.Is(err, ErrAgentOwnershipLost) {
			t.Fatalf("wrong-account finalize: want ErrAgentOwnershipLost, got %v", err)
		}
		if err := store.FinalizeAgentConnection(ctx, deviceID, ownerUID, "node-stale", "conn-stale", finalizedAt.Add(time.Second), time.Minute, 30*time.Second); !errors.Is(err, ErrAgentOwnershipLost) {
			t.Fatalf("stale-generation finalize: want ErrAgentOwnershipLost, got %v", err)
		}

		if err := store.SetDeviceOffline(ctx, deviceID, "node-new", "conn-new"); err != nil {
			t.Fatalf("prepare offline publication test: %v", err)
		}
		var releaseIntent func()
		switch concrete := store.(type) {
		case *InMemoryStateStore:
			token, intentErr := concrete.acquireAgentClaimIntent(ctx, deviceID, ownerUID, "node-next", "conn-next")
			if intentErr != nil {
				t.Fatalf("install memory successor intent: %v", intentErr)
			}
			releaseIntent = func() { concrete.releaseAgentClaimIntent(deviceID, token) }
		case *RedisStateStore:
			intentKey, token, intentErr := concrete.acquireAgentFenceIntent(ctx, deviceID, ownerUID, "node-next", "conn-next")
			if intentErr != nil {
				t.Fatalf("install Redis successor intent: %v", intentErr)
			}
			releaseIntent = func() { concrete.releaseAgentFenceIntent(context.Background(), intentKey, token) }
		default:
			t.Fatalf("unsupported test store %T", store)
		}
		defer releaseIntent()
		if err := store.FinalizeAgentConnection(ctx, deviceID, ownerUID, "node-new", "conn-new", finalizedAt.Add(2*time.Second), time.Minute, 30*time.Second); !errors.Is(err, ErrAgentOwnershipLost) {
			t.Fatalf("finalize behind successor intent: want ErrAgentOwnershipLost, got %v", err)
		}
		dev, _, err = store.GetDevice(ctx, deviceID)
		if err != nil || dev.Connected {
			t.Fatalf("superseded generation was published: dev=%+v err=%v", dev, err)
		}
	})
}
