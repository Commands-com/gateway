package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
)

// injectedRedisReplyLoss can fail a matching command either immediately
// before execution or after Redis has successfully applied it. It models the
// two sides of the ambiguity boundary without relying on timing or sockets.
type injectedRedisReplyLoss struct {
	mu          sync.Mutex
	script      *redis.Script
	scriptMatch string
	pipelineKey string
	before      bool
	after       func()
	injected    bool
}

func (h *injectedRedisReplyLoss) DialHook(next redis.DialHook) redis.DialHook { return next }

func (h *injectedRedisReplyLoss) matchesCommand(cmd redis.Cmder) bool {
	name := strings.ToLower(cmd.Name())
	if name != "eval" && name != "evalsha" {
		return false
	}
	args := cmd.Args()
	if len(args) < 2 {
		return false
	}
	identity := fmt.Sprint(args[1])
	return (h.script != nil && identity == h.script.Hash()) ||
		(h.scriptMatch != "" && strings.Contains(identity, h.scriptMatch))
}

func (h *injectedRedisReplyLoss) matchesPipeline(cmds []redis.Cmder) bool {
	if h.pipelineKey == "" {
		return false
	}
	for _, cmd := range cmds {
		for _, arg := range cmd.Args() {
			if fmt.Sprint(arg) == h.pipelineKey {
				return true
			}
		}
	}
	return false
}

func (h *injectedRedisReplyLoss) take(match bool) bool {
	if !match {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.injected {
		return false
	}
	h.injected = true
	return true
}

func (h *injectedRedisReplyLoss) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		match := h.matchesCommand(cmd)
		if h.before && h.take(match) {
			return io.ErrUnexpectedEOF
		}
		if err := next(ctx, cmd); err != nil {
			return err
		}
		if !h.before && h.take(match) {
			if h.after != nil {
				h.after()
			}
			return io.ErrUnexpectedEOF
		}
		return nil
	}
}

func (h *injectedRedisReplyLoss) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		match := h.matchesPipeline(cmds)
		if h.before && h.take(match) {
			return io.ErrUnexpectedEOF
		}
		if err := next(ctx, cmds); err != nil {
			return err
		}
		if !h.before && h.take(match) {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
}

func (h *injectedRedisReplyLoss) fired() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.injected
}

func newRound13RedisStore(t *testing.T) (*RedisStateStore, *redis.Client) {
	t.Helper()
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	t.Cleanup(func() { _ = store.Close() })
	return store, rdb
}

func TestRedisSessionMutationLostReplyRecoversExactCommit(t *testing.T) {
	store, _ := newRound13RedisStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const sessionID = "round13-session-mutation"
	if created, err := store.CreateSession(ctx, &sessionState{SessionID: sessionID, DeviceID: "device-a", Status: "agent_acknowledged", Version: 1}); err != nil || !created {
		t.Fatalf("create: created=%v err=%v", created, err)
	}
	hook := &injectedRedisReplyLoss{script: luaUpdateSessionFenced, scriptMatch: "session_index_corrupt", after: cancel}
	store.agentFenceRDB.AddHook(hook)

	updated, err := store.UpdateSession(ctx, sessionID, func(sess *sessionState) error {
		sess.LastError = "committed"
		return nil
	})
	if err != nil || updated == nil || updated.LastError != "committed" {
		t.Fatalf("lost reply was not recovered: state=%+v err=%v", updated, err)
	}
	if !hook.fired() {
		t.Fatal("lost-reply hook did not fire")
	}
	persisted, found, err := store.GetSession(context.Background(), sessionID)
	if err != nil || !found || persisted.LastError != "committed" || persisted.Version != 2 {
		t.Fatalf("persisted mutation mismatch: state=%+v found=%v err=%v", persisted, found, err)
	}
}

func TestSessionNoChangeStillRequiresExactFence(t *testing.T) {
	runForEachStore(t, "NoChangeFence", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const sessionID = "round13-no-change"
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: "device-a", OwnerUID: "owner-a"}); err != nil {
			t.Fatal(err)
		}
		if created, err := store.CreateSession(ctx, &sessionState{SessionID: sessionID, DeviceID: "device-a", OwnerUID: "owner-a", Status: "agent_acknowledged", Version: 1}); err != nil || !created {
			t.Fatalf("create: created=%v err=%v", created, err)
		}
		_, err := store.UpdateSessionFenced(ctx, sessionID, "device-a", "owner-a", "node-a", "conn-a", "missing-fence", func(*sessionState) error {
			return errNoStateChange
		})
		if !errors.Is(err, ErrAgentOwnershipFenceLost) {
			t.Fatalf("no-op bypassed fence: %v", err)
		}
	})
}

func TestRedisSessionMutationValidatesIndexesBeforeWrite(t *testing.T) {
	store, rdb := newRound13RedisStore(t)
	ctx := context.Background()
	const sessionID = "round13-index-validation"
	if created, err := store.CreateSession(ctx, &sessionState{SessionID: sessionID, DeviceID: "device-a", Status: "agent_acknowledged", Version: 1}); err != nil || !created {
		t.Fatalf("create: created=%v err=%v", created, err)
	}
	if err := rdb.Set(ctx, rKeySessionDevIdx+"device-b", "wrong-type", 0).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateSession(ctx, sessionID, func(sess *sessionState) error {
		sess.DeviceID = "device-b"
		return nil
	}); err == nil {
		t.Fatal("corrupt destination index unexpectedly accepted")
	}
	persisted, found, err := store.GetSession(ctx, sessionID)
	if err != nil || !found || persisted.DeviceID != "device-a" || persisted.Version != 1 {
		t.Fatalf("partial session mutation escaped: state=%+v found=%v err=%v", persisted, found, err)
	}
}

func TestRedisSameScopeSessionMutationValidatesIndexesBeforeWrite(t *testing.T) {
	store, rdb := newRound13RedisStore(t)
	ctx := context.Background()
	const sessionID = "round13-same-scope-index-validation"
	if created, err := store.CreateSession(ctx, &sessionState{
		SessionID: sessionID, DeviceID: "device-a", RequesterUID: "requester-a", Status: "agent_acknowledged", Version: 1,
	}); err != nil || !created {
		t.Fatalf("create: created=%v err=%v", created, err)
	}
	deviceIndex := rKeySessionDevIdx + "device-a"
	if err := rdb.Del(ctx, deviceIndex).Err(); err != nil {
		t.Fatal(err)
	}
	if err := rdb.Set(ctx, deviceIndex, "wrong-type", 0).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateSession(ctx, sessionID, func(sess *sessionState) error {
		sess.LastError = "must-not-commit"
		return nil
	}); !errors.Is(err, ErrStateCapacityExceeded) {
		t.Fatalf("same-scope corrupt index err=%v", err)
	}
	persisted, found, err := store.GetSession(ctx, sessionID)
	if err != nil || !found || persisted.LastError != "" || persisted.Version != 1 {
		t.Fatalf("partial same-scope mutation escaped: state=%+v found=%v err=%v", persisted, found, err)
	}
}

func TestRedisPlainCreateValidatesIndexesBeforeWrite(t *testing.T) {
	store, rdb := newRound13RedisStore(t)
	ctx := context.Background()
	const deviceID, sessionID = "round13-create-index-device", "round13-create-index-session"
	if err := rdb.Set(ctx, rKeySessionDevIdx+deviceID, "wrong-type", 0).Err(); err != nil {
		t.Fatal(err)
	}
	created, err := store.CreateSession(ctx, &sessionState{
		SessionID: sessionID, DeviceID: deviceID, RequesterUID: "requester", Status: "pending_agent_ack", Version: 1,
	})
	if created || !errors.Is(err, ErrStateCapacityExceeded) {
		t.Fatalf("corrupt-index create: created=%v err=%v", created, err)
	}
	if _, found, readErr := store.GetSession(ctx, sessionID); readErr != nil || found {
		t.Fatalf("create partially persisted canonical record: found=%v err=%v", found, readErr)
	}
}

func TestRedisAtomicLifecycleValidatesSameScopeIndexesBeforeAnyWrite(t *testing.T) {
	store, rdb := newRound13RedisStore(t)
	ctx := context.Background()
	const deviceID, sessionID = "round13-lifecycle-index-device", "round13-lifecycle-index-session"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	if created, err := store.CreateSession(ctx, &sessionState{
		SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: "owner",
		Status: "pending_agent_ack", Version: 1,
	}); err != nil || !created {
		t.Fatalf("create: created=%v err=%v", created, err)
	}
	deviceIndex := rKeySessionDevIdx + deviceID
	if err := rdb.Del(ctx, deviceIndex).Err(); err != nil {
		t.Fatal(err)
	}
	if err := rdb.Set(ctx, deviceIndex, "wrong-type", 0).Err(); err != nil {
		t.Fatal(err)
	}
	_, _, err := store.UpdateSessionAndAppendLifecycleEvent(ctx, sessionID, deviceID, "owner", "", []byte(`{"type":"session.handshake.ack"}`), maxEventBacklog,
		func(sess *sessionState) error {
			sess.Status = "agent_acknowledged"
			sess.LastError = "must-not-commit"
			return nil
		})
	if !errors.Is(err, ErrStateCapacityExceeded) {
		t.Fatalf("atomic lifecycle corrupt-index err=%v", err)
	}
	persisted, found, readErr := store.GetSession(ctx, sessionID)
	if readErr != nil || !found || persisted.Status != "pending_agent_ack" || persisted.LastError != "" || persisted.Version != 1 {
		t.Fatalf("atomic lifecycle partially changed state: state=%+v found=%v err=%v", persisted, found, readErr)
	}
	if events, err := store.ListSessionEvents(ctx, sessionID); err != nil || len(events) != 0 {
		t.Fatalf("atomic lifecycle partially appended event: events=%d err=%v", len(events), err)
	}
	if global, _ := rdb.Get(ctx, rKeyEventBytesGlobal).Int64(); global != 0 {
		t.Fatalf("atomic lifecycle partially changed counters: global=%d", global)
	}
}

func TestRedisConditionalDeleteLostReplyRecovers(t *testing.T) {
	store, _ := newRound13RedisStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	state := &sessionState{SessionID: "round13-delete", DeviceID: "device-a", Status: "cancelled", Version: 3, UpdatedAt: 1234}
	if created, err := store.CreateSession(ctx, state); err != nil || !created {
		t.Fatalf("create: created=%v err=%v", created, err)
	}
	hook := &injectedRedisReplyLoss{script: luaDeleteSessionIfUnchanged, scriptMatch: "session_delete_state_corrupt", after: cancel}
	store.agentFenceRDB.AddHook(hook)
	deleted, err := store.DeleteSessionIfUnchanged(ctx, state.SessionID, state.Status, state.Version, state.UpdatedAt)
	if err != nil || !deleted {
		t.Fatalf("lost delete reply not recovered: deleted=%v err=%v", deleted, err)
	}
	if _, found, err := store.GetSession(context.Background(), state.SessionID); err != nil || found {
		t.Fatalf("session survived exact delete: found=%v err=%v", found, err)
	}
}

func TestRedisConditionalDeleteValidatesCountersBeforeWrite(t *testing.T) {
	store, rdb := newRound13RedisStore(t)
	ctx := context.Background()
	state := &sessionState{SessionID: "round13-delete-corrupt", DeviceID: "device-a", Status: "cancelled", Version: 2, UpdatedAt: 99}
	if created, err := store.CreateSession(ctx, state); err != nil || !created {
		t.Fatalf("create: created=%v err=%v", created, err)
	}
	if err := rdb.Set(ctx, rKeyEventBytesSession+state.SessionID, "not-an-integer", 0).Err(); err != nil {
		t.Fatal(err)
	}
	if deleted, err := store.DeleteSessionIfUnchanged(ctx, state.SessionID, state.Status, state.Version, state.UpdatedAt); deleted || !errors.Is(err, ErrStateCapacityExceeded) {
		t.Fatalf("corrupt counter delete: deleted=%v err=%v, want ErrStateCapacityExceeded", deleted, err)
	}
	if _, found, err := store.GetSession(ctx, state.SessionID); err != nil || !found {
		t.Fatalf("delete mutated before validation: found=%v err=%v", found, err)
	}
}

func TestRedisConditionalDeleteMapsCorruptIndexToCapacityError(t *testing.T) {
	store, rdb := newRound13RedisStore(t)
	ctx := context.Background()
	state := &sessionState{
		SessionID: "round13-delete-corrupt-index", DeviceID: "device-a", RequesterUID: "requester-a",
		Status: "cancelled", Version: 2, UpdatedAt: 99,
	}
	if created, err := store.CreateSession(ctx, state); err != nil || !created {
		t.Fatalf("create: created=%v err=%v", created, err)
	}
	requesterIndex := requesterSessionIndexKey(state.DeviceID, state.RequesterUID)
	if err := rdb.Del(ctx, requesterIndex).Err(); err != nil {
		t.Fatal(err)
	}
	if err := rdb.Set(ctx, requesterIndex, "wrong-type", 0).Err(); err != nil {
		t.Fatal(err)
	}
	deleted, err := store.DeleteSessionIfUnchanged(ctx, state.SessionID, state.Status, state.Version, state.UpdatedAt)
	if deleted || !errors.Is(err, ErrStateCapacityExceeded) {
		t.Fatalf("corrupt index delete: deleted=%v err=%v, want ErrStateCapacityExceeded", deleted, err)
	}
	if _, found, err := store.GetSession(ctx, state.SessionID); err != nil || !found {
		t.Fatalf("delete mutated before validation: found=%v err=%v", found, err)
	}
}

func TestRedisIdempotencyReservationLostReplyRecovers(t *testing.T) {
	store, _ := newRound13RedisStore(t)
	hook := &injectedRedisReplyLoss{script: luaReserveIdempotencyAttempt, scriptMatch: "holder == attempt"}
	store.agentFenceRDB.AddHook(hook)
	reserved, holder, err := store.ReserveIdempotencyAttempt(context.Background(), "round13-idempotency", "attempt-a", 5*time.Minute)
	if err != nil || !reserved || holder != "attempt-a" {
		t.Fatalf("reservation lost reply not recovered: reserved=%v holder=%q err=%v", reserved, holder, err)
	}
}

func TestRedisRefundLostReplyAndExactReplay(t *testing.T) {
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{IdempotencyTTLSeconds: 300}, rdb, nil)
	t.Cleanup(svc.Close)
	ctx := context.Background()
	messageRes, _, err := svc.tryConsumeMessage(ctx, "round13-refund-user", 1, 0, "round13-refund:m")
	if err != nil {
		t.Fatal(err)
	}
	bytesRes, _, err := svc.tryConsumeAttachmentBytes(ctx, "round13-refund-user", 17, 0, "round13-refund:b")
	if err != nil {
		t.Fatal(err)
	}
	hook := &injectedRedisReplyLoss{script: svc.refundScript, scriptMatch: "exact refund tombstone"}
	svc.reserveClient.AddHook(hook)
	if err := svc.refundUsage(ctx, messageRes, bytesRes); err != nil {
		t.Fatalf("lost refund reply not recovered: %v", err)
	}
	if err := svc.refundUsage(ctx, messageRes, bytesRes); err != nil {
		t.Fatalf("exact refund replay was not idempotent: %v", err)
	}
	day := usageDay(svc.clock())
	if raw, _ := rdb.Get(ctx, usageDailyKey("round13-refund-user", day)).Int64(); raw != 0 {
		t.Fatalf("message counter after refund=%d", raw)
	}
	if raw, _ := rdb.Get(ctx, usageAttachmentDailyKey("round13-refund-user", day)).Int64(); raw != 0 {
		t.Fatalf("byte counter after refund=%d", raw)
	}
}

func TestRedisRefundMissingReservationTokenIsNotCommitProof(t *testing.T) {
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{IdempotencyTTLSeconds: 300}, rdb, nil)
	t.Cleanup(svc.Close)
	ctx := context.Background()
	messageRes, _, err := svc.tryConsumeMessage(ctx, "round13-missing-token-user", 1, 0, "round13-missing:m")
	if err != nil {
		t.Fatal(err)
	}
	if err := rdb.Del(ctx, usageResKey(messageRes.Token)).Err(); err != nil {
		t.Fatal(err)
	}
	hook := &injectedRedisReplyLoss{script: svc.refundScript, scriptMatch: "exact refund tombstone", before: true}
	svc.reserveClient.AddHook(hook)
	if err := svc.refundUsage(ctx, messageRes, nil); err == nil {
		t.Fatal("missing charge token falsely proved a refund committed")
	}
	day := usageDay(svc.clock())
	if raw, _ := rdb.Get(ctx, usageDailyKey("round13-missing-token-user", day)).Int64(); raw != 1 {
		t.Fatalf("pre-execution failure changed counter to %d", raw)
	}
}

func TestRedisShareGrantCreationLostReplyRecovers(t *testing.T) {
	store, _ := newRound13RedisStore(t)
	grant := &shareGrant{GrantID: "round13-grant-create", DeviceID: "device-a", OwnerUID: "owner-a", GranteeEmail: "guest@example.com", Status: "pending", CreatedAt: 10, UpdatedAt: 10}
	hook := &injectedRedisReplyLoss{pipelineKey: rKeyGrant + grant.GrantID}
	store.rdb.AddHook(hook)
	recovered, created, err := store.CreateShareGrantIfAbsent(context.Background(), grant, 10)
	if err != nil || !created || recovered == nil || recovered.GrantID != grant.GrantID {
		t.Fatalf("grant creation lost reply not recovered: grant=%+v created=%v err=%v", recovered, created, err)
	}
}

func TestRedisShareGrantAcceptanceLostReplyRecovers(t *testing.T) {
	store, _ := newRound13RedisStore(t)
	ctx := context.Background()
	grant := &shareGrant{GrantID: "round13-grant-accept", DeviceID: "device-a", OwnerUID: "owner-a", GranteeEmail: "guest@example.com", Status: "pending", InviteTokenHash: "hash-a", InviteTokenExpiresAt: 1000, CreatedAt: 10, UpdatedAt: 10}
	if err := store.SaveShareGrant(ctx, grant); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveInviteGrantMapping(ctx, grant.InviteTokenHash, grant.GrantID); err != nil {
		t.Fatal(err)
	}
	hook := &injectedRedisReplyLoss{script: luaAcceptInvite, scriptMatch: "invite_email_mismatch"}
	store.agentFenceRDB.AddHook(hook)
	accepted, err := store.AcceptShareInviteAtomic(ctx, grant.InviteTokenHash, "guest-uid", grant.GranteeEmail, "guest-device", 20)
	if err != nil || accepted == nil || accepted.Status != "active" || accepted.GranteeUID != "guest-uid" {
		t.Fatalf("grant acceptance lost reply not recovered: grant=%+v err=%v", accepted, err)
	}
}

func TestRoutableRouteActivationRequiresOneExactGeneration(t *testing.T) {
	runForEachStore(t, "RoutableRouteGeneration", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const routeID = "round13-route"
		if err := store.SaveIntegrationRoute(ctx, &integrationRoute{RouteID: routeID, OwnerUID: "owner-a", DeviceID: "device-a", Status: "provisioned", Version: 1}); err != nil {
			t.Fatal(err)
		}
		if _, _, claimed, err := store.ClaimRouteActivation(ctx, routeID, "node-a", "device-a", "token-a", time.Minute); err != nil || !claimed {
			t.Fatalf("claim A: claimed=%v err=%v", claimed, err)
		}
		if _, routable, err := store.GetRoutableRouteActivation(ctx, routeID, "token-a"); err != nil || routable {
			t.Fatalf("pre-subscription generation routable=%v err=%v", routable, err)
		}
		if updated, err := store.SetRouteActivationStatus(ctx, routeID, "node-a", "device-a", "token-a", "active", "active-a"); err != nil || !updated {
			t.Fatalf("activate A: updated=%v err=%v", updated, err)
		}
		if device, routable, err := store.GetRoutableRouteActivation(ctx, routeID, "token-a"); err != nil || !routable || device != "device-a" {
			t.Fatalf("active A: device=%q routable=%v err=%v", device, routable, err)
		}
		if err := store.ForceReleaseRouteLease(ctx, routeID); err != nil {
			t.Fatal(err)
		}
		if _, _, claimed, err := store.ClaimRouteActivation(ctx, routeID, "node-b", "device-a", "token-b", time.Minute); err != nil || !claimed {
			t.Fatalf("claim B: claimed=%v err=%v", claimed, err)
		}
		if _, routable, _ := store.GetRoutableRouteActivation(ctx, routeID, "token-a"); routable {
			t.Fatal("predecessor token remained routable")
		}
		if _, routable, _ := store.GetRoutableRouteActivation(ctx, routeID, "token-b"); routable {
			t.Fatal("successor became routable before status commit")
		}
	})
}
