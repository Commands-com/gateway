package gateway

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
)

// Spec 57 review hardening round 2 regression tests.

func newFollowupHandlerWithOptions(mutate func(cfg *config.Config), opts HandlerOptions) *Handler {
	cfg := &config.Config{
		FrontendURL:             "https://frontend.example",
		StateBackend:            config.StateBackendMemory,
		PublicBaseURL:           "http://localhost:8080",
		RequireEncryptedFrames:  true,
		AttachmentHintFreeBytes: config.DefaultAttachmentHintFreeBytes,
	}
	if mutate != nil {
		mutate(cfg)
	}
	return NewHandlerWithOptions(cfg, opts)
}

func waitForFreshSecond() {
	now := time.Now()
	next := now.Truncate(time.Second).Add(time.Second)
	time.Sleep(next.Sub(now) + 5*time.Millisecond)
}

// closedTCPPort returns a loopback port that nothing listens on.
func closedTCPPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// hookStore wraps a StateStore to inject failures or a one-shot side effect
// before UpdateSession delegates.
type hookStore struct {
	StateStore
	mu           sync.Mutex
	beforeUpdate func(sessionID string)       // runs once, then clears itself
	updateErr    func(sessionID string) error // consulted on every call
}

func (s *hookStore) UpdateSession(ctx context.Context, sessionID string, fn SessionMutator) (*sessionState, error) {
	s.mu.Lock()
	hook := s.beforeUpdate
	s.beforeUpdate = nil
	failFn := s.updateErr
	s.mu.Unlock()
	if hook != nil {
		hook(sessionID)
	}
	if failFn != nil {
		if err := failFn(sessionID); err != nil {
			return nil, err
		}
	}
	return s.StateStore.UpdateSession(ctx, sessionID, fn)
}

func (s *hookStore) AppendSessionEventAndAdvanceAgentSeq(ctx context.Context, sessionID, deviceID, handshakeID string, seq int, payload []byte, maxBacklog int, updatedAt int64) (sessionEvent, *sessionState, error) {
	s.mu.Lock()
	hook := s.beforeUpdate
	s.beforeUpdate = nil
	s.mu.Unlock()
	if hook != nil {
		hook(sessionID)
	}
	return s.StateStore.AppendSessionEventAndAdvanceAgentSeq(ctx, sessionID, deviceID, handshakeID, seq, payload, maxBacklog, updatedAt)
}

func (s *hookStore) setUpdateErr(fn func(string) error) {
	s.mu.Lock()
	s.updateErr = fn
	s.mu.Unlock()
}

func (s *hookStore) setBeforeUpdate(fn func(string)) {
	s.mu.Lock()
	s.beforeUpdate = fn
	s.mu.Unlock()
}

// publishFailBus makes every cross-node relay publish fail with err.
type publishFailBus struct {
	MessageBus
	err error
}

func (b *publishFailBus) PublishAgentRelay(context.Context, string, AgentRelayMessage) error {
	return b.err
}

// captureForwarded replaces the agent write hook with a recorder and returns
// a snapshot function (establishAcknowledgedSession's own slice is not
// visible to callers after it returns).
func captureForwarded(h *Handler) func() []map[string]any {
	var mu sync.Mutex
	var frames []map[string]any
	h.agentWriteFn = func(_ *agentConn, payload map[string]any) error {
		mu.Lock()
		frames = append(frames, payload)
		mu.Unlock()
		return nil
	}
	return func() []map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return append([]map[string]any(nil), frames...)
	}
}

// moveDeviceToOtherNode detaches the local agent and marks the device as
// connected + owned by `node`, so relays go through the bus.
func moveDeviceToOtherNode(t *testing.T, h *Handler, node string) {
	t.Helper()
	ctx := context.Background()
	h.mu.Lock()
	delete(h.agents, "devowner1")
	h.mu.Unlock()
	if _, _, err := h.store.ClaimAgentOwnership(ctx, "devowner1", "owner1", node, "conn-remote", time.Minute); err != nil {
		t.Fatalf("claim ownership: %v", err)
	}
	if err := h.store.SetDeviceOnline(ctx, "devowner1", node, "conn-remote", time.Now().UTC(), time.Minute); err != nil {
		t.Fatalf("set device online: %v", err)
	}
}

// ── P1: payload byte budget covers every frame; general FPS limiter ──

func TestSmallPromptFramesExhaustPayloadByteBudget(t *testing.T) {
	const budget = 256 << 10
	h := newFollowupHandler(func(cfg *config.Config) {
		cfg.AttachmentDailyByteLimit = budget
		cfg.AttachmentFramesPerSecond = 1 // would 429 these frames if they were attachment-class
		cfg.SessionFramesPerSecond = 0    // disabled: this test is about bytes
	})
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sesschunk1", "hs_chunk_1", "owner1", "owner@example.com")
	forwarded := captureForwarded(h)
	ctx := context.Background()

	chunk := strings.Repeat("Q", 4<<10) // 4 KiB ciphertext, far below the 16 KiB hint-free threshold
	statuses := map[int]int{}
	errs := map[string]int{}
	firstReject := 0
	// A rejected frame's seq is rolled back (round 3: admission is strictly
	// contiguous), so the next attempt reuses it.
	seq := 1
	for i := 1; i <= 100; i++ {
		status, out := rawPost(t, app, "/gateway/v1/sessions/sesschunk1/messages",
			encryptedMessage("chunk", seq, map[string]any{"message_kind": "prompt", "ciphertext": chunk}),
			"owner1", "owner@example.com", "chunk-idem-"+strconv.Itoa(i))
		if status == fiber.StatusAccepted {
			seq++
		}
		statuses[status]++
		if e, _ := out["error"].(string); e != "" {
			errs[e]++
		}
		if status == fiber.StatusRequestEntityTooLarge && firstReject == 0 {
			firstReject = i
		}
		if status == fiber.StatusRequestEntityTooLarge && out["error"] != "attachment_byte_limit_exceeded" {
			t.Fatalf("frame %d: expected attachment_byte_limit_exceeded, got %v", i, out)
		}
		if firstReject > 0 && status != fiber.StatusRequestEntityTooLarge {
			t.Fatalf("frame %d: budget was exhausted at frame %d but got %d %v", i, firstReject, status, out)
		}
	}
	accepted := statuses[fiber.StatusAccepted]
	if accepted == 0 || accepted >= 100 {
		t.Fatalf("expected the 256 KiB budget to admit some but not all 100 x 4 KiB prompt frames, got statuses=%v errors=%v", statuses, errs)
	}
	if statuses[fiber.StatusTooManyRequests] != 0 {
		t.Fatalf("small prompt frames must not be attachment-class (no 429): %v", statuses)
	}
	metered := h.usage.readCurrentAttachmentBytes(ctx, "owner1")
	if metered <= 0 || metered > budget {
		t.Fatalf("metered bytes must stay within the budget: got %d budget %d", metered, budget)
	}
	if metered < budget-(5<<10) {
		t.Fatalf("budget should be nearly spent before refusing: metered %d budget %d", metered, budget)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != int64(accepted) {
		t.Fatalf("only accepted frames are billed: messagesToday=%d accepted=%d", got, accepted)
	}
	if got := len(forwarded()); got != accepted {
		t.Fatalf("expected %d relayed frames, got %d", accepted, got)
	}
}

func TestSessionFramesPerSecondLimitsAllFrames(t *testing.T) {
	const limit = 5
	run := func(t *testing.T, h *Handler) {
		app := newGatewayTestApp(h)
		establishAcknowledgedSession(t, h, app, "sessfps1", "hs_fps_1", "owner1", "owner@example.com")
		ctx := context.Background()

		waitForFreshSecond()
		var rejected []int
		for i := 1; i <= limit+3; i++ {
			status, out := rawPost(t, app, "/gateway/v1/sessions/sessfps1/messages",
				encryptedMessage("fps", i, map[string]any{"message_kind": "prompt"}),
				"owner1", "owner@example.com", "fps-idem-"+strconv.Itoa(i))
			switch {
			case i <= limit && status != fiber.StatusAccepted:
				t.Fatalf("frame %d within the limit: got %d %v", i, status, out)
			case i > limit && status != fiber.StatusTooManyRequests:
				t.Fatalf("frame %d above the limit: expected 429, got %d %v", i, status, out)
			case i > limit:
				if out["error"] != "session_rate_limited" || out["limit_per_second"] != float64(limit) {
					t.Fatalf("frame %d: unexpected 429 body %v", i, out)
				}
				rejected = append(rejected, i)
			}
		}
		if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != limit {
			t.Fatalf("rate-limited frames must not be billed: messagesToday=%d", got)
		}
		// A 429 consumes neither the seq nor the idempotency key: the very
		// same frame is accepted once the window has moved on (a full second
		// for the Redis sliding window; the fixed window is a subset).
		time.Sleep(1100 * time.Millisecond)
		for _, i := range rejected {
			status, out := rawPost(t, app, "/gateway/v1/sessions/sessfps1/messages",
				encryptedMessage("fps", i, map[string]any{"message_kind": "prompt"}),
				"owner1", "owner@example.com", "fps-idem-"+strconv.Itoa(i))
			if status != fiber.StatusAccepted {
				t.Fatalf("retry of rate-limited frame %d: got %d %v", i, status, out)
			}
		}
	}

	t.Run("memory", func(t *testing.T) {
		run(t, newFollowupHandler(func(cfg *config.Config) { cfg.SessionFramesPerSecond = limit }))
	})
	t.Run("redis", func(t *testing.T) {
		rdb := newTestRedisClient(t)
		h := newFollowupHandlerWithOptions(func(cfg *config.Config) { cfg.SessionFramesPerSecond = limit },
			HandlerOptions{RedisClient: rdb, NodeID: "node-fps"})
		t.Cleanup(h.Close)
		run(t, h)
		keys, err := rdb.Keys(context.Background(), sessionFrameRateKeyPrefix+"sessfps1:*").Result()
		if err != nil || len(keys) == 0 {
			t.Fatalf("expected the limiter window to live in redis, keys=%v err=%v", keys, err)
		}
	})
}

// P2: the Redis limiter is one window shared by every node.
func TestRedisFrameLimiterSharedAcrossNodes(t *testing.T) {
	rdb := newTestRedisClient(t)
	hA := newFollowupHandlerWithOptions(nil, HandlerOptions{RedisClient: rdb, NodeID: "node-a"})
	hB := newFollowupHandlerWithOptions(nil, HandlerOptions{RedisClient: rdb, NodeID: "node-b"})
	t.Cleanup(hA.Close)
	t.Cleanup(hB.Close)
	ctx := context.Background()
	now := time.Now().UTC()

	for i := 0; i < 3; i++ {
		if !hA.allowSessionFrame(ctx, "sess-shared", frameClassAll, 3, now, "") {
			t.Fatalf("node A frame %d should be admitted", i+1)
		}
	}
	if hB.allowSessionFrame(ctx, "sess-shared", frameClassAll, 3, now, "") {
		t.Fatalf("node B must see node A's frames in the shared window")
	}
	if !hB.allowSessionFrame(ctx, "sess-shared", frameClassAttachment, 1, now, "") {
		t.Fatalf("classes are independent windows")
	}
	if n := rdb.ZCard(ctx, sessionFrameRateKeyPrefix+"sess-shared:"+frameClassAll).Val(); n != 3 {
		t.Fatalf("expected 3 members in the shared window, got %d", n)
	}
	time.Sleep(1100 * time.Millisecond)
	if !hB.allowSessionFrame(ctx, "sess-shared", frameClassAll, 3, time.Now().UTC(), "") {
		t.Fatalf("window must slide after one second")
	}
	// Node-local state is not used while Redis answers.
	local := hA.frameRate.len()
	if local != 0 {
		t.Fatalf("redis-backed limiter must not populate the local window, got %d entries", local)
	}
}

// ── P1: Redis reservation failures fail closed ──

func TestUsageRedisDefiniteFailureFailsClosed(t *testing.T) {
	rdb := redis.NewClient(&redis.Options{Addr: closedTCPPort(t), DialTimeout: 300 * time.Millisecond, MaxRetries: -1})
	t.Cleanup(func() { _ = rdb.Close() })
	svc := newUsageService(&config.Config{}, rdb, nil)
	t.Cleanup(svc.Close)
	ctx := context.Background()

	res, today, err := svc.tryConsumeMessage(ctx, "u1", 1, 10, "")
	if !errors.Is(err, ErrUsageUnavailable) || res != nil || today != 0 {
		t.Fatalf("expected ErrUsageUnavailable, got res=%v today=%d err=%v", res, today, err)
	}
	if isAmbiguousUsageError(err) {
		t.Fatalf("a dial failure is a definite (not ambiguous) error: %v", err)
	}
	bres, _, err := svc.tryConsumeAttachmentBytes(ctx, "u1", 100, 1000, "")
	if !errors.Is(err, ErrUsageUnavailable) || bres != nil || isAmbiguousUsageError(err) {
		t.Fatalf("expected definite ErrUsageUnavailable for bytes, got res=%v err=%v", bres, err)
	}
	receipt := &usageReservation{UserID: "u1", Day: usageDay(time.Now().UTC()), Delta: 1}
	if err := svc.refundMessage(ctx, receipt); !errors.Is(err, ErrUsageUnavailable) {
		t.Fatalf("refund must report the backend error, got %v", err)
	}
	if err := svc.refundAttachmentBytes(ctx, receipt); !errors.Is(err, ErrUsageUnavailable) {
		t.Fatalf("byte refund must report the backend error, got %v", err)
	}
	// Never a node-local fallback in a Redis deployment.
	if n := len(svc.usageByUser); n != 0 {
		t.Fatalf("redis failure must not touch the in-memory counters, got %d entries", n)
	}
	if got := svc.readCurrentMessageUsage(ctx, "u1").MessagesToday; got != 0 {
		t.Fatalf("no charge expected, got %d", got)
	}
}

func TestUsageRedisTimeoutIsAmbiguousAndSentOnce(t *testing.T) {
	// A server that completes the connection handshake (HELLO) but never
	// answers any other command: every script call times out AFTER it was
	// sent, which is the ambiguous case.
	rdb, evalCommands := startHangingRedis(t)
	svc := newUsageService(&config.Config{}, rdb, nil)
	t.Cleanup(svc.Close)
	ctx := context.Background()

	res, _, err := svc.tryConsumeMessage(ctx, "u2", 1, 10, "")
	if !errors.Is(err, ErrUsageUnavailable) {
		t.Fatalf("expected ErrUsageUnavailable, got res=%v err=%v", res, err)
	}
	if !isAmbiguousUsageError(err) {
		t.Fatalf("a reply timeout after the send is ambiguous: %v", err)
	}
	// The exact reservation token is unreadable, so no refundable receipt may
	// be invented. The ambiguous error is what makes the caller retain its
	// idempotency/sequence guard and leave any possible charge standing.
	if res != nil {
		t.Fatalf("unproven reservation must not return a refundable receipt, got %+v", res)
	}
	if got := evalCommands.Load(); got != 1 {
		t.Fatalf("the reservation script must be sent exactly once (no client retries), got %d", got)
	}
	// Ambiguous bytes reservation too, and still exactly one command each.
	bres, _, err := svc.tryConsumeAttachmentBytes(ctx, "u2", 10, 100, "")
	if !isAmbiguousUsageError(err) {
		t.Fatalf("expected ambiguous byte reserve error, got %v", err)
	}
	if bres != nil {
		t.Fatalf("unproven byte reservation must not return a refundable receipt, got %+v", bres)
	}
	if got := evalCommands.Load(); got != 2 {
		t.Fatalf("expected exactly one command per reservation attempt, got %d", got)
	}
	if got := evalCommands.Load(); got != 2 {
		t.Fatalf("skipped refunds must not touch the backend, got %d commands", got)
	}
	if n := len(svc.usageByUser); n != 0 {
		t.Fatalf("ambiguous failure must not fall back to memory, got %d entries", n)
	}
}

func TestUsageBackendUnavailableFailsClosedAtHandler(t *testing.T) {
	rdb := redis.NewClient(&redis.Options{Addr: closedTCPPort(t), DialTimeout: 300 * time.Millisecond, MaxRetries: -1})
	t.Cleanup(func() { _ = rdb.Close() })
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.AttachmentDailyByteLimit = 1 << 20
		cfg.SessionFramesPerSecond = 50
	}, HandlerOptions{RedisClient: rdb})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessusage503", "hs_usage_503", "owner1", "owner@example.com")
	forwarded := captureForwarded(h)
	ctx := context.Background()

	for attempt := 1; attempt <= 2; attempt++ {
		resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessusage503/messages",
			encryptedMessage("u503", 1, nil), "owner1", "owner@example.com", fiber.StatusServiceUnavailable,
			map[string]string{"X-Idempotency-Key": "usage-503-idem"})
		// Attempt 2 reuses seq + key: the first attempt must have released
		// both (otherwise this would be duplicate_request / replay_detected).
		if resp["error"] != "usage_unavailable" || resp["retryable"] != true {
			t.Fatalf("attempt %d: expected 503 usage_unavailable, got %v", attempt, resp)
		}
	}
	state, _, _ := h.store.GetSession(ctx, "sessusage503")
	if state.SeqClientToAgent != 0 {
		t.Fatalf("seq reservation must be rolled back, got %d", state.SeqClientToAgent)
	}
	if got := forwarded(); len(got) != 0 {
		t.Fatalf("nothing may be relayed when usage cannot be reserved, forwarded=%v", got)
	}
	if n := len(h.usage.usageByUser); n != 0 {
		t.Fatalf("no node-local accounting in a redis deployment, got %d entries", n)
	}
}

// ── P1: relay outcome classification ──

func TestLocalWriteErrorIsAmbiguous(t *testing.T) {
	h := newQuotaHandler(50, func(cfg *config.Config) {
		cfg.RequireEncryptedFrames = true
		cfg.AttachmentDailyByteLimit = 1 << 20
	})
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sesswrite1", "hs_write_1", "owner1", "owner@example.com")
	ctx := context.Background()

	h.agentWriteFn = func(_ *agentConn, _ map[string]any) error { return errors.New("write: broken pipe") }
	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sesswrite1/messages",
		encryptedMessage("w1", 1, nil), "owner1", "owner@example.com", fiber.StatusAccepted,
		map[string]string{"X-Idempotency-Key": "write-idem-1"})
	if resp["status"] != "delivery_unconfirmed" {
		t.Fatalf("a failed WebSocket write is ambiguous: expected delivery_unconfirmed, got %v", resp)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != 1 {
		t.Fatalf("ambiguous delivery keeps the charge, got messagesToday=%d", got)
	}
	if got := h.usage.readCurrentAttachmentBytes(ctx, "owner1"); got <= 0 {
		t.Fatalf("ambiguous delivery keeps the byte charge, got %d", got)
	}
	state, _, _ := h.store.GetSession(ctx, "sesswrite1")
	if state.SeqClientToAgent != 1 {
		t.Fatalf("ambiguous delivery keeps the seq reservation, got %d", state.SeqClientToAgent)
	}
	// Both reservations are kept: the same seq is a replay, and a fresh seq
	// under the same idempotency key is a duplicate.
	assertReservationsKept(t, app, "sesswrite1", "write-idem-1", 1)
}

// assertReservationsKept checks that seq `seq` and idempotency key `idem`
// are still reserved on the session after an ambiguous delivery.
func assertReservationsKept(t *testing.T, app *fiber.App, sessionID, idem string, seq int) {
	t.Helper()
	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/"+sessionID+"/messages",
		encryptedMessage("retry", seq, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": idem})
	if resp["error"] != "replay_detected" {
		t.Fatalf("expected replay_detected for the kept seq, got %v", resp)
	}
	resp = mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/"+sessionID+"/messages",
		encryptedMessage("retry", seq+1, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": idem})
	if resp["error"] != "duplicate_request" {
		t.Fatalf("expected duplicate_request for the kept idempotency key, got %v", resp)
	}
}

func TestBusPublishErrorIsAmbiguous(t *testing.T) {
	bus := &publishFailBus{MessageBus: NewInMemoryMessageBus(), err: errors.New("redis: i/o timeout")}
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.AttachmentDailyByteLimit = 1 << 20
	}, HandlerOptions{Bus: bus})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessbus1", "hs_bus_1", "owner1", "owner@example.com")
	ctx := context.Background()
	moveDeviceToOtherNode(t, h, "other-node")

	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessbus1/messages",
		encryptedMessage("b1", 1, nil), "owner1", "owner@example.com", fiber.StatusAccepted,
		map[string]string{"X-Idempotency-Key": "bus-idem-1"})
	if resp["status"] != "delivery_unconfirmed" {
		t.Fatalf("a failed bus publish is ambiguous: expected delivery_unconfirmed, got %v", resp)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != 1 {
		t.Fatalf("ambiguous delivery keeps the charge, got messagesToday=%d", got)
	}
	state, _, _ := h.store.GetSession(ctx, "sessbus1")
	if state.SeqClientToAgent != 1 {
		t.Fatalf("ambiguous delivery keeps the seq reservation, got %d", state.SeqClientToAgent)
	}
	assertReservationsKept(t, app, "sessbus1", "bus-idem-1", 1)
}

func TestBusNoSubscribersIsDefinite(t *testing.T) {
	h := newFollowupHandler(func(cfg *config.Config) { cfg.AttachmentDailyByteLimit = 1 << 20 })
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessnosub1", "hs_nosub_1", "owner1", "owner@example.com")
	ctx := context.Background()
	// Owned by a node nobody subscribes for: PUBLISH reports zero receivers
	// before anything could have been written.
	moveDeviceToOtherNode(t, h, "ghost-node")

	for attempt := 1; attempt <= 2; attempt++ {
		resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessnosub1/messages",
			encryptedMessage("n1", 1, nil), "owner1", "owner@example.com", fiber.StatusServiceUnavailable,
			map[string]string{"X-Idempotency-Key": "nosub-idem-1"})
		if resp["error"] != "agent_unavailable" {
			t.Fatalf("attempt %d: expected agent_unavailable, got %v", attempt, resp)
		}
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != 0 {
		t.Fatalf("definite non-delivery refunds the message, got messagesToday=%d", got)
	}
	if got := h.usage.readCurrentAttachmentBytes(ctx, "owner1"); got != 0 {
		t.Fatalf("definite non-delivery refunds the bytes, got %d", got)
	}
	state, _, _ := h.store.GetSession(ctx, "sessnosub1")
	if state.SeqClientToAgent != 0 {
		t.Fatalf("definite non-delivery rolls back the seq, got %d", state.SeqClientToAgent)
	}
}

func TestRelayNackClassification(t *testing.T) {
	h := newFollowupHandler(func(cfg *config.Config) { cfg.AttachmentDailyByteLimit = 1 << 20 })
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessnack1", "hs_nack_1", "owner1", "owner@example.com")
	ctx := context.Background()
	moveDeviceToOtherNode(t, h, "other-node")

	relayCh := make(chan AgentRelayMessage, 16)
	unsub, err := h.bus.SubscribeAgentRelay(ctx, "other-node", relayCh)
	if err != nil {
		t.Fatalf("subscribe relay: %v", err)
	}
	t.Cleanup(unsub)
	nacks := make(chan AgentRelayAckMessage, 8)
	go func() {
		for msg := range relayCh {
			ack := <-nacks
			ack.RelayID = msg.RelayID
			_ = h.bus.PublishAgentRelayAck(context.Background(), msg.RelayID, ack)
		}
	}()

	seq := 0
	post := func(idem string, nack AgentRelayAckMessage) (int, map[string]any) {
		seq++
		nacks <- nack
		return rawPost(t, app, "/gateway/v1/sessions/sessnack1/messages",
			encryptedMessage("nk", seq, nil), "owner1", "owner@example.com", idem)
	}
	charged := func() int64 { return h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday }

	// Receiver never attempted a write (flag set): definite → refund.
	status, out := post("nack-idem-1", AgentRelayAckMessage{OK: false, Error: "agent_not_connected", NotAttempted: true})
	if status != fiber.StatusServiceUnavailable || out["error"] != "agent_unavailable" || charged() != 0 {
		t.Fatalf("not-attempted NACK: expected 503 agent_unavailable and a refund, got %d %v charged=%d", status, out, charged())
	}
	// The seq was rolled back, so the next frame reuses it.
	seq--

	// write_failed: the remote write was attempted → ambiguous, charge kept.
	status, out = post("nack-idem-2", AgentRelayAckMessage{OK: false, Error: "write_failed"})
	if status != fiber.StatusAccepted || out["status"] != "delivery_unconfirmed" || charged() != 1 {
		t.Fatalf("write_failed NACK: expected 202 delivery_unconfirmed with the charge kept, got %d %v charged=%d", status, out, charged())
	}

	// Older receiver without the flag but with a known not-attempted reason.
	status, out = post("nack-idem-3", AgentRelayAckMessage{OK: false, Error: "no_longer_owner"})
	if status != fiber.StatusServiceUnavailable || out["error"] != "agent_unavailable" || charged() != 1 {
		t.Fatalf("no_longer_owner NACK: expected 503 and refund, got %d %v charged=%d", status, out, charged())
	}
	seq--

	// Unknown reason → ambiguous (conservative).
	status, out = post("nack-idem-4", AgentRelayAckMessage{OK: false, Error: "mystery"})
	if status != fiber.StatusAccepted || out["status"] != "delivery_unconfirmed" || charged() != 2 {
		t.Fatalf("unknown NACK: expected 202 delivery_unconfirmed, got %d %v charged=%d", status, out, charged())
	}

	// Positive ACK → forwarded.
	status, out = post("nack-idem-5", AgentRelayAckMessage{OK: true})
	if status != fiber.StatusAccepted || out["status"] != "forwarded_to_agent" || charged() != 3 {
		t.Fatalf("ACK: expected forwarded_to_agent, got %d %v charged=%d", status, out, charged())
	}
}

func TestRelayFailureClassificationHelpers(t *testing.T) {
	if !isDefiniteRelayFailure(relayDefinite(relayCodeAgentNotConnected, nil)) {
		t.Fatalf("definite failure misclassified")
	}
	if isDefiniteRelayFailure(relayAmbiguous(relayCodeRelayTimeout, nil)) {
		t.Fatalf("ambiguous failure misclassified")
	}
	if isDefiniteRelayFailure(errors.New("plain error")) {
		t.Fatalf("unknown errors must be treated as ambiguous")
	}
	if relayFailureCode(relayAmbiguous(relayCodeAgentUnavailable, errors.New("x"))) != relayCodeAgentUnavailable {
		t.Fatalf("code extraction failed")
	}
	if !strings.Contains(relayDefinite(relayCodeAgentNotConnected, nil).Error(), "agent_not_connected") {
		t.Fatalf("Error() must keep the code text for legacy string matching")
	}
	if relayNackIsDefinite(AgentRelayAckMessage{Error: "write_failed"}) {
		t.Fatalf("write_failed must be ambiguous")
	}
	if !relayNackIsDefinite(AgentRelayAckMessage{Error: "custom", NotAttempted: true}) {
		t.Fatalf("NotAttempted flag must make any NACK definite")
	}
}

// ── P1: cancel persistence failure ──

func TestCancelNotPersistedReturns503AndDoesNotRelay(t *testing.T) {
	store := &hookStore{StateStore: NewInMemoryStateStore()}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sesscancel503", "hs_cancel_503", "owner1", "owner@example.com")
	forwarded := captureForwarded(h)
	ctx := context.Background()

	storeDown := errors.New("redis: connection refused")
	store.setUpdateErr(func(string) error { return storeDown })
	for attempt := 1; attempt <= 2; attempt++ {
		resp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sesscancel503/cancel", map[string]any{},
			"owner1", "owner@example.com", fiber.StatusServiceUnavailable)
		if resp["error"] != "cancel_not_persisted" || resp["retryable"] != true {
			t.Fatalf("attempt %d: expected cancel_not_persisted, got %v", attempt, resp)
		}
	}
	if got := forwarded(); len(got) != 0 {
		t.Fatalf("no session.cancel may be relayed while the record is still active, forwarded=%v", got)
	}
	state, _, _ := h.store.GetSession(ctx, "sesscancel503")
	if state.Status != "agent_acknowledged" {
		t.Fatalf("record must be untouched, got %q", state.Status)
	}

	// Store recovers: the retry is idempotent and completes the cancel.
	store.setUpdateErr(nil)
	resp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sesscancel503/cancel", map[string]any{},
		"owner1", "owner@example.com", fiber.StatusAccepted)
	if resp["status"] != "forwarded_to_agent" {
		t.Fatalf("expected forwarded_to_agent after recovery, got %v", resp)
	}
	if got := forwarded(); len(got) != 1 || got[0]["type"] != "session.cancel" {
		t.Fatalf("expected exactly one session.cancel after recovery, got %v", got)
	}
	state, _, _ = h.store.GetSession(ctx, "sesscancel503")
	if state.Status != sessionStatusCancelled {
		t.Fatalf("expected cancelled, got %q", state.Status)
	}
	msg := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sesscancel503/messages",
		encryptedMessage("after", 1, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": "cancel503-idem"})
	if msg["error"] != "session_cancelled" {
		t.Fatalf("expected session_cancelled, got %v", msg)
	}
}

// ── P2: cancel-vs-message races re-checked under the seq CAS ──

func TestMessageLosingRaceWithCancelIsRefused(t *testing.T) {
	store := &hookStore{StateStore: NewInMemoryStateStore()}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessrace1", "hs_race_1", "owner1", "owner@example.com")
	forwarded := captureForwarded(h)
	ctx := context.Background()

	// The handler's snapshot sees a live session; the cancel lands right
	// before the seq CAS commits.
	store.setBeforeUpdate(func(string) {
		if _, err := h.markSessionCancelled(ctx, "sessrace1"); err != nil {
			t.Errorf("concurrent cancel: %v", err)
		}
	})
	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessrace1/messages",
		encryptedMessage("race", 1, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": "race-idem-1"})
	if resp["error"] != "session_cancelled" {
		t.Fatalf("expected session_cancelled, got %v", resp)
	}
	if got := forwarded(); len(got) != 0 {
		t.Fatalf("frame must not be relayed after losing the race, forwarded=%v", got)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != 0 {
		t.Fatalf("refused frame must not be billed, got %d", got)
	}
	state, _, _ := h.store.GetSession(ctx, "sessrace1")
	if state.Status != sessionStatusCancelled || state.SeqClientToAgent != 0 {
		t.Fatalf("expected cancelled with seq untouched, got %+v", state)
	}
	// Idempotency key released: the retry is answered by the cancel, not
	// by duplicate_request.
	resp = mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessrace1/messages",
		encryptedMessage("race", 1, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": "race-idem-1"})
	if resp["error"] != "session_cancelled" {
		t.Fatalf("expected session_cancelled on retry, got %v", resp)
	}
}

func TestPlaintextMessageLosingRaceWithCancelIsRefused(t *testing.T) {
	// Without a seq there is no CAS; the pre-relay liveness read catches it.
	store := &hookStore{StateStore: NewInMemoryStateStore()}
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) {
		cfg.RequireEncryptedFrames = false
		cfg.AttachmentDailyByteLimit = 1 << 20
	}, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessrace2", "hs_race_2", "owner1", "owner@example.com")
	forwarded := captureForwarded(h)
	ctx := context.Background()

	// Cancel from inside the usage reservation step (no store update is
	// involved for a plaintext frame until the relay), i.e. after the
	// handler's snapshot and before the write.
	cancelled := false
	h.usage.now = func() time.Time {
		if !cancelled {
			cancelled = true
			if _, err := h.markSessionCancelled(ctx, "sessrace2"); err != nil {
				t.Errorf("concurrent cancel: %v", err)
			}
		}
		return time.Now()
	}
	status, out := rawPost(t, app, "/gateway/v1/sessions/sessrace2/messages",
		map[string]any{"message_id": "p1", "content": "hi"}, "owner1", "owner@example.com", "race2-idem-1")
	if status != fiber.StatusConflict || out["error"] != "session_cancelled" {
		t.Fatalf("expected 409 session_cancelled, got %d %v", status, out)
	}
	if got := forwarded(); len(got) != 0 {
		t.Fatalf("frame must not be relayed after losing the race, forwarded=%v", got)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != 0 {
		t.Fatalf("refused frame must be refunded, got %d", got)
	}
	if got := h.usage.readCurrentAttachmentBytes(ctx, "owner1"); got != 0 {
		t.Fatalf("refused frame must refund its bytes, got %d", got)
	}
}

func TestDeviceFrameLosingRaceWithCancelIsDropped(t *testing.T) {
	store := &hookStore{StateStore: NewInMemoryStateStore()}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessrace3", "hs_race_3", "owner1", "owner@example.com")
	ctx := context.Background()
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-race"}
	base := len(h.replayEvents(ctx, "sessrace3", ""))

	result := map[string]any{
		"type":         "session.result",
		"session_id":   "sessrace3",
		"handshake_id": "hs_race_3",
		"message_id":   "r1",
		"encrypted":    true,
		"ciphertext":   "abc",
		"nonce":        "def",
		"tag":          "ghi",
		"seq":          1,
	}
	// The frame passes the status snapshot; the cancel commits before the
	// seq CAS, which must then refuse to advance/append.
	store.setBeforeUpdate(func(string) {
		if _, err := h.markSessionCancelled(ctx, "sessrace3"); err != nil {
			t.Errorf("concurrent cancel: %v", err)
		}
	})
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, result), conn)
	if got := len(h.replayEvents(ctx, "sessrace3", "")); got != base {
		t.Fatalf("device frame must not be appended after losing the race: events=%d base=%d", got, base)
	}
	state, _, _ := h.store.GetSession(ctx, "sessrace3")
	if state.Status != sessionStatusCancelled || state.SeqAgentToClient != 0 {
		t.Fatalf("expected cancelled with agent seq untouched, got status=%q seq=%d", state.Status, state.SeqAgentToClient)
	}
	// The device's own session.cancelled confirmation is still relayed.
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type": "session.cancelled", "session_id": "sessrace3", "handshake_id": "hs_race_3",
	}), conn)
	if got := len(h.replayEvents(ctx, "sessrace3", "")); got != base+1 {
		t.Fatalf("session.cancelled must still be appended, events=%d base=%d", got, base)
	}
}

// ── P2: refunds across midnight ──

func exerciseRefundAcrossMidnight(t *testing.T, svc *usageService) {
	t.Helper()
	ctx := context.Background()
	const uid = "midnight-user"
	var (
		clockMu sync.Mutex
		clock   = time.Date(2026, 8, 28, 23, 59, 59, 0, time.UTC)
	)
	svc.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clock
	}
	setClock := func(ts time.Time) {
		clockMu.Lock()
		clock = ts
		clockMu.Unlock()
	}

	// Charged on day D.
	msgRes, _, err := svc.tryConsumeMessage(ctx, uid, 1, 0, "")
	if err != nil || msgRes.Day != "2026-08-28" {
		t.Fatalf("reserve on D: res=%+v err=%v", msgRes, err)
	}
	bytesRes, _, err := svc.tryConsumeAttachmentBytes(ctx, uid, 500, 0, "")
	if err != nil || bytesRes.Day != "2026-08-28" {
		t.Fatalf("reserve bytes on D: res=%+v err=%v", bytesRes, err)
	}

	// Day D+1: fresh counters with one message and 100 bytes.
	setClock(time.Date(2026, 8, 29, 0, 0, 1, 0, time.UTC))
	if _, today, err := svc.tryConsumeMessage(ctx, uid, 1, 0, ""); err != nil || today != 1 {
		t.Fatalf("reserve on D+1: today=%d err=%v", today, err)
	}
	if _, used, err := svc.tryConsumeAttachmentBytes(ctx, uid, 100, 0, ""); err != nil || used != 100 {
		t.Fatalf("reserve bytes on D+1: used=%d err=%v", used, err)
	}

	// Refunding D's reservations must not credit D+1.
	if err := svc.refundMessage(ctx, msgRes); err != nil {
		t.Fatalf("refund message: %v", err)
	}
	if err := svc.refundAttachmentBytes(ctx, bytesRes); err != nil {
		t.Fatalf("refund bytes: %v", err)
	}
	snap := svc.readCurrentMessageUsage(ctx, uid)
	if snap.MessagesToday != 1 {
		t.Fatalf("D+1 daily count must be untouched by D's refund, got %d", snap.MessagesToday)
	}
	if snap.TotalMessages != 1 {
		t.Fatalf("all-time total must reflect the refund (2-1), got %d", snap.TotalMessages)
	}
	if got := svc.readCurrentAttachmentBytes(ctx, uid); got != 100 {
		t.Fatalf("D+1 byte meter must be untouched by D's refund, got %d", got)
	}
	// Refunding the same exact receipt again is an idempotent no-op and cannot
	// touch either the charged day or the current day.
	if err := svc.refundMessage(ctx, msgRes); err != nil {
		t.Fatalf("second refund: %v", err)
	}
	if got := svc.readCurrentMessageUsage(ctx, uid); got.MessagesToday != 1 || got.TotalMessages != 1 {
		t.Fatalf("after second refund: %+v", got)
	}
}

func TestRefundAfterMidnightCreditsChargedDayMemory(t *testing.T) {
	svc := newUsageService(&config.Config{}, nil, nil)
	exerciseRefundAcrossMidnight(t, svc)
}

func TestRefundAfterMidnightCreditsChargedDayRedis(t *testing.T) {
	rdb := newTestRedisClient(t)
	svc := newUsageService(&config.Config{}, rdb, nil)
	t.Cleanup(svc.Close)
	exerciseRefundAcrossMidnight(t, svc)
	ctx := context.Background()
	if n, _ := rdb.Get(ctx, usageDailyKey("midnight-user", "2026-08-28")).Int64(); n != 0 {
		t.Fatalf("D's counter must be refunded (clamped at zero), got %d", n)
	}
	if n, _ := rdb.Get(ctx, usageAttachmentDailyKey("midnight-user", "2026-08-28")).Int64(); n != 0 {
		t.Fatalf("D's byte meter must be refunded, got %d", n)
	}
	if n, _ := rdb.Get(ctx, usageDailyKey("midnight-user", "2026-08-29")).Int64(); n != 1 {
		t.Fatalf("D+1 counter must be untouched, got %d", n)
	}
	// A refund with an exact charged receipt for a day whose meter already
	// expired is a no-op and does not recreate the meter.
	svc.now = func() time.Time { return time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC) }
	expiredReceipt, _, err := svc.tryConsumeAttachmentBytes(ctx, "midnight-user", 10, 0, "")
	if err != nil {
		t.Fatalf("expired-day reserve setup: %v", err)
	}
	if err := rdb.Del(ctx, usageAttachmentDailyKey("midnight-user", "2026-08-01")).Err(); err != nil {
		t.Fatalf("expire old byte meter: %v", err)
	}
	if err := svc.refundAttachmentBytes(ctx, expiredReceipt); err != nil {
		t.Fatalf("expired-day refund: %v", err)
	}
	if exists := rdb.Exists(ctx, usageAttachmentDailyKey("midnight-user", "2026-08-01")).Val(); exists != 0 {
		t.Fatalf("refund must not create a meter for an expired day")
	}
}
