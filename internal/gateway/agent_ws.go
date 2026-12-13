package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fastws "github.com/fasthttp/websocket"
	"github.com/gofiber/contrib/v3/websocket"
	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/auth"
)

// relayNonce is a per-process random value included in relay correlation IDs
// to guarantee global uniqueness even when nodeID repeats across restarts
// (e.g. containerized deployments where hostname and PID are recycled).
var relayNonce = func() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		// Fallback: use timestamp nanoseconds if crypto/rand fails.
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}()

var errHandshakeCommitRetryExhausted = errors.New("handshake_version_conflict_retry_exhausted")

const (
	maxAgentConnectionsPerOwner = 50
	// Setup admission is separate from the live-connection count because a
	// reconnect for an existing device is intentionally excluded from that
	// count. Without explicit setup bounds, arbitrarily many authenticated
	// reconnects can park ahead of the per-device setup lock. One active setup
	// plus one successor is enough to preserve orderly replacement without
	// turning the lock into an unbounded socket/goroutine queue.
	maxAgentSetupsPerOwner  = maxAgentConnectionsPerOwner
	maxAgentSetupsPerDevice = 2

	// Store work performed while an inbound agent frame holds the ownership
	// fence is explicitly bounded. A cancelled-handshake response may then do
	// at most two payload writes, and central transport maintenance may prepend
	// one transport.renew write. Releasing a renewable fence can wait
	// for one in-flight renewal, its final validity check, and exact-token
	// cleanup, each bounded by presenceStoreTimeout. Detached terminal retries
	// retain the frame's absolute deadline, so they do not add another budget.
	// This is the configured worst hold used by the Redis lease invariant.
	agentInboundFenceWorkTimeout = 25 * time.Second
	agentFenceReleaseMaxHold     = 3 * presenceStoreTimeout
	agentOwnershipFenceMaxHold   = agentInboundFenceWorkTimeout + 3*wsWriteTimeout + agentFenceReleaseMaxHold

	// After a live holder releases, setup still performs an owner read; its own
	// acquire+Claim+release; optional eviction; a second acquire, validation and
	// release; two bounded transport writes; and the exact-generation finalize.
	// Keep this explicit headroom separate from time spent waiting on the holder.
	agentConnectPostFenceSetupMax = 14*presenceStoreTimeout + 2*wsWriteTimeout

	// Connect setup waits behind the device's local setup lock and then behind
	// the distributed fence, both of which a live generation can legitimately
	// hold for agentOwnershipFenceMaxHold. Waiting is correct; waiting
	// FOREVER is not: the socket's read loop has not started, so nothing can
	// cancel it, and every further connect for the device queues behind it
	// before the per-owner connection cap is applied. Bound it just past the
	// worst legitimate hold and fail the socket honestly instead.
	agentConnectSetupBudget = agentOwnershipFenceMaxHold + agentConnectPostFenceSetupMax + 5*time.Second

	// Cross-node relay delivery is FIFO per device but concurrent across
	// devices. The bounds cap both goroutines and queued near-max frames.
	maxAgentRelayDeviceWorkers = 64
	agentRelayDeviceQueueDepth = 1
	maxCompletedAgentRelays    = 100_000
	agentRelayDedupTTL         = time.Minute
)

func newAgentConnectionID() string {
	// The per-process nonce is the connection epoch. A plain counter repeats
	// after a container restart; delayed same-node teardown/eviction from the
	// prior process could then match and retire the replacement generation.
	return fmt.Sprintf("agt:%s:%d", relayNonce, atomic.AddUint64(&wsConnIDCounter, 1))
}

type agentConn struct {
	deviceID string
	ownerUID string
	connID   string
	// Fiber's contrib wrapper is pooled and clears its embedded socket as soon
	// as the upgrade callback returns. Replacement/eviction paths can outlive
	// that callback, so retain the underlying non-pooled transport instead.
	conn                *fastws.Conn
	lifecycle           *socketLifecycle
	ctx                 context.Context
	cancel              context.CancelFunc
	connectedAt         time.Time
	lastSeenAt          time.Time
	lastLivenessRenewAt time.Time
	lastTransportSeq    int
	transportIssuedAt   time.Time
	transportRenewAt    time.Time
	transportExpiresAt  time.Time
	// enforceOwnership is set only for real WebSocket connections after the
	// distributed ownership claim succeeds. Unit-test synthetic conns default
	// false; production inbound frames are fenced by exact (node, conn) owner.
	enforceOwnership bool
	ready            atomic.Bool
	// draining is set under Handler.mu before a reconnect waits for sendMu.
	// Once set, queued work must stop at the post-sendMu admission check and
	// never acquire the distributed fence for the superseded generation.
	draining atomic.Bool
	// drainMu/drainWait let the serialized socket reader pause an already-read
	// frame while a reconnect claim is unresolved. A failed claim can restore
	// the predecessor without silently consuming one of its protocol frames;
	// a successful claim cancels the predecessor and wakes the same wait.
	drainMu   sync.Mutex
	drainWait chan struct{}
	// sendMu also protects the liveness and transport scheduling timestamps.
	// Every post-setup reader/writer of those fields already holds this mutex via
	// acquireAgentConnectionOwnershipFence.
	sendMu sync.Mutex
}

func (ac *agentConn) beginDraining() {
	if ac == nil {
		return
	}
	ac.drainMu.Lock()
	defer ac.drainMu.Unlock()
	if ac.draining.Load() {
		return
	}
	ac.draining.Store(true)
	ac.drainWait = make(chan struct{})
}

func (ac *agentConn) finishDraining(restored bool) {
	if ac == nil {
		return
	}
	ac.drainMu.Lock()
	if restored {
		ac.draining.Store(false)
	}
	wake := ac.drainWait
	ac.drainWait = nil
	ac.drainMu.Unlock()
	if wake != nil {
		close(wake)
	}
}

func (ac *agentConn) waitForDrainResolution(ctx context.Context, shutdown <-chan struct{}) bool {
	if ac == nil || !ac.draining.Load() {
		return true
	}
	ac.drainMu.Lock()
	wake := ac.drainWait
	stillDraining := ac.draining.Load()
	ac.drainMu.Unlock()
	if !stillDraining || wake == nil {
		return !ac.draining.Load()
	}
	select {
	case <-wake:
		return !ac.draining.Load()
	case <-ctx.Done():
		return false
	case <-shutdown:
		return false
	}
}

// The WebSocket outlives Fiber's wrapper, but fasthttp recycles the underlying
// hijackConn as soon as the upgrade callback returns. All asynchronous socket
// operations must finish before that point, including stale shutdown snapshots.
type socketLifecycle struct {
	conn          *fastws.Conn
	cancel        context.CancelFunc
	interruptOnce sync.Once
	interrupted   atomic.Bool
	mu            sync.RWMutex
}

func (live *socketLifecycle) interrupt() {
	if live == nil {
		return
	}
	live.interruptOnce.Do(func() {
		live.interrupted.Store(true)
		live.cancel()
		interruptAgentTransport(live.conn)
	})
}

// Interrupt before joining writers. Never wait for sendMu to unblock a write.
func (live *socketLifecycle) retire() {
	live.interrupt()
	// Drain writers admitted before interrupt, then release our reference
	// before fasthttp recycles the hijack wrapper.
	live.mu.Lock()
	live.conn = nil
	live.mu.Unlock()
}

func (live *socketLifecycle) withTransport(write func() error) error {
	if live != nil { // Synthetic connections have no upgrade callback.
		live.mu.RLock()
		defer live.mu.RUnlock()
		if live.interrupted.Load() {
			return net.ErrClosed
		}
	}
	return write()
}

func (ac *agentConn) interruptTransport() {
	if ac.lifecycle != nil {
		ac.lifecycle.interrupt()
		return
	}
	interruptAgentTransport(ac.conn)
}

func (h *Handler) ensureAgentLifecycleLocked() context.Context {
	if h.agentLifecycleCtx == nil {
		h.agentLifecycleCtx, h.agentLifecycleCancel = context.WithCancel(context.Background())
	}
	return h.agentLifecycleCtx
}

// beginAgentWork admits one synchronous handler-owned agent operation. The
// closing flag and WaitGroup Add share agentLifecycleMu, which makes Close's
// mark-closing-then-Wait sequence safe from Add/Wait races.
func (h *Handler) beginAgentWork() (context.Context, func(), bool) {
	h.agentLifecycleMu.Lock()
	if h.agentClosing {
		h.agentLifecycleMu.Unlock()
		return nil, nil, false
	}
	ctx := h.ensureAgentLifecycleLocked()
	h.agentWorkWG.Add(1)
	h.agentLifecycleMu.Unlock()

	var once sync.Once
	return ctx, func() {
		once.Do(h.agentWorkWG.Done)
	}, true
}

// beginSSEWork atomically admits and registers an SSE transport with the
// handler lifecycle. Raw-closing these narrowly scoped HTTP connections in
// BeginShutdown interrupts a writer blocked on a client that stopped reading.
func (h *Handler) beginSSEWork(conn net.Conn) (context.Context, func(), bool) {
	h.agentLifecycleMu.Lock()
	if h.agentClosing {
		h.agentLifecycleMu.Unlock()
		return nil, nil, false
	}
	ctx := h.ensureAgentLifecycleLocked()
	h.agentWorkWG.Add(1)
	if h.sseLiveConns == nil {
		h.sseLiveConns = make(map[net.Conn]struct{})
	}
	if conn != nil {
		h.sseLiveConns[conn] = struct{}{}
	}
	h.agentLifecycleMu.Unlock()

	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			h.agentLifecycleMu.Lock()
			delete(h.sseLiveConns, conn)
			h.agentLifecycleMu.Unlock()
			h.agentWorkWG.Done()
		})
	}, true
}

func (h *Handler) goAgentWork(work func(context.Context)) bool {
	ctx, finish, admitted := h.beginAgentWork()
	if !admitted {
		return false
	}
	go func() {
		defer finish()
		work(ctx)
	}()
	return true
}

func (h *Handler) beginAgentSocket(conn *fastws.Conn) (context.Context, *socketLifecycle, func(), bool) {
	h.agentLifecycleMu.Lock()
	if h.agentClosing {
		h.agentLifecycleMu.Unlock()
		return nil, nil, nil, false
	}
	baseCtx := h.ensureAgentLifecycleLocked()
	ctx, cancel := context.WithCancel(baseCtx)
	live := &socketLifecycle{conn: conn, cancel: cancel}
	if h.agentLiveSockets == nil {
		h.agentLiveSockets = make(map[*socketLifecycle]struct{})
	}
	h.agentLiveSockets[live] = struct{}{}
	h.agentWorkWG.Add(1)
	h.agentLifecycleMu.Unlock()

	var once sync.Once
	finish := func() {
		once.Do(func() {
			live.retire()
			h.agentLifecycleMu.Lock()
			delete(h.agentLiveSockets, live)
			h.agentLifecycleMu.Unlock()
			h.agentWorkWG.Done()
		})
	}
	return ctx, live, finish, true
}

func (h *Handler) isAgentClosing() bool {
	h.agentLifecycleMu.Lock()
	closing := h.agentClosing
	h.agentLifecycleMu.Unlock()
	return closing
}

// agentConnectLock serializes setup/supersession for one device without
// making an unrelated device wait behind a Redis fence or slow old socket.
// refs includes the holder and waiters so the exact-key entry can be removed
// when the last setup leaves.
type agentConnectLock struct {
	token chan struct{}
	refs  int
}

// tryAcquireAgentSetupSlot bounds authenticated connections before they can
// wait on the per-device setup lock. The returned release is idempotent and
// must be held through transport initialization, matching the lifetime of the
// setup lock rather than the WebSocket lifetime.
func (h *Handler) tryAcquireAgentSetupSlot(ownerUID, deviceID string) (func(), bool) {
	ownerUID = strings.TrimSpace(ownerUID)
	deviceID = strings.TrimSpace(deviceID)
	if ownerUID == "" || deviceID == "" {
		return nil, false
	}
	// Hold the lifecycle admission mutex through the counter reservation. Once
	// Close marks agentClosing, no setup can slip through on a stale pre-check.
	h.agentLifecycleMu.Lock()
	if h.agentClosing {
		h.agentLifecycleMu.Unlock()
		return nil, false
	}
	h.agentConnectMu.Lock()
	if h.agentSetupByOwner == nil {
		h.agentSetupByOwner = make(map[string]int)
	}
	if h.agentSetupByDevice == nil {
		h.agentSetupByDevice = make(map[string]int)
	}
	if h.agentSetupByOwner[ownerUID] >= maxAgentSetupsPerOwner ||
		h.agentSetupByDevice[deviceID] >= maxAgentSetupsPerDevice {
		h.agentConnectMu.Unlock()
		h.agentLifecycleMu.Unlock()
		return nil, false
	}
	h.agentSetupByOwner[ownerUID]++
	h.agentSetupByDevice[deviceID]++
	h.agentConnectMu.Unlock()
	h.agentLifecycleMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			h.agentConnectMu.Lock()
			h.agentSetupByOwner[ownerUID]--
			if h.agentSetupByOwner[ownerUID] <= 0 {
				delete(h.agentSetupByOwner, ownerUID)
			}
			h.agentSetupByDevice[deviceID]--
			if h.agentSetupByDevice[deviceID] <= 0 {
				delete(h.agentSetupByDevice, deviceID)
			}
			h.agentConnectMu.Unlock()
		})
	}, true
}

func (h *Handler) acquireAgentConnectLock(ctx context.Context, deviceID string) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	h.agentConnectMu.Lock()
	if h.agentConnectLocks == nil {
		h.agentConnectLocks = make(map[string]*agentConnectLock)
	}
	entry := h.agentConnectLocks[deviceID]
	if entry == nil {
		entry = &agentConnectLock{token: make(chan struct{}, 1)}
		entry.token <- struct{}{}
		h.agentConnectLocks[deviceID] = entry
	}
	entry.refs++
	h.agentConnectMu.Unlock()

	releaseRef := func() {
		h.agentConnectMu.Lock()
		if current := h.agentConnectLocks[deviceID]; current == entry {
			entry.refs--
			if entry.refs == 0 {
				delete(h.agentConnectLocks, deviceID)
			}
		}
		h.agentConnectMu.Unlock()
	}

	select {
	case <-entry.token:
	case <-ctx.Done():
		releaseRef()
		return nil, ctx.Err()
	case <-h.done:
		releaseRef()
		return nil, errors.New("gateway shutting down")
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			entry.token <- struct{}{}
			releaseRef()
		})
	}, nil
}

// mergeCancel returns a context cancelled when either parent is: the
// connection's own lifetime, or the shared end-to-end setup deadline.
func mergeCancel(primary, secondary context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(primary)
	stop := make(chan struct{})
	go func() {
		select {
		case <-secondary.Done():
			cancel()
		case <-ctx.Done():
		case <-stop:
		}
	}()
	return ctx, func() {
		close(stop)
		cancel()
	}
}

// presenceFenceFailureReason separates "we could not find out" from "we
// definitely lost the device". Contention and store timeouts are the former:
// reporting them as ownership_lost closes a healthy reconnecting socket and
// tells the client its sessions are gone. Only a definite negative ownership
// answer (no error, not the owner) is genuine loss.
func presenceFenceFailureReason(err error, owner bool) string {
	if err != nil {
		return "presence_unavailable"
	}
	if !owner {
		return "ownership_lost"
	}
	return ""
}

const wsWriteTimeout = 10 * time.Second

var errAgentConnectionWaitCancelled = errors.New("agent connection wait cancelled")
var errAgentHandlerClosing = errors.New("gateway agent handler shutting down")
var errAgentConnectionDraining = errors.New("agent connection draining or superseded")

func agentFenceAdmissionStopped(err error) bool {
	return errors.Is(err, errAgentConnectionWaitCancelled) ||
		errors.Is(err, errAgentHandlerClosing) ||
		errors.Is(err, errAgentConnectionDraining)
}

// agentConnectionOwnershipFenceLease couples the distributed ownership lease
// to the local per-connection send mutex. A Redis lease can be lost while work
// is in flight (for example after a Redis failover or a prolonged renewal
// outage), so callers must observe both the proactive Lost signal and the
// validity result returned by Release.
type agentConnectionOwnershipFenceLease struct {
	storeLease AgentOwnershipFenceLease
	state      *agentConn
	onLost     func()
	finish     func()

	stopWatch chan struct{}
	watchDone chan struct{}

	releaseOnce sync.Once
	heldAtEnd   bool
	releaseErr  error
}

var agentOwnershipFenceNeverLost = make(chan struct{})

func contextWithAgentOwnershipFence(parent context.Context, lost <-chan struct{}) (context.Context, func()) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-lost:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, func() {
		cancel()
		<-done
	}
}

func (h *Handler) watchAgentOwnershipFenceLoss(lost <-chan struct{}, deviceID string, state *agentConn, reason string) func() {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-lost:
			h.abortAgentConnectionOnFenceLoss(deviceID, state, reason)
		case <-stop:
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stop)
			<-done
		})
	}
}

func (l *agentConnectionOwnershipFenceLease) Lost() <-chan struct{} {
	if l == nil || l.storeLease == nil {
		return agentOwnershipFenceNeverLost
	}
	return l.storeLease.Lost()
}

func (l *agentConnectionOwnershipFenceLease) Err() error {
	if l == nil || l.storeLease == nil {
		return nil
	}
	return l.storeLease.Err()
}

func (l *agentConnectionOwnershipFenceLease) Token() string {
	if l == nil || l.storeLease == nil {
		return ""
	}
	return l.storeLease.Token()
}

func (l *agentConnectionOwnershipFenceLease) Check(ctx context.Context) error {
	if l == nil || l.storeLease == nil {
		return nil
	}
	if err := l.storeLease.Check(ctx); err != nil {
		if l.onLost != nil {
			l.onLost()
		}
		return err
	}
	return nil
}

func (l *agentConnectionOwnershipFenceLease) Release() (bool, error) {
	if l == nil {
		return false, ErrAgentOwnershipFenceLost
	}
	l.releaseOnce.Do(func() {
		if l.stopWatch != nil {
			close(l.stopWatch)
			<-l.watchDone
		}
		if l.storeLease == nil {
			l.heldAtEnd = true
		} else {
			l.heldAtEnd, l.releaseErr = l.storeLease.Release()
		}
		if l.state != nil {
			l.state.sendMu.Unlock()
		}
		if (!l.heldAtEnd || l.releaseErr != nil) && l.onLost != nil {
			l.onLost()
		}
		if l.finish != nil {
			l.finish()
		}
	})
	return l.heldAtEnd, l.releaseErr
}

func (ac *agentConn) writeJSON(payload map[string]any) error {
	ac.sendMu.Lock()
	defer ac.sendMu.Unlock()
	return ac.writeJSONWhileSendLocked(payload)
}

// writeJSONWhileSendLocked writes one frame while the caller holds sendMu.
// Ownership-fenced operations take sendMu before the distributed fence so a
// slow write cannot make another operation on the same live connection time
// out acquiring that fence and misclassify local contention as ownership loss.
func (ac *agentConn) writeJSONWhileSendLocked(payload map[string]any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return ac.lifecycle.withTransport(func() error {
		_ = ac.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
		return ac.conn.WriteMessage(websocket.TextMessage, raw)
	})
}

func (ac *agentConn) closeWithMessage(code int, reason string) {
	ac.sendMu.Lock()
	defer ac.sendMu.Unlock()
	_ = ac.lifecycle.withTransport(func() error {
		_ = ac.conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(code, reason),
			time.Now().Add(2*time.Second),
		)
		return ac.conn.Close()
	})
}

// A fasthttp hijackConn normally ignores Close until its callback exits. A
// write already admitted before interruption can re-arm a future deadline,
// so close the actual socket while the callback still owns this wrapper.
func interruptAgentTransport(conn *fastws.Conn) {
	if conn == nil {
		return
	}
	transport := conn.NetConn()
	if hijacked, ok := transport.(interface{ UnsafeConn() net.Conn }); ok {
		transport = hijacked.UnsafeConn()
	}
	if transport != nil {
		_ = transport.SetDeadline(time.Now())
		_ = transport.Close()
	}
}

func agentMaintenanceDue(last, now time.Time, interval time.Duration) bool {
	if last.IsZero() || interval <= 0 {
		return true
	}
	// A wall-clock rollback must never postpone a refresh indefinitely.
	if now.Before(last) {
		return true
	}
	return now.Sub(last) >= interval
}

func transportTokenSchedule(issuedAt time.Time, ttl time.Duration) (renewAt, expiresAt time.Time) {
	issuedAt = issuedAt.UTC()
	expiresAt = issuedAt.Add(ttl)
	renewAt = issuedAt.Add(ttl / 2)
	if !expiresAt.After(renewAt) {
		renewAt = issuedAt
	}
	return renewAt, expiresAt
}

func transportRenewPollInterval(ttl time.Duration) time.Duration {
	interval := ttl / 4
	if interval <= 0 {
		interval = time.Millisecond
	}
	if interval > presenceRenewInterval {
		interval = presenceRenewInterval
	}
	return interval
}

// maintainAgentConnectionUnderLease runs while sendMu and the exact short
// ownership lease are both held. Progressing traffic therefore refreshes the
// durable owner/presence generation even when a heartbeat is queued behind a
// long run of bounded writes. The timestamps are sendMu-protected, so nearby
// operations debounce the store write and transport.renew frame safely.
func (h *Handler) maintainAgentConnectionUnderLease(
	ctx context.Context,
	deviceID string,
	state *agentConn,
	lease *agentConnectionOwnershipFenceLease,
) error {
	if state == nil || lease == nil || !state.enforceOwnership || !state.ready.Load() {
		return nil
	}
	now := time.Now().UTC()
	if agentMaintenanceDue(state.lastLivenessRenewAt, now, presenceRenewInterval) {
		fencedCtx, stopFenceLossWatch := contextWithAgentOwnershipFence(ctx, lease.Lost())
		renewCtx, renewCancel := context.WithTimeout(fencedCtx, presenceStoreTimeout)
		err := h.store.RenewAgentConnectionFenced(
			renewCtx,
			deviceID,
			state.ownerUID,
			h.nodeID,
			state.connID,
			lease.Token(),
			now,
			presenceTTL,
			presenceTTL,
		)
		renewCancel()
		stopFenceLossWatch()
		if err != nil {
			return fmt.Errorf("refresh agent liveness: %w", err)
		}
		state.lastLivenessRenewAt = now
	}

	if h.transportTokenIssuer == nil || h.transportTokenTTL <= 0 {
		return nil
	}
	now = time.Now().UTC()
	transportDue := state.transportRenewAt.IsZero() || !now.Before(state.transportRenewAt)
	if !transportDue && !state.transportExpiresAt.IsZero() {
		// Never begin another maximum-duration protected operation without enough
		// token lifetime to cover it; the renewal write itself is included in that
		// maximum hold.
		transportDue = !now.Add(agentOwnershipFenceMaxHold).Before(state.transportExpiresAt)
	}
	if !transportDue {
		return nil
	}
	checkCtx, checkCancel := context.WithTimeout(ctx, presenceStoreTimeout)
	checkErr := lease.Check(checkCtx)
	checkCancel()
	if checkErr != nil {
		return checkErr
	}
	issuedAt := time.Now().UTC()
	renewAt, expiresAt := transportTokenSchedule(issuedAt, h.transportTokenTTL)
	newToken := h.transportTokenIssuer.IssueTokenAt(deviceID, state.connID, h.transportTokenTTL, issuedAt)
	if err := h.writeAgentFrame(state, map[string]any{
		"type":            "transport.renew",
		"device_id":       deviceID,
		"connection_id":   state.connID,
		"transport_token": newToken,
		"expires_in":      int(h.transportTokenTTL / time.Second),
		"at":              issuedAt.Format(time.RFC3339),
	}, true); err != nil {
		return fmt.Errorf("write transport renewal: %w", err)
	}
	state.transportIssuedAt = issuedAt
	state.transportRenewAt = renewAt
	state.transportExpiresAt = expiresAt
	return nil
}

// acquireAgentConnectionOwnershipFence serializes all work for one local
// connection before attempting the distributed generation fence. The local
// send mutex intentionally covers inbound frame handling as well as writes:
// otherwise an inbound heartbeat/result could time out on the distributed
// fence held by a slow outbound WebSocket write and fence a healthy socket.
//
// The returned lease is idempotent and releases the distributed fence before
// the local mutex. It also aborts this exact socket if the backing lease is
// lost while an operation is in flight. On acquisition failure no lock
// remains held.
func (h *Handler) acquireAgentConnectionOwnershipFence(
	ctx context.Context,
	deviceID string,
	state *agentConn,
) (lease *agentConnectionOwnershipFenceLease, valid bool, err error) {
	return h.acquireAgentConnectionOwnershipFenceInternal(ctx, deviceID, state, false)
}

// acquireAgentConnectionOwnershipFenceForInbound finishes a frame that the
// WebSocket reader already received even if the connection context was
// cancelled immediately afterward. The exact local generation, durable
// owner, and short lease are still checked; only request-context cancellation
// is detached so terminal confirmations and consumed crypto sequences are not
// silently lost during disconnect.
func (h *Handler) acquireAgentConnectionOwnershipFenceForInbound(
	ctx context.Context,
	deviceID string,
	state *agentConn,
) (lease *agentConnectionOwnershipFenceLease, valid bool, err error) {
	return h.acquireAgentConnectionOwnershipFenceInternal(ctx, deviceID, state, true)
}

func (h *Handler) acquireAgentConnectionOwnershipFenceInternal(
	ctx context.Context,
	deviceID string,
	state *agentConn,
	admittedInbound bool,
) (lease *agentConnectionOwnershipFenceLease, valid bool, err error) {
	if state == nil {
		return nil, false, errors.New("agent connection missing")
	}
	lifecycleCtx, finish, admitted := h.beginAgentWork()
	if !admitted {
		return nil, false, errAgentHandlerClosing
	}
	state.sendMu.Lock()
	// The caller may have gone away while it waited behind a slow write. That
	// is not evidence that the device lost ownership, so report it distinctly
	// and leave the healthy connection installed.
	if !admittedInbound && ctx != nil && ctx.Err() != nil {
		state.sendMu.Unlock()
		finish()
		return nil, false, fmt.Errorf("%w: %v", errAgentConnectionWaitCancelled, ctx.Err())
	}
	if state.enforceOwnership {
		h.mu.RLock()
		current := h.agents[deviceID]
		h.mu.RUnlock()
		if !state.ready.Load() || state.draining.Load() || (!admittedInbound && state.ctx != nil && state.ctx.Err() != nil) || current != state {
			state.sendMu.Unlock()
			finish()
			return nil, false, errAgentConnectionDraining
		}
	} else {
		return &agentConnectionOwnershipFenceLease{state: state, finish: finish}, true, nil
	}

	// Start the distributed-fence budget only after local serialization. Using
	// the request-independent context also prevents a disconnected HTTP caller
	// from being mistaken for an unverifiable device owner.
	fenceCtx, fenceCancel := context.WithTimeout(lifecycleCtx, presenceStoreTimeout)
	storeLease, valid, err := h.store.AcquireAgentOwnershipFence(
		fenceCtx,
		deviceID,
		state.ownerUID,
		h.nodeID,
		state.connID,
	)
	fenceCancel()
	if err != nil || !valid {
		state.sendMu.Unlock()
		finish()
		return nil, valid, err
	}
	lease = &agentConnectionOwnershipFenceLease{
		storeLease: storeLease,
		state:      state,
		finish:     finish,
		stopWatch:  make(chan struct{}),
		watchDone:  make(chan struct{}),
	}
	lease.onLost = func() {
		h.abortAgentConnectionOnFenceLoss(deviceID, state, "ownership_fence_lost")
	}
	go func() {
		defer close(lease.watchDone)
		select {
		case <-storeLease.Lost():
			lease.onLost()
		case <-lease.stopWatch:
		}
	}()
	if maintenanceErr := h.maintainAgentConnectionUnderLease(lifecycleCtx, deviceID, state, lease); maintenanceErr != nil {
		held, releaseErr := lease.Release()
		if releaseErr != nil {
			maintenanceErr = errors.Join(maintenanceErr, releaseErr)
		}
		if held {
			// Release dropped sendMu, so the ordinary close path is safe here.
			h.fenceAgentConnection(deviceID, state, "connection_maintenance_failed")
		}
		return nil, false, maintenanceErr
	}
	return lease, true, nil
}

func (h *Handler) writeAgentFrame(state *agentConn, frame map[string]any, sendLocked bool) error {
	if h.agentWriteFn != nil {
		return h.agentWriteFn(state, frame)
	}
	if sendLocked {
		return state.writeJSONWhileSendLocked(frame)
	}
	return state.writeJSON(frame)
}

func (h *Handler) writeAgentSetupFrame(state *agentConn, frame map[string]any) error {
	if h.agentSetupWriteFn != nil {
		return h.agentSetupWriteFn(state, frame)
	}
	return state.writeJSON(frame)
}

func (h *Handler) writeAgentFrameUnderLease(
	ctx context.Context,
	lease *agentConnectionOwnershipFenceLease,
	state *agentConn,
	frame map[string]any,
	sendLocked bool,
) error {
	if lease != nil {
		if err := lease.Check(ctx); err != nil {
			return err
		}
	}
	return h.writeAgentFrame(state, frame, sendLocked)
}

// fenceAgentConnection makes a connection immediately unusable after its
// distributed ownership lease is lost or cannot be verified. Conditional
// presence/ownership cleanup is safe even if a replacement already won.
func (h *Handler) fenceAgentConnection(deviceID string, state *agentConn, reason string) {
	if state == nil {
		return
	}
	_, finish, admitted := h.beginAgentWork()
	if !admitted {
		// Close owns the published map entry and will let the WebSocket callback
		// perform exact-generation cleanup. Do not unpublish it here, because no
		// new store work may start after the shutdown admission boundary.
		if state.cancel != nil {
			state.cancel()
		}
		if state.conn != nil {
			state.interruptTransport()
		}
		return
	}
	defer finish()
	h.mu.Lock()
	removed := false
	if current, ok := h.agents[deviceID]; ok && current == state {
		delete(h.agents, deviceID)
		h.agentConnCountByOwner[state.ownerUID]--
		if h.agentConnCountByOwner[state.ownerUID] <= 0 {
			delete(h.agentConnCountByOwner, state.ownerUID)
		}
		removed = true
	}
	h.mu.Unlock()
	if state.cancel != nil {
		state.cancel()
	}
	if state.conn != nil {
		state.closeWithMessage(websocket.ClosePolicyViolation, reason)
		state.interruptTransport()
	}
	if removed {
		h.clearAgentGeneration(deviceID, state)
	}
}

// abortAgentConnectionOnFenceLoss is the sendMu-safe loss path. The ordinary
// fenceAgentConnection helper writes a WebSocket close control frame while
// holding sendMu; a proactive lease-loss watcher necessarily runs while the
// current holder owns that mutex, so it must raw-close the socket instead.
// Closing the transport interrupts a blocked write and cancelling the
// connection context stops store work. Conditional cleanup cannot disturb a
// replacement generation.
func (h *Handler) abortAgentConnectionOnFenceLoss(deviceID string, state *agentConn, reason string) {
	if state == nil {
		return
	}
	_, finish, admitted := h.beginAgentWork()
	if !admitted {
		if state.cancel != nil {
			state.cancel()
		}
		if state.conn != nil {
			state.interruptTransport()
		}
		return
	}
	handedOff := false
	defer func() {
		if !handedOff {
			finish()
		}
	}()
	h.mu.Lock()
	removed := false
	if current, ok := h.agents[deviceID]; ok && current == state {
		delete(h.agents, deviceID)
		h.agentConnCountByOwner[state.ownerUID]--
		if h.agentConnCountByOwner[state.ownerUID] <= 0 {
			delete(h.agentConnCountByOwner, state.ownerUID)
		}
		removed = true
	}
	h.mu.Unlock()
	if state.cancel != nil {
		state.cancel()
	}
	if state.conn != nil {
		state.interruptTransport()
	}
	if removed {
		slog.Warn("agent connection aborted after ownership fence loss", "device", deviceID, "conn", state.connID, "reason", reason)
		// Hand the already-admitted work token to cleanup. Acquiring a fresh
		// token here would race Close's mark-closing boundary and could strand a
		// just-removed durable generation until its TTL.
		handedOff = true
		go func() {
			defer finish()
			h.clearAgentGeneration(deviceID, state)
		}()
	}
}

// clearAgentGeneration removes presence and ownership only when they still
// name this exact node+connection generation. Both store operations are
// generation-conditional, so a late cleanup can never take a replacement
// offline. This is used on every post-claim failure path; otherwise Redis can
// keep routing relays to a socket the gateway has already closed until TTL.
func (h *Handler) clearAgentGeneration(deviceID string, state *agentConn) {
	if state == nil || !state.enforceOwnership {
		return
	}
	// Release routing first and give each durable cleanup its own budget. A
	// slow presence write must not consume the ownership-release deadline.
	ownerCtx, ownerCancel := context.WithTimeout(context.Background(), presenceStoreTimeout)
	ownerErr := h.store.ReleaseAgentOwnership(ownerCtx, deviceID, h.nodeID, state.connID)
	if ownerErr != nil {
		slog.Warn("agent ownership release failed during generation cleanup", "device", deviceID, "conn", state.connID, "err", ownerErr)
	}
	ownerCancel()
	presenceCtx, presenceCancel := context.WithTimeout(context.Background(), presenceStoreTimeout)
	presenceErr := h.store.SetDeviceOffline(presenceCtx, deviceID, h.nodeID, state.connID)
	if presenceErr != nil {
		slog.Warn("presence offline failed during agent generation cleanup", "device", deviceID, "conn", state.connID, "err", presenceErr)
	}
	presenceCancel()
	h.notifyDeviceStateChange()
	if ownerErr != nil || presenceErr != nil {
		started := h.goAgentWork(func(ctx context.Context) {
			h.retryAgentGenerationCleanup(ctx, deviceID, state.ownerUID, state.connID, ownerErr != nil, presenceErr != nil)
		})
		if !started {
			// Shutdown has already closed the admission boundary. Every caller
			// that can reach this branch while closing is itself an admitted
			// socket/fence/relay operation, so retry synchronously before that
			// existing work token is released. Asking for a new token here would
			// silently discard the retry and let the durable generation survive
			// Handler.Close until its TTL.
			retryCtx, retryCancel := context.WithTimeout(context.Background(), 10*time.Second)
			h.retryAgentGenerationCleanup(retryCtx, deviceID, state.ownerUID, state.connID, ownerErr != nil, presenceErr != nil)
			retryCancel()
		}
	}
}

func (h *Handler) retryAgentGenerationCleanup(ctx context.Context, deviceID, ownerUID, connID string, releaseOwner, clearPresence bool) {
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	backoff := 100 * time.Millisecond
	for releaseOwner || clearPresence {
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			slog.Warn("agent generation cleanup retry budget exhausted", "device", deviceID, "conn", connID, "owner", ownerUID)
			return
		case <-time.After(backoff):
		}
		if releaseOwner {
			releaseCtx, cancel := context.WithTimeout(ctx, presenceStoreTimeout)
			releaseOwner = h.store.ReleaseAgentOwnership(releaseCtx, deviceID, h.nodeID, connID) != nil
			cancel()
		}
		if clearPresence {
			presenceCtx, cancel := context.WithTimeout(ctx, presenceStoreTimeout)
			clearPresence = h.store.SetDeviceOffline(presenceCtx, deviceID, h.nodeID, connID) != nil
			cancel()
		}
		if backoff < 1600*time.Millisecond {
			backoff *= 2
		}
	}
	h.notifyDeviceStateChange()
}

// renewAgentOwnershipOrFence uses the same sendMu+lease maintenance primitive
// as ordinary traffic. On an idle socket the heartbeat makes liveness due; on
// a busy socket progressing work already refreshed it and this call debounces.
func (h *Handler) renewAgentOwnershipOrFence(ctx context.Context, deviceID, connID string, state *agentConn) bool {
	if state == nil {
		return false
	}
	fenceLease, valid, err := h.acquireAgentConnectionOwnershipFence(ctx, deviceID, state)
	if err != nil || !valid {
		if agentFenceAdmissionStopped(err) {
			// The connection ended while this heartbeat waited behind an ordinary
			// bounded write, or handler shutdown rejected new fenced work. Neither
			// is evidence of ownership loss.
			return false
		}
		slog.Warn("agent ownership validation failed during renewal; fencing connection", "device", deviceID, "conn", connID, "err", err)
		h.fenceAgentConnection(deviceID, state, "ownership_unavailable")
		return false
	}
	held, releaseErr := fenceLease.Release()
	if !held || releaseErr != nil {
		reason := "ownership_unavailable"
		if errors.Is(releaseErr, ErrAgentOwnershipLost) || errors.Is(releaseErr, ErrAgentOwnershipFenceLost) {
			reason = "ownership_lost"
		}
		slog.Warn("agent connection renewal failed; fencing connection", "device", deviceID, "conn", connID, "held", held, "releaseErr", releaseErr)
		h.abortAgentConnectionOnFenceLoss(deviceID, state, reason)
		return false
	}
	return true
}

func (h *Handler) RequireAgentWebSocketUpgrade(c fiber.Ctx) error {
	principal := auth.PrincipalFromContext(c)
	if principal == nil || strings.TrimSpace(principal.UID) == "" {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	if h.isAgentClosing() {
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": "gateway_shutting_down"})
	}

	deviceID, err := validateID(strings.TrimSpace(c.Query("device_id")), "device_id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "device_id query param is required"})
	}

	device, found, err := h.store.GetDevice(c.Context(), deviceID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal_error"})
	}
	h.mu.RLock()
	ownerConnCount := h.agentConnCountByOwner[principal.UID]
	// Exclude reconnects for this device so replacing an existing connection
	// does not count against the owner's cap.
	if existing, ok := h.agents[deviceID]; ok && existing.ownerUID == principal.UID && ownerConnCount > 0 {
		ownerConnCount--
	}
	h.mu.RUnlock()
	if !found {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "device_not_found"})
	}
	if device.OwnerUID != principal.UID {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}

	headerDeviceID := strings.TrimSpace(c.Get("X-Device-Id"))
	if headerDeviceID != "" {
		normalizedHeaderDeviceID, err := validateID(headerDeviceID, "X-Device-Id")
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid X-Device-Id header"})
		}
		if normalizedHeaderDeviceID != deviceID {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "X-Device-Id header does not match device_id query param"})
		}
	}

	if ownerConnCount >= maxAgentConnectionsPerOwner {
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "too many agent connections"})
	}
	if !websocket.IsWebSocketUpgrade(c) {
		return fiber.ErrUpgradeRequired
	}

	// Fiber/fasthttp request strings may alias a buffer that is reused after
	// the upgrade handler returns. The WebSocket outlives that request, so take
	// an owned copy before placing identity on the connection boundary.
	c.Locals("gateway_owner_uid", strings.Clone(strings.TrimSpace(principal.UID)))
	c.Locals("gateway_device_id", deviceID)
	return c.Next()
}

func (h *Handler) AgentConnectWebSocket() fiber.Handler {
	return websocket.New(h.handleAgentConnect, websocket.Config{EnableCompression: true})
}

func (h *Handler) handleAgentConnect(c *websocket.Conn) {
	connCtx, liveSocket, finishConnection, admitted := h.beginAgentSocket(c.Conn)
	if !admitted {
		_ = c.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseTryAgainLater, "gateway_shutting_down"),
			time.Now().Add(2*time.Second),
		)
		_ = c.Close()
		return
	}
	defer finishConnection()
	connCancel := liveSocket.cancel

	deviceID, err := validateID(strings.TrimSpace(c.Query("device_id")), "device_id")
	if err != nil {
		_ = c.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "invalid device_id"),
			time.Now().Add(2*time.Second),
		)
		_ = c.Close()
		return
	}

	ownerUID, _ := c.Locals("gateway_owner_uid").(string)
	ownerUID = strings.Clone(strings.TrimSpace(ownerUID))
	if ownerUID == "" {
		_ = c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "unauthorized"), time.Now().Add(2*time.Second))
		_ = c.Close()
		return
	}
	releaseSetupSlot, setupAdmitted := h.tryAcquireAgentSetupSlot(ownerUID, deviceID)
	if !setupAdmitted {
		_ = c.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseTryAgainLater, "connect_setup_busy"),
			time.Now().Add(2*time.Second),
		)
		_ = c.Close()
		return
	}
	setupSlotReleased := false
	defer func() {
		if !setupSlotReleased {
			releaseSetupSlot()
		}
	}()

	// ONE deadline for the whole admission: the ownership re-check, local lock
	// wait, distributed claim and presence write all spend the same budget.
	setupCtx, setupCancel := context.WithTimeout(connCtx, agentConnectSetupBudget)
	defer setupCancel()
	// The HTTP upgrade authorization and WebSocket handler are separate
	// phases. Re-read ownership after the upgrade so a transfer in that gap
	// cannot let the former owner claim the device's distributed agent lease.
	ownerCtx, ownerCancel := context.WithTimeout(setupCtx, presenceStoreTimeout)
	device, found, ownerErr := h.store.GetDevice(ownerCtx, deviceID)
	ownerCancel()
	if ownerErr != nil || !found || strings.TrimSpace(device.OwnerUID) != ownerUID {
		_ = c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "device_ownership_changed"), time.Now().Add(2*time.Second))
		_ = c.Close()
		return
	}

	// Only one setup for a device may supersede the installed generation at a
	// time. It shares the one admission deadline above and is released after
	// transport initialization, not held for the WebSocket lifetime.
	releaseConnectSetup, setupLockErr := h.acquireAgentConnectLock(setupCtx, deviceID)
	if setupLockErr != nil {
		slog.Warn("agent connect setup lock unavailable", "device", deviceID, "err", setupLockErr)
		_ = c.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseTryAgainLater, "connect_setup_busy"),
			time.Now().Add(2*time.Second),
		)
		_ = c.Close()
		return
	}
	setupReleased := false
	defer func() {
		if !setupReleased {
			releaseConnectSetup()
		}
	}()

	now := time.Now().UTC()
	connID := newAgentConnectionID()
	state := &agentConn{
		deviceID:         deviceID,
		ownerUID:         ownerUID,
		connID:           connID,
		conn:             c.Conn,
		lifecycle:        liveSocket,
		ctx:              connCtx,
		cancel:           connCancel,
		connectedAt:      now,
		lastSeenAt:       now,
		lastTransportSeq: 0,
		enforceOwnership: true,
	}

	var replaced *agentConn
	reservedOwnerSlot := false
	h.mu.Lock()
	ownerConnCount := h.agentConnCountByOwner[ownerUID]
	existing, hasExisting := h.agents[deviceID]
	if hasExisting && existing.ownerUID == ownerUID && ownerConnCount > 0 {
		ownerConnCount--
	}
	if ownerConnCount >= maxAgentConnectionsPerOwner {
		h.mu.Unlock()
		_ = c.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "too_many_connections"),
			time.Now().Add(2*time.Second),
		)
		_ = c.Close()
		return
	}
	if hasExisting {
		replaced = existing
		// Stop new work at the local generation boundary before waiting for the
		// predecessor's sendMu. Work already holding sendMu may finish; queued
		// work re-checks draining after it acquires the mutex and never reaches
		// Redis. Keeping the predecessor published here lets a failed Claim
		// restore it without resurrecting a stale pointer.
		replaced.beginDraining()
	}
	// Reserve only incremental capacity. Keep the predecessor published until
	// the durable Claim succeeds; a provisional map replacement would make its
	// read loop self-retire and leave failure recovery holding a dead pointer.
	if !hasExisting || existing.ownerUID != ownerUID {
		h.agentConnCountByOwner[ownerUID]++
		reservedOwnerSlot = true
	}
	h.mu.Unlock()

	// Quiesce the predecessor through Claim. In-flight work is allowed to
	// finish before this lock is obtained, but once held no chatty old socket
	// can repeatedly win the short Redis fence and starve its reconnect.
	replacedSendLocked := false
	if replaced != nil {
		replaced.sendMu.Lock()
		replacedSendLocked = true
	}
	releaseReplacedSend := func() {
		if replacedSendLocked {
			replacedSendLocked = false
			replaced.sendMu.Unlock()
		}
	}
	defer releaseReplacedSend()

	// Atomically claim ownership of this device in the distributed store.
	// If another node held the device, we get its nodeID+connID back and
	// publish an eviction message so the stale connection is closed.
	// Bounded by the same setup budget: a contended fence must not park this
	// handler forever behind a live generation that never releases.
	claimCtx, claimCancel := mergeCancel(connCtx, setupCtx)
	prevNode, prevConn, claimErr := h.store.ClaimAgentOwnership(claimCtx, deviceID, ownerUID, h.nodeID, connID, presenceTTL)
	claimCancel()
	if claimErr != nil {
		slog.Warn("agent ownership claim failed", "device", deviceID, "err", claimErr)
		// The predecessor was never unpublished. Keep it only if its exact
		// durable generation still owns the device; an ambiguous failed claim may
		// have changed that record even though this call returned an error.
		predecessorStillOwns := false
		if replaced != nil && (replaced.ctx == nil || replaced.ctx.Err() == nil) {
			checkCtx, checkCancel := context.WithTimeout(context.Background(), presenceStoreTimeout)
			predecessorStillOwns, _ = h.store.CheckAgentOwnership(
				checkCtx, deviceID, replaced.ownerUID, h.nodeID, replaced.connID,
			)
			checkCancel()
		}
		if reservedOwnerSlot {
			h.mu.Lock()
			h.agentConnCountByOwner[ownerUID]--
			if h.agentConnCountByOwner[ownerUID] <= 0 {
				delete(h.agentConnCountByOwner, ownerUID)
			}
			h.mu.Unlock()
		}
		predecessorRestored := false
		predecessorRemoved := false
		if replaced != nil {
			h.mu.Lock()
			current := h.agents[deviceID]
			if predecessorStillOwns && current == replaced && (replaced.ctx == nil || replaced.ctx.Err() == nil) {
				predecessorRestored = true
			} else if current == replaced {
				delete(h.agents, deviceID)
				h.agentConnCountByOwner[replaced.ownerUID]--
				if h.agentConnCountByOwner[replaced.ownerUID] <= 0 {
					delete(h.agentConnCountByOwner, replaced.ownerUID)
				}
				predecessorRemoved = true
			}
			h.mu.Unlock()
		}
		if replaced != nil {
			replaced.finishDraining(predecessorRestored)
		}
		releaseReplacedSend()
		connCancel()
		// Exact conditional cleanup resolves a claim whose reply was lost; it is
		// a no-op when the predecessor or a newer reconnect owns the record.
		h.clearAgentGeneration(deviceID, state)
		if replaced != nil && !predecessorRestored {
			if replaced.cancel != nil {
				replaced.cancel()
			}
			replaced.interruptTransport()
			// Exact cleanup is safe whether this path removed the map entry or a
			// concurrent terminal path did. It cannot touch a successor.
			h.clearAgentGeneration(deviceID, replaced)
			if predecessorRemoved {
				slog.Warn("agent predecessor retired after unverifiable reconnect claim", "device", deviceID, "conn", replaced.connID)
			}
		}
		_ = c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseTryAgainLater, "ownership_unavailable"), time.Now().Add(2*time.Second))
		_ = c.Close()
		return
	}

	// Publish the new local generation only after its durable Claim succeeds.
	// The setup lock excludes another same-device setup, but the predecessor
	// may already have self-retired after observing the new durable owner.
	h.mu.Lock()
	current := h.agents[deviceID]
	installable := current == nil || current == replaced
	if installable {
		if current != nil && current.ownerUID != ownerUID {
			h.agentConnCountByOwner[current.ownerUID]--
			if h.agentConnCountByOwner[current.ownerUID] <= 0 {
				delete(h.agentConnCountByOwner, current.ownerUID)
			}
		} else if current == nil && !reservedOwnerSlot {
			// A same-owner predecessor removed itself after Claim, taking its
			// counted slot with it; restore that slot for the new generation.
			h.agentConnCountByOwner[ownerUID]++
		}
		h.agents[deviceID] = state
	} else if reservedOwnerSlot {
		h.agentConnCountByOwner[ownerUID]--
		if h.agentConnCountByOwner[ownerUID] <= 0 {
			delete(h.agentConnCountByOwner, ownerUID)
		}
	}
	h.mu.Unlock()
	releaseReplacedSend()
	if replaced != nil && replaced != state {
		replaced.finishDraining(false)
		if replaced.cancel != nil {
			replaced.cancel()
		}
		if replaced.conn != nil {
			replaced.closeWithMessage(websocket.CloseNormalClosure, "replaced_by_new_connection")
			replaced.interruptTransport()
		}
	}
	if !installable {
		connCancel()
		h.clearAgentGeneration(deviceID, state)
		_ = c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseTryAgainLater, "connection_generation_changed"), time.Now().Add(2*time.Second))
		_ = c.Close()
		return
	}
	if prevNode != "" && prevNode != h.nodeID {
		evictCtx, evictCancel := context.WithTimeout(setupCtx, 2*time.Second)
		if err := h.bus.PublishAgentEvict(evictCtx, AgentEvictMessage{
			DeviceID:    deviceID,
			EvictConnID: prevConn,
			NewNodeID:   h.nodeID,
			NewConnID:   connID,
		}); err != nil {
			slog.Warn("agent evict publish failed", "device", deviceID, "oldNode", prevNode, "err", err)
		}
		evictCancel()
	}

	// Re-acquire the exact generation fence through transport initialization so
	// an older setup path descheduled after Claim cannot publish frames for a
	// newer generation when it resumes. Claim deliberately leaves durable
	// presence offline; FinalizeAgentConnection publishes it only after both
	// transport frames and this lease's final release have succeeded.
	// This wait is behind the same fence a live generation may legitimately
	// hold for agentOwnershipFenceMaxHold, and it covers three store calls
	// (acquire, the ownership check inside it, and final validation). A
	// single presenceStoreTimeout budget here is what previously killed the
	// RECONNECTING socket whenever the predecessor was mid-write.
	presenceCtx, presenceCancel := mergeCancel(connCtx, setupCtx)
	presenceLease, presenceOwner, presenceErr := h.store.AcquireAgentOwnershipFence(presenceCtx, deviceID, ownerUID, h.nodeID, connID)
	if presenceErr != nil || !presenceOwner {
		presenceCancel()
		reason := presenceFenceFailureReason(presenceErr, presenceOwner)
		slog.Warn("presence online fence failed", "device", deviceID, "conn", connID, "reason", reason, "err", presenceErr)
		h.fenceAgentConnection(deviceID, state, reason)
		return
	}
	presenceWorkCtx, stopPresenceLossWatch := contextWithAgentOwnershipFence(presenceCtx, presenceLease.Lost())
	stopPresenceAbortWatch := h.watchAgentOwnershipFenceLoss(presenceLease.Lost(), deviceID, state, "ownership_fence_lost_during_setup")
	if err := presenceLease.Check(presenceWorkCtx); err != nil {
		_, releaseErr := presenceLease.Release()
		stopPresenceAbortWatch()
		stopPresenceLossWatch()
		presenceCancel()
		slog.Warn("presence online lease check failed", "device", deviceID, "conn", connID, "err", err, "releaseErr", releaseErr)
		h.fenceAgentConnection(deviceID, state, "ownership_lost")
		return
	}
	if presenceLease.Token() == "" {
		_, _ = presenceLease.Release()
		stopPresenceAbortWatch()
		stopPresenceLossWatch()
		presenceCancel()
		h.abortAgentConnectionOnFenceLoss(deviceID, state, "missing_ownership_fence_token")
		return
	}
	if err := h.writeAgentSetupFrame(state, map[string]any{
		"type":      "gateway.connected",
		"device_id": deviceID,
		"at":        now.Format(time.RFC3339),
	}); err != nil {
		_, _ = presenceLease.Release()
		stopPresenceAbortWatch()
		stopPresenceLossWatch()
		presenceCancel()
		h.fenceAgentConnection(deviceID, state, "transport_unavailable")
		return
	}
	if h.transportTokenIssuer != nil {
		issuedAt := time.Now().UTC()
		renewAt, expiresAt := transportTokenSchedule(issuedAt, h.transportTokenTTL)
		transportToken := h.transportTokenIssuer.IssueTokenAt(deviceID, connID, h.transportTokenTTL, issuedAt)
		if err := h.writeAgentSetupFrame(state, map[string]any{
			"type":            "transport.init",
			"device_id":       deviceID,
			"connection_id":   connID,
			"transport_token": transportToken,
			"expires_in":      int(h.transportTokenTTL / time.Second),
			"at":              issuedAt.Format(time.RFC3339),
		}); err != nil {
			_, _ = presenceLease.Release()
			stopPresenceAbortWatch()
			stopPresenceLossWatch()
			presenceCancel()
			h.fenceAgentConnection(deviceID, state, "transport_unavailable")
			return
		}
		state.transportIssuedAt = issuedAt
		state.transportRenewAt = renewAt
		state.transportExpiresAt = expiresAt
	}
	// Keep the connection unroutable and durably offline until setup's short
	// lease has completed its final validation and release. Publishing presence
	// before transport initialization lets List/Get advertise a socket whose
	// runtime has not yet received the token needed to speak the protocol.
	presenceHeld, presenceReleaseErr := presenceLease.Release()
	stopPresenceAbortWatch()
	stopPresenceLossWatch()
	presenceCancel()
	if !presenceHeld || presenceReleaseErr != nil {
		state.ready.Store(false)
		slog.Warn("presence ownership fence did not survive setup", "device", deviceID, "conn", connID, "held", presenceHeld, "err", presenceReleaseErr)
		h.abortAgentConnectionOnFenceLoss(deviceID, state, "ownership_fence_lost")
		return
	}
	// Serialize the local ready transition with every queued operation. Ready is
	// provisional only while the exact store finalize runs: callers may queue on
	// sendMu, but their post-lock check observes either the successful finalized
	// generation or ready=false after failure.
	state.sendMu.Lock()
	h.mu.RLock()
	current = h.agents[deviceID]
	h.mu.RUnlock()
	if current != state || state.draining.Load() || (state.ctx != nil && state.ctx.Err() != nil) {
		state.ready.Store(false)
		state.sendMu.Unlock()
		h.fenceAgentConnection(deviceID, state, "connection_generation_changed_during_finalize")
		return
	}
	state.ready.Store(true)
	finalizedAt := time.Now().UTC()
	finalizeCtx, finalizeCancel := context.WithTimeout(setupCtx, presenceStoreTimeout)
	finalizeErr := h.store.FinalizeAgentConnection(
		finalizeCtx,
		deviceID,
		ownerUID,
		h.nodeID,
		connID,
		finalizedAt,
		presenceTTL,
		presenceTTL,
	)
	finalizeCancel()
	if finalizeErr != nil {
		state.ready.Store(false)
		state.sendMu.Unlock()
		slog.Warn("agent connection finalization failed", "device", deviceID, "conn", connID, "err", finalizeErr)
		h.fenceAgentConnection(deviceID, state, "connection_finalize_failed")
		return
	}
	state.lastLivenessRenewAt = finalizedAt
	state.sendMu.Unlock()
	// Durable online visibility and local routability now describe the same
	// exact generation. Wake local/remote device listeners only after both hold.
	h.notifyDeviceStateChange()
	releaseConnectSetup()
	setupReleased = true
	releaseSetupSlot()
	setupSlotReleased = true

	// Transport maintenance is normally piggybacked by progressing traffic.
	// This ticker is the idle fallback and the centralized due check makes it a
	// no-op when a recent payload already carried transport.renew.
	stopTokenRenewal := make(chan struct{})
	if h.transportTokenIssuer != nil && h.transportTokenTTL > 0 {
		renewInterval := transportRenewPollInterval(h.transportTokenTTL)
		h.goAgentWork(func(lifecycleCtx context.Context) {
			ticker := time.NewTicker(renewInterval)
			defer ticker.Stop()
			for {
				select {
				case <-stopTokenRenewal:
					return
				case <-lifecycleCtx.Done():
					return
				case <-ticker.C:
					fenceLease, valid, fenceErr := h.acquireAgentConnectionOwnershipFence(lifecycleCtx, deviceID, state)
					if fenceErr != nil || !valid {
						if agentFenceAdmissionStopped(fenceErr) {
							return
						}
						h.fenceAgentConnection(deviceID, state, "transport_renew_ownership_lost")
						return
					}
					held, releaseErr := fenceLease.Release()
					if !held || releaseErr != nil {
						h.abortAgentConnectionOnFenceLoss(deviceID, state, "transport_renew_fence_lost")
						return
					}
				}
			}
		})
	}

	// Presence heartbeat atomically refreshes LastSeenAt, presence expiry, and
	// the durable ownership TTL for this exact account/connection generation.
	stopPresence := make(chan struct{})
	h.goAgentWork(func(lifecycleCtx context.Context) {
		ticker := time.NewTicker(presenceRenewInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopPresence:
				return
			case <-lifecycleCtx.Done():
				return
			case <-ticker.C:
				// Do not start the store deadline until after this heartbeat gets
				// sendMu. A normal write may hold it for up to wsWriteTimeout and is
				// not evidence that the distributed generation was lost.
				if !h.renewAgentOwnershipOrFence(connCtx, deviceID, connID, state) {
					return
				}
			}
		}
	})

	// Reconnect recovery may contain many retained handshakes. Run it as a
	// tracked, connection-cancellable worker only after ready, so it cannot delay
	// token/presence maintenance or the socket read loop. Handler.Close joins it.
	h.goAgentWork(func(lifecycleCtx context.Context) {
		flushCtx, flushCancel := mergeCancel(connCtx, lifecycleCtx)
		defer flushCancel()
		h.flushPendingHandshakes(flushCtx, deviceID, state)
	})

	// Enforce a maximum WebSocket frame size to prevent OOM from oversized
	// messages sent by malicious or buggy clients.
	c.SetReadLimit(maxAgentFrameBytes)

	_ = c.SetReadDeadline(time.Now().Add(wsReadDeadline))
	c.SetPongHandler(func(string) error {
		_ = c.SetReadDeadline(time.Now().Add(wsReadDeadline))
		// A pong may have renewed the deadline just as shutdown interrupted it.
		if err := connCtx.Err(); err != nil {
			return err
		}
		return nil
	})

	for connCtx.Err() == nil {
		messageType, payload, err := c.ReadMessage()
		if err != nil {
			break
		}

		_ = c.SetReadDeadline(time.Now().Add(wsReadDeadline))
		nowFrame := time.Now().UTC()
		h.mu.Lock()
		if current, ok := h.agents[deviceID]; ok && current == state {
			current.lastSeenAt = nowFrame
		}
		h.mu.Unlock()

		if messageType != websocket.TextMessage && messageType != websocket.BinaryMessage {
			continue
		}
		h.handleAgentFrameAt(connCtx, deviceID, payload, state, nowFrame)
	}

	connCancel()
	close(stopPresence)
	close(stopTokenRenewal)

	h.mu.Lock()
	wasConnected := false
	if current, ok := h.agents[deviceID]; ok && current == state {
		delete(h.agents, deviceID)
		h.agentConnCountByOwner[ownerUID]--
		if h.agentConnCountByOwner[ownerUID] <= 0 {
			delete(h.agentConnCountByOwner, ownerUID)
		}
		wasConnected = true
	}
	h.mu.Unlock()
	_ = c.Close()
	if wasConnected {
		h.clearAgentGeneration(deviceID, state)
	}
}

func (h *Handler) handleAgentFrame(ctx context.Context, deviceID string, payload []byte, connState *agentConn) {
	h.handleAgentFrameAt(ctx, deviceID, payload, connState, time.Now().UTC())
}

func (h *Handler) handleAgentFrameAt(ctx context.Context, deviceID string, payload []byte, connState *agentConn, receivedAt time.Time) {
	if connState == nil {
		return
	}
	// A reconnect is installed before it waits for the old generation's
	// bounded distributed fence. Stop newly arriving frames from the displaced
	// socket at the local generation boundary; otherwise a chatty old runtime
	// can repeatedly reacquire Redis and starve the reconnect claim.
	h.mu.RLock()
	current := h.agents[deviceID]
	h.mu.RUnlock()
	if connState.enforceOwnership && current == connState && connState.draining.Load() {
		waitCtx := ctx
		if waitCtx == nil {
			waitCtx = context.Background()
		}
		if !connState.waitForDrainResolution(waitCtx, h.done) {
			// A current connection marked draining without an unresolved reconnect
			// is terminal (including defensive/synthetic callers). Retire it before
			// the shared limiter. A successful reconnect has already replaced the
			// map generation before it wakes this wait, so it cannot hit this branch.
			h.mu.RLock()
			stillCurrent := h.agents[deviceID] == connState
			h.mu.RUnlock()
			if stillCurrent && (connState.ctx == nil || connState.ctx.Err() == nil) {
				if connState.cancel != nil {
					connState.cancel()
				}
				if connState.conn != nil {
					connState.interruptTransport()
				}
			}
			return
		}
		h.mu.RLock()
		current = h.agents[deviceID]
		h.mu.RUnlock()
	}
	if connState.enforceOwnership && (current != connState || connState.draining.Load() || !connState.ready.Load()) {
		// This boundary must stay nonblocking: a reconnect sets draining before
		// waiting for the predecessor's sendMu. Touching the shared limiter first
		// lets a chatty predecessor consume the successor's device/owner/global
		// allowance. Raw retirement also prevents a failed Claim from restoring a
		// transport whose runtime sequence may already have been consumed here.
		if connState.cancel != nil {
			connState.cancel()
		}
		if connState.conn != nil {
			connState.interruptTransport()
		}
		return
	}
	frameWorkCtx := ctx
	if frameWorkCtx == nil {
		frameWorkCtx = context.Background()
	} else if frameWorkCtx.Err() != nil {
		frameWorkCtx = context.WithoutCancel(frameWorkCtx)
	}
	if !h.allowAgentInboundFrame(frameWorkCtx, deviceID, connState.ownerUID, int64(len(payload))) {
		// A device runtime consumes its encrypted agent→client sequence before
		// writing this authenticated socket. Silently dropping one frame would
		// make every later frame fail the durable contiguous-sequence check. Close
		// only this exact socket so the runtime tears down its sessions and starts
		// again with fresh handshakes; fenceAgentConnection's identity check keeps
		// a stale reader from evicting a replacement socket.
		slog.Warn("agent inbound frame rate limited; fencing connection", "device", deviceID, "conn", connState.connID, "bytes", len(payload))
		h.fenceAgentConnection(deviceID, connState, "agent_inbound_unavailable")
		return
	}
	fenceLease, valid, fenceErr := h.acquireAgentConnectionOwnershipFenceForInbound(frameWorkCtx, deviceID, connState)
	if fenceErr != nil || !valid {
		if agentFenceAdmissionStopped(fenceErr) {
			return
		}
		slog.Warn("agent inbound frame fenced: ownership unavailable, transferred, or replaced", "device", deviceID, "conn", connState.connID, "err", fenceErr)
		h.fenceAgentConnection(deviceID, connState, "ownership_lost")
		return
	}
	defer func() {
		held, releaseErr := fenceLease.Release()
		if !held || releaseErr != nil {
			h.abortAgentConnectionOnFenceLoss(deviceID, connState, "ownership_fence_release_invalid")
		}
	}()
	fencedCtx, stopFenceLossWatch := contextWithAgentOwnershipFence(frameWorkCtx, fenceLease.Lost())
	defer stopFenceLossWatch()
	frameCtx, frameCancel := context.WithTimeout(fencedCtx, agentInboundFenceWorkTimeout)
	defer frameCancel()
	ctx = frameCtx
	if err := fenceLease.Check(ctx); err != nil {
		slog.Warn("agent inbound frame lease check failed", "device", deviceID, "conn", connState.connID, "err", err)
		return
	}
	var frame map[string]any
	if err := json.Unmarshal(payload, &frame); err != nil {
		// The authenticated device may already have consumed both transport and
		// per-session sequence numbers before emitting malformed bytes. Keeping the
		// socket would make the loss invisible and poison every later frame.
		h.abortAgentConnectionOnFenceLoss(deviceID, connState, "invalid_agent_json")
		return
	}

	frameType := firstStringMap(frame, "type", "event")
	switch frameType {
	case "heartbeat":
		return
	case "ping":
		_ = h.writeAgentFrameUnderLease(ctx, fenceLease, connState, map[string]any{
			"type":      "heartbeat",
			"device_id": deviceID,
			"at":        time.Now().UTC().Format(time.RFC3339),
		}, true)
		return
	case "agent.hello":
		// Compatibility: allow unauthenticated hello before transport.init arrives.
		return
	}
	if frameType != "session.handshake.ack" && frameType != "session.cancelled" && !encryptedSessionFrameTypes[frameType] {
		slog.Warn("agent frame rejected: unsupported type", "device", deviceID, "conn", connState.connID, "type", frameType)
		h.abortAgentConnectionOnFenceLoss(deviceID, connState, "unsupported_agent_frame")
		return
	}

	if violation := h.validateAndAdvanceTransportFrameAt(deviceID, connState, frame, receivedAt); violation != "" {
		slog.Warn("transport rejected", "device", deviceID, "conn", connState.connID, "violation", violation)
		// The runtime has already consumed its encrypted device→client sequence
		// before sending this frame. Dropping it would create a permanent gap, so
		// retire the exact transport and force fresh session handshakes instead.
		h.abortAgentConnectionOnFenceLoss(deviceID, connState, "transport_"+violation)
		return
	}
	delete(frame, "transport_token")
	delete(frame, "t_seq")
	delete(frame, "connection_id")

	sessionID := strings.TrimSpace(firstStringMap(frame, "session_id", "sessionId"))
	handshakeID := strings.TrimSpace(firstStringMap(frame, "handshake_id", "handshakeId"))
	if _, err := validateID(sessionID, "session_id"); err != nil {
		slog.Warn("agent frame rejected: invalid session id", "device", deviceID, "conn", connState.connID)
		h.abortAgentConnectionOnFenceLoss(deviceID, connState, "invalid_agent_session_id")
		return
	}
	if _, err := validateID(handshakeID, "handshake_id"); err != nil {
		slog.Warn("agent frame rejected: invalid handshake id", "device", deviceID, "conn", connState.connID, "session", sessionID)
		h.abortAgentConnectionOnFenceLoss(deviceID, connState, "invalid_agent_handshake_id")
		return
	}

	var bindingState *sessionState
	var bindingErr error
	if frameType != "session.handshake.ack" {
		bindingState, bindingErr = h.completedHandshakeBinding(ctx, sessionID, deviceID, handshakeID)
		if bindingErr != nil {
			// An encrypted runtime frame has already consumed its per-session
			// agent→client sequence, so an unavailable binding check must fence
			// the exact socket to avoid a hidden durable gap. Plaintext lifecycle
			// frames consume no crypto sequence; drop those without disrupting
			// unrelated live sessions on the shared device connection.
			if encrypted, _ := frame["encrypted"].(bool); encrypted {
				slog.Warn("encrypted agent session binding unavailable; fencing connection", "device", deviceID, "conn", connState.connID, "session", sessionID, "err", bindingErr)
				_, _ = fenceLease.Release()
				h.fenceAgentConnection(deviceID, connState, "session_binding_unavailable")
			} else {
				slog.Warn("plaintext lifecycle binding unavailable; dropping frame", "device", deviceID, "conn", connState.connID, "session", sessionID, "err", bindingErr)
			}
			return
		}
		if bindingState == nil {
			_ = h.writeAgentFrameUnderLease(ctx, fenceLease, connState, map[string]any{
				"type":         "agent.error",
				"error":        "unauthorized_session_frame",
				"session_id":   sessionID,
				"handshake_id": handshakeID,
			}, true)
			return
		}
	}

	if frameType == "session.handshake.ack" {
		if !h.processAgentHandshakeAckFrame(ctx, deviceID, sessionID, handshakeID, frame, connState, fenceLease, true) {
			return
		}
		// Handshake state and its client-visible lifecycle event are committed
		// atomically by processAgentHandshakeAckFrame. Do not route the frame
		// through the generic lifecycle append below.
		return
	}

	atomicAgentSeq := 0
	if encryptedSessionFrameTypes[frameType] {
		state := bindingState
		if state == nil {
			return
		}
		nowUnix := time.Now().UTC().Unix()
		if state.DeviceID != deviceID || state.Status != "agent_acknowledged" {
			return
		}
		if state.HandshakeID != handshakeID {
			return
		}
		if state.ConversationID != "" {
			frame["conversation_id"] = state.ConversationID
		}
		plaintextHandshakeRecovery := isPlaintextHandshakeNotEstablishedFrame(frame)
		if violation := validateEncryptedEnvelope(frame); violation != "" {
			if !plaintextHandshakeRecovery && h.cfg.RequireEncryptedFrames {
				// Do not perform another session-store mutation first. The runtime may
				// already have consumed the missing frame's crypto sequence, so strict
				// rejection retires this exact transport at the first authenticated
				// boundary instead of leaving it usable behind a slow store call.
				slog.Warn("encryption violation", "dir", "agent_to_client", "device", deviceID, "session", sessionID, "frame", frameType, "violation", violation)
				h.abortAgentConnectionOnFenceLoss(deviceID, connState, "invalid_encrypted_envelope")
				return
			}
			_, _ = h.updateSessionForAgentGeneration(ctx, sessionID, deviceID, connState, fenceLease, func(sess *sessionState) error {
				if sess.DeviceID != deviceID {
					return nil
				}
				sess.UpdatedAt = nowUnix
				return nil
			})
			if plaintextHandshakeRecovery {
				slog.Debug("plaintext lifecycle recovery accepted", "dir", "agent_to_client", "device", deviceID, "session", sessionID, "frame", frameType)
			} else {
				slog.Warn("encryption violation", "dir", "agent_to_client", "device", deviceID, "session", sessionID, "frame", frameType, "violation", violation)
			}
		} else {
			seq, _ := extractPositiveInt(frame, "seq")
			if seq <= state.SeqAgentToClient {
				slog.Warn("replay rejected", "dir", "agent_to_client", "device", deviceID, "session", sessionID, "frame", frameType, "seq", seq)
				return
			}
			atomicAgentSeq = seq
		}
	}

	if strings.TrimSpace(firstStringMap(frame, "conversation_id", "conversationId")) == "" {
		state, found, err := h.store.GetSession(ctx, sessionID)
		if err == nil && found && state != nil {
			if state.ConversationID != "" {
				frame["conversation_id"] = state.ConversationID
			}
		}
	}

	raw, err := json.Marshal(frame)
	if err != nil {
		if atomicAgentSeq > 0 {
			_, _ = fenceLease.Release()
			h.fenceAgentConnection(deviceID, connState, "agent_event_not_durable")
		}
		return
	}
	// json.Unmarshal/Marshal may expand strings (for example HTML escaping),
	// so enforce the durable-event cap again after normalization rather than
	// relying only on the WebSocket read limit.
	if len(raw) > maxAgentFrameBytes {
		slog.Warn("agent frame rejected: normalized event too large", "device", deviceID, "session", sessionID, "bytes", len(raw), "limit", maxAgentFrameBytes)
		if atomicAgentSeq > 0 {
			_, _ = fenceLease.Release()
			h.fenceAgentConnection(deviceID, connState, "agent_event_too_large")
		}
		return
	}
	if frameType == "session.cancelled" {
		// A device-originated cancellation (notably idle_timeout) is as terminal
		// as a prior client cancel. The store atomically flips the record,
		// releases its active-session slot, appends this exact event, and stamps
		// confirmation. That avoids depending on client SSE delivery for cleanup.
		// completedHandshakeBinding already read and validated this exact
		// session/device/handshake. Do not perform a second fallible read that
		// could make a valid cancel fall through to the generic event path.
		state := bindingState
		if state != nil && state.DeviceID == deviceID {
			// Round 6: append + confirmation stamp is one idempotent store
			// operation. A crash cannot leave an appended terminal event without
			// CancelConfirmedAt, and a lost reply is retried by CancelEventID
			// without appending a duplicate.
			eventID, confirmed, created, appendErr := h.appendSessionCancelEvent(ctx, sessionID, deviceID, raw, connState, fenceLease)
			if isAgentOwnershipFenceError(appendErr) {
				h.abortAgentConnectionOnFenceLoss(deviceID, connState, "ownership_lost_during_cancel_append")
				return
			}
			recoveredAmbiguousAppend := false
			if eventID == "" || confirmed == nil {
				recoveredAmbiguousAppend = true
				eventID, confirmed, created, appendErr = h.retryAppendSessionCancelEvent(ctx, sessionID, deviceID, raw, connState, fenceLease)
				if isAgentOwnershipFenceError(appendErr) {
					h.abortAgentConnectionOnFenceLoss(deviceID, connState, "ownership_lost_during_cancel_append")
					return
				}
			}
			if eventID == "" || confirmed == nil {
				// The desired state is terminal whether the append definitely failed
				// or committed with a lost reply. The fallback is therefore safe on
				// both sides of the ambiguity boundary: an already-cancelled record is
				// an idempotent no-op, and this path never appends a second event.
				slog.Error("session.cancelled atomic append did not resolve after retries; retiring session",
					"session", sessionID, "device", deviceID, "err", appendErr)
				h.retireSessionAfterLifecycleEventFailure(sessionID, connState, true, fenceLease)
				return
			}
			// An already-confirmed duplicate is a no-op: its retry payload must
			// not be published under the original durable id, and it must not
			// allocate another cleanup timer. The periodic reaper covers a lost
			// first reply whose retry discovers the durable marker.
			if !created && !recoveredAmbiguousAppend {
				return
			}
			// A pre-cap confirmation gets a full catch-up grace. A confirmation
			// received after the cap remains closed and deletes immediately.
			delay := time.Duration(0)
			if deadline, ok := h.cancelEvictionDeadline(confirmed); ok {
				delay = time.Until(deadline)
			}
			h.scheduleCancelledSessionCleanupAfter(sessionID, delay)
			return
		}
		// session.cancelled is exclusively terminal lifecycle traffic. It must
		// never be generically appended while leaving the record active.
		return
	}
	if atomicAgentSeq > 0 {
		var event sessionEvent
		var appendErr error
		if connState.enforceOwnership {
			event, _, appendErr = h.store.AppendSessionEventAndAdvanceAgentSeqFenced(
				ctx, sessionID, deviceID, handshakeID, atomicAgentSeq, raw, maxEventBacklog, time.Now().UTC().Unix(),
				connState.ownerUID, h.nodeID, connState.connID, fenceLease.Token(),
			)
		} else {
			event, _, appendErr = h.store.AppendSessionEventAndAdvanceAgentSeq(ctx, sessionID, deviceID, handshakeID, atomicAgentSeq, raw, maxEventBacklog, time.Now().UTC().Unix())
		}
		switch {
		case appendErr == nil && event.ID != "":
			h.publishSessionEvent(sessionID, event)
		case errors.Is(appendErr, errSeqReplay):
			// A definite duplicate/replay did not consume a new device sequence;
			// reject it without letting an attacker churn a healthy owner socket.
			slog.Warn("replay rejected", "dir", "agent_to_client", "device", deviceID, "session", sessionID, "frame", frameType, "seq", atomicAgentSeq)
		case errors.Is(appendErr, ErrSessionCancelled), errors.Is(appendErr, errSessionNotLive), errors.Is(appendErr, ErrSessionNotFound):
			// The session ceased to be live after the binding snapshot (for
			// example a collaborator cancelled while a provider result was in
			// flight). There is no live client sequence left to preserve. Drop
			// this late frame without disrupting unrelated sessions on the same
			// device WebSocket.
			slog.Info("late device frame dropped: session no longer live", "device", deviceID, "session", sessionID, "frame", frameType, "seq", atomicAgentSeq, "err", appendErr)
		default:
			// Any other result means a freshly consumed sequence was not made
			// durable (including a gap, non-live race, capacity/store error, or
			// an impossible empty success). Continuing this socket would hide a
			// permanent sequence hole from the runtime.
			slog.Warn("device event was not made durable; fencing connection", "dir", "agent_to_client", "device", deviceID, "session", sessionID, "frame", frameType, "seq", atomicAgentSeq, "err", appendErr)
			_, _ = fenceLease.Release()
			h.fenceAgentConnection(deviceID, connState, "agent_event_not_durable")
		}
		return
	}

	lifecycleEventID, lifecycleErr := h.appendLifecycleSessionEventForAgent(ctx, sessionID, raw, connState, fenceLease)
	if isAgentOwnershipFenceError(lifecycleErr) {
		h.abortAgentConnectionOnFenceLoss(deviceID, connState, "ownership_lost_during_lifecycle_append")
		return
	}
	if lifecycleEventID == "" {
		// No encrypted sequence is at risk here, so do not close the shared
		// device WebSocket. Retire only this session: official clients already
		// recover a terminal gateway session (409 session_cancelled) by
		// re-handshaking the same conversation, and the canonical cancel below
		// makes the device discard any half-established local state.
		slog.Error("lifecycle event could not be made durable; retiring session", "device", deviceID, "session", sessionID, "frame", frameType)
		h.retireSessionAfterLifecycleEventFailure(sessionID, connState, true, fenceLease)
	}
}

func (h *Handler) retireSessionAfterLifecycleEventFailure(sessionID string, connState *agentConn, sendLocked bool, fenceLeases ...*agentConnectionOwnershipFenceLease) {
	var fenceLease *agentConnectionOwnershipFenceLease
	if len(fenceLeases) > 0 {
		fenceLease = fenceLeases[0]
	}
	mustFence := h.retireSessionAfterDefinitiveFailure(
		&sessionState{SessionID: sessionID},
		connState,
		sendLocked,
		fenceLease,
		"lifecycle_event_not_durable",
	)
	if mustFence && connState != nil {
		if fenceLease != nil {
			_, _ = fenceLease.Release()
		}
		h.fenceAgentConnection(connState.deviceID, connState, "session_cancel_transport_failed")
	}
}

// retireSessionAfterDefinitiveFailure turns a session-scoped failure into a
// durable terminal state without sacrificing the shared device transport. A
// missing record still gets a best-effort cancel built from the caller's stale
// snapshot so the device cannot retain an orphaned local session.
func (h *Handler) retireSessionAfterDefinitiveFailure(
	staleState *sessionState,
	connState *agentConn,
	sendLocked bool,
	fenceLease *agentConnectionOwnershipFenceLease,
	reason string,
) (mustFence bool) {
	if staleState == nil || strings.TrimSpace(staleState.SessionID) == "" {
		return false
	}
	sessionID := staleState.SessionID
	ctx, cancel := context.WithTimeout(context.Background(), presenceStoreTimeout)
	defer cancel()
	alreadyCancelled := false
	persisted := false
	targetState := staleState
	var err error
	if connState != nil && connState.enforceOwnership {
		// UpdateSessionFenced already retries optimistic conflicts internally.
		// A second bounded pass covers a conflict exhausted exactly as the
		// handshake commit gave up, without ever dropping the generation fence.
		for attempt := 0; attempt < 2; attempt++ {
			var updated *sessionState
			updated, err = h.updateSessionForAgentGeneration(ctx, sessionID, connState.deviceID, connState, fenceLease, func(sess *sessionState) error {
				if sess.Status == sessionStatusCancelled {
					alreadyCancelled = true
					return errNoStateChange
				}
				now := time.Now().UTC().Unix()
				sess.Status = sessionStatusCancelled
				sess.LastError = ""
				sess.UpdatedAt = now
				sess.CancelledAt = now
				return nil
			})
			if err == nil {
				persisted = true
				if updated != nil {
					targetState = updated
				}
				break
			}
			if !errors.Is(err, ErrSessionVersionConflict) {
				break
			}
		}
	} else {
		alreadyCancelled, err = h.markSessionCancelled(ctx, sessionID)
		persisted = err == nil
		if persisted {
			if current, found, readErr := h.store.GetSession(ctx, sessionID); readErr == nil && found && current != nil {
				targetState = current
			}
		}
	}
	missing := errors.Is(err, ErrSessionNotFound)
	if err != nil && !missing {
		slog.Error("failed to persist definitive session retirement", "session", sessionID, "reason", reason, "err", err)
		return connState != nil
	}
	if persisted && !alreadyCancelled {
		h.forgetSessionFrameRate(sessionID)
		// Mirror PostSessionCancel: keep SSE alive long enough for a device
		// confirmation, but never indefinitely when it does not arrive.
		h.scheduleCancelBackstopEviction(sessionID)
	}
	if !persisted && !missing {
		return connState != nil
	}
	cancelFrame := buildSessionCancelFrame(
		targetState,
		targetState.RequesterUID,
		targetState.RequesterEmail,
		reason,
	)
	var sendErr error
	if connState != nil {
		sendErr = h.writeAgentFrameUnderLease(ctx, fenceLease, connState, cancelFrame, sendLocked)
	} else {
		// The HTTP handshake-ACK path has no direct socket handle. Session
		// cancellation is already durable, so the normal relay permits this
		// terminal control frame and follows current distributed ownership.
		sendErr = h.sendToAgentForSession(ctx, sessionID, cancelFrame)
	}
	if sendErr != nil {
		slog.Warn("failed to send definitive session retirement to device", "session", sessionID, "reason", reason, "err", sendErr)
		if persisted && !alreadyCancelled {
			// No confirmation can be relied upon after a failed terminal relay.
			// The shared deadline scheduler deduplicates this with the backstop
			// and any later confirmation schedule.
			h.scheduleCancelledSessionCleanup(sessionID)
		}
		return connState != nil
	}
	return false
}

func (h *Handler) updateSessionForAgentGeneration(
	ctx context.Context,
	sessionID, deviceID string,
	connState *agentConn,
	fenceLease *agentConnectionOwnershipFenceLease,
	mutate SessionMutator,
) (*sessionState, error) {
	if connState != nil && connState.enforceOwnership {
		if fenceLease == nil || fenceLease.Token() == "" {
			err := ErrAgentOwnershipFenceUncertain
			h.abortAgentConnectionOnFenceLoss(deviceID, connState, "missing_ownership_fence_token")
			return nil, err
		}
		updated, err := h.store.UpdateSessionFenced(
			ctx,
			sessionID,
			deviceID,
			connState.ownerUID,
			h.nodeID,
			connState.connID,
			fenceLease.Token(),
			mutate,
		)
		if errors.Is(err, ErrAgentOwnershipLost) || errors.Is(err, ErrAgentOwnershipFenceLost) || errors.Is(err, ErrAgentOwnershipFenceUncertain) {
			h.abortAgentConnectionOnFenceLoss(deviceID, connState, "ownership_lost_during_session_update")
		}
		return updated, err
	}
	return h.store.UpdateSession(ctx, sessionID, mutate)
}

func (h *Handler) recoverCommittedHandshakeAck(state *sessionState, payload []byte) (*sessionState, sessionEvent, bool) {
	if state == nil {
		return nil, sessionEvent{}, false
	}
	recoveryCtx, recoveryCancel := context.WithTimeout(context.Background(), presenceStoreTimeout)
	defer recoveryCancel()
	current, found, err := h.store.GetSession(recoveryCtx, state.SessionID)
	if err != nil || !found || current == nil ||
		current.DeviceID != state.DeviceID || current.HandshakeID != state.HandshakeID ||
		current.HandshakeAckEventID == "" {
		return nil, sessionEvent{}, false
	}
	events, err := h.store.ListSessionEvents(recoveryCtx, state.SessionID)
	if err != nil {
		return nil, sessionEvent{}, false
	}
	for _, event := range events {
		if event.ID == current.HandshakeAckEventID && bytes.Equal(event.Data, payload) {
			return current, event, true
		}
	}
	return nil, sessionEvent{}, false
}

func handshakeCommitSocketFatal(err error) bool {
	return errors.Is(err, ErrAgentOwnershipLost) ||
		errors.Is(err, ErrAgentOwnershipFenceLost) ||
		errors.Is(err, ErrAgentOwnershipFenceUncertain) ||
		errors.Is(err, ErrDeviceIdentityMismatch)
}

func handshakeCommitDefinitiveSessionFailure(err error) bool {
	return errors.Is(err, ErrSessionNotFound) ||
		errors.Is(err, ErrSessionVersionConflict) ||
		errors.Is(err, ErrHandshakeAckConflict) ||
		errors.Is(err, ErrEventCapacityExceeded) ||
		errors.Is(err, ErrSessionLimitExceeded) ||
		errors.Is(err, ErrRequesterRetainedSessionLimitExceeded) ||
		errors.Is(err, ErrDeviceRetainedSessionLimitExceeded) ||
		errors.Is(err, ErrStateCapacityExceeded) ||
		errors.Is(err, errSessionNotLive) ||
		errors.Is(err, errNoStateChange)
}

func (h *Handler) commitAgentHandshakeAckFrame(
	ctx context.Context,
	state *sessionState,
	expectedIdentityKey string,
	frame map[string]any,
	connState *agentConn,
	fenceLease *agentConnectionOwnershipFenceLease,
	sendLocked bool,
	mutate SessionMutator,
) bool {
	raw, err := json.Marshal(frame)
	if err != nil || len(raw) > maxAgentFrameBytes {
		if connState != nil && connState.enforceOwnership {
			h.abortAgentConnectionOnFenceLoss(state.DeviceID, connState, "handshake_event_invalid")
		}
		return false
	}

	if connState != nil && connState.enforceOwnership {
		if fenceLease == nil || fenceLease.Token() == "" {
			h.abortAgentConnectionOnFenceLoss(state.DeviceID, connState, "missing_ownership_fence_token")
			return false
		}
		mutateFailed := false
		wrappedMutate := func(sess *sessionState) error {
			if mutate == nil {
				return nil
			}
			err := mutate(sess)
			if err != nil {
				mutateFailed = true
			}
			return err
		}
		commitState := state
		var (
			updated   *sessionState
			event     sessionEvent
			commitErr error
		)
		for attempt := 0; attempt < 3; attempt++ {
			updated, event, commitErr = h.store.UpdateSessionAndAppendLifecycleEventFenced(
				ctx,
				commitState.SessionID,
				commitState.DeviceID,
				raw,
				maxEventBacklog,
				connState.ownerUID,
				expectedIdentityKey,
				h.nodeID,
				connState.connID,
				fenceLease.Token(),
				wrappedMutate,
			)
			if !errors.Is(commitErr, ErrSessionVersionConflict) {
				break
			}

			// A handshake poll can legitimately bump a still-pending record
			// between the ACK path's optimistic read and atomic commit. Retry
			// only while the exact handshake/device remains pending; a changed
			// or terminal semantic state is not safe to overwrite.
			retryCtx, retryCancel := context.WithTimeout(ctx, presenceStoreTimeout)
			fresh, found, readErr := h.store.GetSession(retryCtx, state.SessionID)
			retryCancel()
			if readErr != nil {
				commitErr = fmt.Errorf("handshake version-conflict recovery read: %w", readErr)
				break
			}
			if !found || fresh == nil {
				commitErr = ErrSessionNotFound
				break
			}
			if fresh.Status == sessionStatusCancelled {
				commitErr = ErrSessionCancelled
				break
			}
			if fresh.HandshakeAckEventID != "" {
				commitState = fresh
				break
			}
			if fresh.SessionID != state.SessionID || fresh.DeviceID != state.DeviceID ||
				fresh.HandshakeID != state.HandshakeID ||
				(fresh.Status != "pending_agent_ack" && fresh.Status != "pending_agent_connection") {
				break
			}
			commitState = fresh
			if attempt == 2 {
				commitErr = errHandshakeCommitRetryExhausted
			}
		}
		if errors.Is(commitErr, ErrSessionCancelled) {
			refuseErr := h.refuseAckOnCancelledSession(ctx, state, connState, fenceLease, sendLocked)
			h.fenceAgentAfterAckRefusalWriteFailure(state.DeviceID, connState, fenceLease, refuseErr)
			return false
		}
		if handshakeCommitSocketFatal(commitErr) {
			h.abortAgentConnectionOnFenceLoss(state.DeviceID, connState, "handshake_commit_generation_lost")
			return false
		}
		if commitErr != nil || updated == nil || event.ID == "" {
			if recoveredState, recovered, ok := h.recoverCommittedHandshakeAck(state, raw); ok {
				if recoveredState.Status == sessionStatusCancelled {
					refuseErr := h.refuseAckOnCancelledSession(ctx, recoveredState, connState, fenceLease, sendLocked)
					h.fenceAgentAfterAckRefusalWriteFailure(state.DeviceID, connState, fenceLease, refuseErr)
					return false
				}
				// The transaction committed but its reply was lost. Fan out the
				// exact durable event now; SSE delivery deduplicates by event ID.
				h.publishSessionEvent(state.SessionID, recovered)
				return true
			}
			if errors.Is(commitErr, errHandshakeCommitRetryExhausted) {
				// Persistent pending→pending poll churn is session-scoped and
				// retryable. Keep the shared device socket and pending record; the
				// next poll re-sends the handshake and yields another exact ACK.
				slog.Warn("handshake ACK deferred after repeated benign version conflicts", "device", state.DeviceID, "session", state.SessionID)
				return false
			}
			if commitErr != nil && (mutateFailed || handshakeCommitDefinitiveSessionFailure(commitErr)) {
				// This ACK failed before an atomic commit for a reason scoped to this
				// session (or to its bounded event capacity). Durably retire only that
				// session and tell this exact device generation to discard its local
				// state; unrelated sessions keep the shared socket.
				slog.Info("handshake ACK commit rejected definitively", "device", state.DeviceID, "session", state.SessionID, "err", commitErr)
				mustFence := h.retireSessionAfterDefinitiveFailure(
					state,
					connState,
					sendLocked,
					fenceLease,
					"handshake_commit_rejected",
				)
				if mustFence {
					_, _ = fenceLease.Release()
					h.fenceAgentConnection(state.DeviceID, connState, "session_cancel_transport_failed")
				}
				return false
			}
			// Redis may have committed both writes even when its reply was lost.
			// The atomic store invariant makes reconnect recovery unambiguous:
			// successor sees either the old pending state or the state+event pair.
			h.abortAgentConnectionOnFenceLoss(state.DeviceID, connState, "handshake_commit_outcome_unknown")
			return false
		}
		if updated.Status == sessionStatusCancelled {
			refuseErr := h.refuseAckOnCancelledSession(ctx, updated, connState, fenceLease, sendLocked)
			h.fenceAgentAfterAckRefusalWriteFailure(state.DeviceID, connState, fenceLease, refuseErr)
			return false
		}
		if event.Data != nil {
			h.publishSessionEvent(state.SessionID, event)
		}
		return true
	}

	// V2 synthetic/local callers share HTTP's atomic identity+state+event
	// semantics, so retries cannot replace an already acknowledged KEM result.
	if handshakeVersion(state) == pqHandshakeVersion {
		updated, event, err := h.store.UpdateSessionAndAppendLifecycleEvent(ctx,
			state.SessionID, state.DeviceID, state.OwnerUID, expectedIdentityKey,
			raw, maxEventBacklog, mutate)
		if err != nil || updated == nil {
			return false
		}
		if event.Data != nil {
			h.publishSessionEvent(state.SessionID, event)
		}
		return true
	}

	// Synthetic/local callers do not participate in distributed ownership.
	// Preserve their compatibility path; production agent sockets always use
	// the atomic fenced operation above.
	updated, updateErr := h.store.UpdateSession(ctx, state.SessionID, mutate)
	if errors.Is(updateErr, ErrSessionCancelled) {
		refuseErr := h.refuseAckOnCancelledSession(ctx, state, connState, fenceLease, sendLocked)
		h.fenceAgentAfterAckRefusalWriteFailure(state.DeviceID, connState, fenceLease, refuseErr)
		return false
	}
	if updateErr != nil || updated == nil {
		return false
	}
	eventID, appendErr := h.appendLifecycleSessionEventForAgent(ctx, state.SessionID, raw, connState, fenceLease)
	if appendErr != nil || eventID == "" {
		h.retireSessionAfterLifecycleEventFailure(state.SessionID, connState, sendLocked, fenceLease)
		return false
	}
	return true
}

func (h *Handler) processAgentHandshakeAckFrame(ctx context.Context, deviceID, sessionID, handshakeID string, frame map[string]any, connState *agentConn, fenceLease *agentConnectionOwnershipFenceLease, sendLocked bool) bool {
	state, found, err := h.store.GetSession(ctx, sessionID)
	if err != nil || !found || state == nil {
		return false
	}
	device, hasDevice, err := h.store.GetDevice(ctx, deviceID)
	if err != nil {
		return false
	}

	nowUnix := time.Now().UTC().Unix()
	if state.DeviceID != deviceID {
		return false
	}
	if handshakeID != "" && state.HandshakeID != handshakeID {
		return false
	}
	if state.Status == sessionStatusCancelled {
		refuseErr := h.refuseAckOnCancelledSession(ctx, state, connState, fenceLease, sendLocked)
		h.fenceAgentAfterAckRefusalWriteFailure(state.DeviceID, connState, fenceLease, refuseErr)
		return false
	}
	if state.HandshakeID != "" {
		frame["handshake_id"] = state.HandshakeID
	}
	conversationID := strings.TrimSpace(state.ConversationID)
	if conversationID == "" {
		conversationID = defaultConversationIDForSession(state.SessionID)
	}
	frame["conversation_id"] = conversationID
	frame["session_id"] = state.SessionID
	frame["device_id"] = state.DeviceID

	mutateError := func(lastErr string) SessionMutator {
		return func(sess *sessionState) error {
			if sess.DeviceID != deviceID {
				return fmt.Errorf("device_mismatch")
			}
			if handshakeID != "" && sess.HandshakeID != handshakeID {
				return fmt.Errorf("handshake_mismatch")
			}
			if err := refuseIfCancelled(sess); err != nil {
				return err
			}
			if strings.TrimSpace(sess.ConversationID) == "" {
				sess.ConversationID = defaultConversationIDForSession(sess.SessionID)
			}
			sess.Status = "agent_error"
			sess.LastError = lastErr
			sess.UpdatedAt = nowUnix
			return nil
		}
	}

	if strings.TrimSpace(firstStringMap(frame, "status")) == "error" {
		lastErr := truncateHandshakeError(firstStringMap(frame, "error", "details", "message"))
		if lastErr == "" {
			lastErr = "agent handshake error"
		}
		frame["status"] = "agent_error"
		frame["error"] = lastErr
		delete(frame, "details")
		delete(frame, "message")
		return h.commitAgentHandshakeAckFrame(ctx, state, handshakeIdentityToken(device, state), frame, connState, fenceLease, sendLocked, mutateError(lastErr))
	}

	ack, ackErr := parseHandshakeAcknowledgment(frame)
	lastErr := ""
	switch {
	case ackErr != nil:
		lastErr = ackErr.Error()
	case state.ClientEphemeralPublicKey == "" || state.ClientSessionNonce == "":
		lastErr = "client handshake fields missing on gateway state"
	case !hasDevice || strings.TrimSpace(device.IdentityKey) == "":
		lastErr = "device identity not found"
	default:
		if err := ack.verify(state, device); err != nil {
			lastErr = err.Error()
		}
	}

	if lastErr != "" {
		lastErr = truncateHandshakeError(lastErr)
		frame["status"] = "agent_error"
		frame["error"] = lastErr
		return h.commitAgentHandshakeAckFrame(ctx, state, handshakeIdentityToken(device, state), frame, connState, fenceLease, sendLocked, mutateError(lastErr))
	}

	frame["status"] = "agent_acknowledged"
	ack.appendTo(frame)
	delete(frame, "error")
	return h.commitAgentHandshakeAckFrame(ctx, state, handshakeIdentityToken(device, state), frame, connState, fenceLease, sendLocked, func(sess *sessionState) error {
		if sess.DeviceID != deviceID {
			return fmt.Errorf("device_mismatch")
		}
		if handshakeID != "" && sess.HandshakeID != handshakeID {
			return fmt.Errorf("handshake_mismatch")
		}
		if err := refuseIfCancelled(sess); err != nil {
			return err
		}
		if strings.TrimSpace(sess.ConversationID) == "" {
			sess.ConversationID = defaultConversationIDForSession(sess.SessionID)
		}
		if err := ack.verify(sess, device); err != nil {
			return err
		}
		ack.apply(sess)
		sess.Status = "agent_acknowledged"
		sess.LastError = ""
		sess.UpdatedAt = nowUnix
		return nil
	})
}

// refuseAckOnCancelledSession answers a handshake ACK for a cancelled record:
// an `agent.error session_cancelled` plus a fresh `session.cancel` so the
// device discards the session it just set up (Spec 57 follow-up 4).
func (h *Handler) refuseAckOnCancelledSession(ctx context.Context, state *sessionState, connState *agentConn, fenceLease *agentConnectionOwnershipFenceLease, sendLocked bool) error {
	if state == nil || connState == nil {
		return nil
	}
	if err := h.writeAgentFrameUnderLease(ctx, fenceLease, connState, map[string]any{
		"type":         "agent.error",
		"error":        "session_cancelled",
		"session_id":   state.SessionID,
		"handshake_id": state.HandshakeID,
	}, sendLocked); err != nil {
		return err
	}
	return h.writeAgentFrameUnderLease(ctx, fenceLease, connState, buildSessionCancelFrame(state, state.RequesterUID, state.RequesterEmail, "session_cancelled"), sendLocked)
}

func (h *Handler) fenceAgentAfterAckRefusalWriteFailure(
	deviceID string,
	connState *agentConn,
	fenceLease *agentConnectionOwnershipFenceLease,
	err error,
) {
	if err == nil || connState == nil {
		return
	}
	slog.Warn("cancelled handshake refusal write failed", "device", deviceID, "conn", connState.connID, "err", err)
	if fenceLease != nil {
		_, _ = fenceLease.Release()
	}
	h.fenceAgentConnection(deviceID, connState, "cancelled_handshake_transport_failed")
}

func (h *Handler) completedHandshakeBinding(ctx context.Context, sessionID, deviceID, handshakeID string) (*sessionState, error) {
	state, found, err := h.store.GetSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if !found || state == nil {
		return nil, nil
	}
	if state.DeviceID != deviceID {
		return nil, nil
	}
	if handshakeID != "" && state.HandshakeID != handshakeID {
		return nil, nil
	}
	// A cancelled session keeps its completed binding so the device's
	// plaintext `session.cancelled` confirmation can still be relayed and
	// trigger record cleanup (Spec 57 follow-up 4). Encrypted session frames
	// are separately gated on `agent_acknowledged` below.
	if state.Status != "agent_acknowledged" && state.Status != sessionStatusCancelled {
		return nil, nil
	}
	return state, nil
}

func (h *Handler) flushPendingHandshakes(ctx context.Context, deviceID string, exactConnections ...*agentConn) {
	var exactConnection *agentConn
	if len(exactConnections) > 0 {
		exactConnection = exactConnections[0]
	}
	type pendingHandshake struct {
		sessionID string
	}
	pending := make([]pendingHandshake, 0)

	sessions, err := h.store.ListSessionsByDevice(ctx, deviceID)
	if err != nil {
		return
	}
	for _, state := range sessions {
		if state == nil {
			continue
		}
		if state.Status == "pending_agent_ack" || state.Status == "pending_agent_connection" {
			pending = append(pending, pendingHandshake{sessionID: state.SessionID})
		}
	}

	for _, p := range pending {
		state, found, err := h.store.GetSession(ctx, p.sessionID)
		if err != nil || !found || state == nil {
			continue
		}
		frame := h.buildHandshakeRequestFrame(state)
		if frame == nil {
			continue
		}

		newStatus := "pending_agent_ack"
		newError := ""
		if exactConnection != nil && exactConnection.enforceOwnership {
			fenceLease, valid, fenceErr := h.acquireAgentConnectionOwnershipFence(ctx, deviceID, exactConnection)
			if fenceErr != nil || !valid {
				return
			}
			checkCtx, checkCancel := context.WithTimeout(context.Background(), presenceStoreTimeout)
			checkErr := fenceLease.Check(checkCtx)
			checkCancel()
			if checkErr != nil {
				_, _ = fenceLease.Release()
				return
			}
			latest, found, latestErr := h.store.GetSession(ctx, p.sessionID)
			if latestErr != nil || !found || latest == nil {
				_, _ = fenceLease.Release()
				continue
			}
			if latest.Status != "pending_agent_ack" && latest.Status != "pending_agent_connection" {
				_, _ = fenceLease.Release()
				continue
			}
			frame = h.buildHandshakeRequestFrame(latest)
			if frame == nil {
				_, _ = fenceLease.Release()
				continue
			}
			writeErr := h.writeAgentFrame(exactConnection, frame, true)
			if writeErr != nil {
				newStatus = "pending_agent_connection"
				newError = truncateHandshakeError(writeErr.Error())
			}
			_, _ = h.updateSessionForAgentGeneration(ctx, p.sessionID, deviceID, exactConnection, fenceLease, func(sess *sessionState) error {
				if sess.DeviceID != deviceID {
					return errNoStateChange
				}
				if sess.Status != "pending_agent_ack" && sess.Status != "pending_agent_connection" {
					return errNoStateChange
				}
				if err := refuseIfCancelled(sess); err != nil {
					return err
				}
				sess.Status = newStatus
				sess.LastError = newError
				sess.UpdatedAt = time.Now().UTC().Unix()
				return nil
			})
			held, releaseErr := fenceLease.Release()
			if writeErr != nil {
				h.fenceAgentConnection(deviceID, exactConnection, "handshake_flush_write_failed")
				return
			}
			if !held || releaseErr != nil {
				h.abortAgentConnectionOnFenceLoss(deviceID, exactConnection, "handshake_flush_fence_lost")
				return
			}
			continue
		}

		if err := h.sendToAgentForSession(ctx, p.sessionID, frame); err != nil {
			newStatus = "pending_agent_connection"
			newError = truncateHandshakeError(err.Error())
		}

		_, _ = h.store.UpdateSession(ctx, p.sessionID, func(sess *sessionState) error {
			if sess.DeviceID != deviceID {
				return errNoStateChange
			}
			if sess.Status != "pending_agent_ack" && sess.Status != "pending_agent_connection" {
				return errNoStateChange
			}
			if err := refuseIfCancelled(sess); err != nil {
				return err
			}
			sess.Status = newStatus
			sess.LastError = newError
			sess.UpdatedAt = time.Now().UTC().Unix()
			return nil
		})
	}
}

// sendToAgentForSession delivers a frame to the device that owns the
// session, locally or via the bus. A non-nil error is always a *relayFailure
// (see relay_outcome.go) so callers can tell a definite non-delivery from an
// ambiguous one.
func (h *Handler) sendToAgentForSession(ctx context.Context, sessionID string, payload map[string]any) error {
	state, found, err := h.store.GetSession(ctx, sessionID)
	if err != nil || !found || state == nil {
		return relayDefinite(relayCodeSessionNotFound, err)
	}
	frameType, _ := payload["type"].(string)
	allowed := state.Status == "agent_acknowledged"
	switch frameType {
	case "session.handshake.request":
		allowed = state.Status == "agent_acknowledged" || state.Status == "pending_agent_ack" || state.Status == "pending_agent_connection"
	case "session.cancel":
		// Cancellation is persisted before the terminal control frame is sent.
		allowed = state.Status == sessionStatusCancelled
	}
	if !allowed {
		cause := errSessionNotLive
		if state.Status == sessionStatusCancelled {
			cause = ErrSessionCancelled
		}
		return relayDefinite(relayCodeSessionNotReady, cause)
	}
	deviceID := state.DeviceID

	h.mu.RLock()
	conn := h.agents[deviceID]
	h.mu.RUnlock()
	if conn == nil {
		// Agent is not connected to this node. Check if the device is
		// connected to another node (multi-node deployment with Redis)
		// and forward via the MessageBus if so.
		dev, devFound, devErr := h.store.GetDevice(ctx, deviceID)
		if devErr != nil || !devFound {
			return relayDefinite(relayCodeAgentNotConnected, devErr)
		}
		if !dev.Connected || dev.ConnectedNodeID == "" || dev.ConnectedNodeID == h.nodeID {
			return relayDefinite(relayCodeAgentNotConnected, nil)
		}
		// Device is online on another node — relay via the bus.
		return h.relaySessionFrameViaBus(ctx, sessionID, deviceID, payload)
	}
	_, finishLocalAgentWork, admitted := h.beginAgentWork()
	if !admitted {
		return relayDefinite(relayCodeAgentUnavailable, errAgentHandlerClosing)
	}
	defer finishLocalAgentWork()

	// Serialize on the concrete local connection before taking the distributed
	// generation fence. This keeps a second local send or inbound heartbeat out
	// of the fence's short acquisition timeout while a WebSocket write blocks.
	if conn.enforceOwnership && !conn.ready.Load() {
		return relayDefinite(relayCodeAgentNotConnected, fmt.Errorf("agent connection not initialized"))
	}
	fenceLease, valid, validationErr := h.acquireAgentConnectionOwnershipFence(ctx, deviceID, conn)
	if validationErr != nil || !valid {
		if agentFenceAdmissionStopped(validationErr) {
			return relayDefinite(relayCodeAgentUnavailable, validationErr)
		}
		if conn.enforceOwnership {
			h.fenceAgentConnection(deviceID, conn, "ownership_unavailable")
			ownerNode, _, ownerOK, ownerErr := h.store.GetAgentOwner(ctx, deviceID)
			if ownerErr == nil && ownerOK && ownerNode != "" && ownerNode != h.nodeID {
				return h.relaySessionFrameViaBus(ctx, sessionID, deviceID, payload)
			}
		}
		return relayDefinite(relayCodeOwnerUnknown, validationErr)
	}
	leaseCheckCtx, leaseCheckCancel := context.WithTimeout(context.Background(), presenceStoreTimeout)
	checkErr := fenceLease.Check(leaseCheckCtx)
	leaseCheckCancel()
	if checkErr != nil {
		_, releaseErr := fenceLease.Release()
		if releaseErr != nil {
			checkErr = errors.Join(checkErr, releaseErr)
		}
		return relayDefinite(relayCodeOwnerUnknown, checkErr)
	}
	writeErr := h.writeAgentFrame(conn, payload, true)
	fenceHeld, fenceReleaseErr := fenceLease.Release()
	if !fenceHeld || fenceReleaseErr != nil {
		cause := fenceReleaseErr
		if cause == nil {
			cause = ErrAgentOwnershipFenceLost
		}
		if writeErr != nil {
			cause = errors.Join(writeErr, cause)
		}
		// The write was attempted before exclusivity became unverifiable. It
		// may have reached the device, so retain usage/reservations and force a
		// fresh connection generation.
		return relayAmbiguous(relayCodeAgentUnavailable, cause)
	}
	if writeErr != nil {
		h.mu.Lock()
		evicted := false
		if current, ok := h.agents[deviceID]; ok && current == conn {
			delete(h.agents, deviceID)
			h.agentConnCountByOwner[current.ownerUID]--
			if h.agentConnCountByOwner[current.ownerUID] <= 0 {
				delete(h.agentConnCountByOwner, current.ownerUID)
			}
			evicted = true
		}
		h.mu.Unlock()
		if conn.conn != nil {
			conn.interruptTransport()
		}
		if evicted {
			h.clearAgentGeneration(deviceID, conn)
		}
		// A failed WebSocket write does not prove the frame never left:
		// the bytes may have been flushed before the error surfaced.
		return relayAmbiguous(relayCodeAgentUnavailable, writeErr)
	}
	return nil
}

// relayAckWait is the time the sender waits for delivery confirmation AFTER
// it has published the relay message. A per-device worker permits one queued
// frame behind one active write, so the budget covers two ownership checks,
// two writes, ACK publication, and scheduling margin.
//
// Starting the timer after publish (not before subscribe) ensures subscribe
// and publish latency do not eat into the budget. Package-level var so tests
// can shorten it.
var relayAckWait = 32 * time.Second

// relaySessionFrameViaBus forwards a session frame to an agent connected on
// another node by publishing through the MessageBus agent relay channel. The
// message is routed to the owning node's dedicated channel so only the
// lease-holding node receives the relay traffic.
//
// The caller blocks until the receiving node confirms delivery (ACK) or the
// timeout expires. This prevents false-positive success responses when the
// remote delivery fails.
func (h *Handler) relaySessionFrameViaBus(ctx context.Context, sessionID, deviceID string, payload map[string]any) error {
	// Look up the current owner to route to the correct node.
	ownerNode, _, ownerOk, ownerErr := h.store.GetAgentOwner(ctx, deviceID)
	if ownerErr != nil || !ownerOk || ownerNode == "" {
		return relayDefinite(relayCodeOwnerUnknown, ownerErr)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return relayDefinite(relayCodeMarshalFailed, err)
	}

	// Generate a globally unique relay ID: nodeID + per-process random nonce
	// + monotonic counter. The nonce ensures uniqueness even when nodeID
	// repeats across process restarts (e.g. containers with hostname-1 / pid 1).
	relayID := fmt.Sprintf("relay:%s:%s:%d", h.nodeID, relayNonce, atomic.AddUint64(&wsConnIDCounter, 1))
	ackCh := make(chan AgentRelayAckMessage, 1)

	// Subscribe for ACK BEFORE publishing to avoid missing the response.
	// Pass the parent context so the subscription stays alive for the
	// entire relay operation (publish + wait). The subscription is cleaned
	// up by defer unsub() when we return, and the Redis bus's internal
	// waitForSubscription already has its own 5s confirmation timeout.
	unsub, subErr := h.bus.SubscribeAgentRelayAck(ctx, relayID, ackCh)
	if subErr != nil {
		return relayDefinite(relayCodeAckSubscribeFailed, subErr)
	}
	defer unsub()

	msg := AgentRelayMessage{
		DeviceID:  deviceID,
		SessionID: sessionID,
		Payload:   raw,
		RelayID:   relayID,
	}
	publishCtx, publishCancel := context.WithTimeout(ctx, 2*time.Second)
	defer publishCancel()
	if err := h.bus.PublishAgentRelay(publishCtx, ownerNode, msg); err != nil {
		if errors.Is(err, ErrMessageBusPartialDelivery) {
			// At least one subscriber on the owning node took the frame
			// before the deadline: it may be written to the device.
			return relayAmbiguous(relayCodeRelayPublishFailed, err)
		}
		if errors.Is(err, ErrMessageBusNoSubscribers) || errors.Is(err, ErrMessageBusBackpressure) {
			// The bus answered: nobody received the message, or it was
			// never enqueued. Nothing reached the owning node.
			return relayDefinite(relayCodeRelayNoSubscribers, err)
		}
		// A transport error on PUBLISH (timeout, dropped connection) does
		// not tell us whether Redis fanned the message out first.
		return relayAmbiguous(relayCodeRelayPublishFailed, err)
	}

	// Start the ACK wait timer AFTER publish completes so that subscribe
	// and publish latency do not eat into the receiver's delivery budget.
	ackCtx, ackCancel := context.WithTimeout(ctx, relayAckWait)
	defer ackCancel()

	// Wait for delivery confirmation from the receiving node.
	select {
	case ack := <-ackCh:
		if !ack.OK {
			errMsg := ack.Error
			if errMsg == "" {
				errMsg = "remote delivery failed"
			}
			cause := errors.New(errMsg)
			if relayNackIsDefinite(ack) {
				return relayDefinite(relayCodeRelayNack, cause)
			}
			return relayAmbiguous(relayCodeRelayNack, cause)
		}
		return nil
	case <-ackCtx.Done():
		return relayAmbiguous(relayCodeRelayTimeout, nil)
	}
}

// startAgentEvictSubscriber listens for cross-node agent eviction messages.
// When another node takes ownership of a device, this node closes its local
// stale connection to prevent split-brain delivery.
func (h *Handler) startAgentEvictSubscriber() {
	h.goAgentWork(func(lifecycleCtx context.Context) {
		ch := make(chan AgentEvictMessage, 16)
		unsub, err := h.bus.SubscribeAgentEvict(lifecycleCtx, ch)
		if err != nil {
			slog.Warn("agent evict subscriber failed to start", "err", err)
			return
		}
		defer unsub()
		for {
			if lifecycleCtx.Err() != nil {
				return
			}
			select {
			case <-lifecycleCtx.Done():
				return
			case msg, ok := <-ch:
				if !ok {
					return
				}
				// Ignore evictions originating from this node.
				if msg.NewNodeID == h.nodeID {
					continue
				}
				h.mu.Lock()
				conn := h.agents[msg.DeviceID]
				shouldEvict := conn != nil
				// If an evict_conn_id is specified, only evict if it matches.
				if shouldEvict && msg.EvictConnID != "" && conn.connID != msg.EvictConnID {
					shouldEvict = false
				}
				if shouldEvict {
					conn.ready.Store(false)
					delete(h.agents, msg.DeviceID)
					h.agentConnCountByOwner[conn.ownerUID]--
					if h.agentConnCountByOwner[conn.ownerUID] <= 0 {
						delete(h.agentConnCountByOwner, conn.ownerUID)
					}
				}
				h.mu.Unlock()
				if shouldEvict && conn != nil {
					slog.Info("evicting stale agent connection",
						"device", msg.DeviceID, "oldConn", conn.connID,
						"newNode", msg.NewNodeID, "newConn", msg.NewConnID)
					if conn.cancel != nil {
						conn.cancel()
					}
					// WriteControl can run concurrently with a data write. Give
					// the peer a short chance to receive the normal close reason
					// without waiting on sendMu or a wedged predecessor.
					if conn.conn != nil {
						_ = conn.lifecycle.withTransport(func() error {
							return conn.conn.WriteControl(websocket.CloseMessage,
								websocket.FormatCloseMessage(websocket.CloseNormalClosure, "replaced_by_new_connection"),
								time.Now().Add(100*time.Millisecond))
						})
					}
					conn.interruptTransport()
					offCtx, offCancel := context.WithTimeout(lifecycleCtx, presenceStoreTimeout)
					_ = h.store.SetDeviceOffline(offCtx, msg.DeviceID, h.nodeID, conn.connID)
					offCancel()
				}
			}
		}
	})
}

// startAgentRelaySubscriber listens for cross-node agent relay messages for
// devices connected to this node and delivers them to the local agent conn.
// Before delivery, it re-validates that this node still holds the distributed
// ownership lease so stale connections cannot cause split-brain delivery.
//
// Redis uses one Pub/Sub channel per node. Delivering directly in that single
// subscriber loop made a slow socket's sendMu head-of-line block every other
// device on the node. The dispatcher below uses an exact per-device FIFO and
// bounded workers: same-device ordering is retained, unrelated devices make
// progress, and overload is NACKed before any write is attempted.
type agentRelayDeviceWorker struct {
	deviceID string
	queue    chan AgentRelayMessage
}

type agentRelayWorkerIdle struct {
	worker *agentRelayDeviceWorker
	resume chan bool
}

type agentRelayDeliveryOutcome struct {
	fingerprint [sha256.Size]byte
	ack         AgentRelayAckMessage
	completed   bool
	expiresAt   time.Time
}

func agentRelayFingerprint(msg AgentRelayMessage) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte(msg.DeviceID))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write([]byte(msg.SessionID))
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(msg.Payload)
	var fingerprint [sha256.Size]byte
	copy(fingerprint[:], hash.Sum(nil))
	return fingerprint
}

// admitAgentRelayDelivery reserves RelayID before any device write. Exact
// duplicates replay a completed ACK/NACK or wait for the already-admitted
// delivery; a conflicting payload using the same ID is dropped fail-closed.
func (h *Handler) admitAgentRelayDelivery(msg AgentRelayMessage) (*AgentRelayAckMessage, bool) {
	if strings.TrimSpace(msg.RelayID) == "" {
		return nil, true
	}
	now := time.Now().UTC()
	fingerprint := agentRelayFingerprint(msg)
	h.mu.Lock()
	if existing := h.completedAgentRelays[msg.RelayID]; existing != nil {
		if !existing.expiresAt.After(now) {
			delete(h.completedAgentRelays, msg.RelayID)
		} else {
			if existing.fingerprint != fingerprint || !existing.completed {
				h.mu.Unlock()
				return nil, false
			}
			ack := existing.ack
			h.mu.Unlock()
			return &ack, false
		}
	}
	if len(h.completedAgentRelays) >= maxCompletedAgentRelays {
		for relayID, outcome := range h.completedAgentRelays {
			if outcome == nil || !outcome.expiresAt.After(now) {
				delete(h.completedAgentRelays, relayID)
			}
		}
	}
	if len(h.completedAgentRelays) >= maxCompletedAgentRelays {
		h.mu.Unlock()
		// Without room for an exact tombstone, a definitive NACK could be
		// followed by a later retry that writes after the sender refunded. Stay
		// silent so the sender classifies the outcome as ambiguous instead.
		return nil, false
	}
	h.completedAgentRelays[msg.RelayID] = &agentRelayDeliveryOutcome{
		fingerprint: fingerprint,
		expiresAt:   now.Add(agentRelayDedupTTL),
	}
	h.mu.Unlock()
	return nil, true
}

func (h *Handler) completeAgentRelayDelivery(msg AgentRelayMessage, ack AgentRelayAckMessage) {
	if strings.TrimSpace(msg.RelayID) != "" {
		fingerprint := agentRelayFingerprint(msg)
		h.mu.Lock()
		if outcome := h.completedAgentRelays[msg.RelayID]; outcome != nil && outcome.fingerprint == fingerprint {
			outcome.ack = ack
			outcome.completed = true
			outcome.expiresAt = time.Now().UTC().Add(agentRelayDedupTTL)
		}
		h.mu.Unlock()
	}
	h.publishRelayAckMessage(ack)
}

func (h *Handler) startAgentRelaySubscriber() {
	h.goAgentWork(func(lifecycleCtx context.Context) {
		ch := make(chan AgentRelayMessage, agentRelayQueueDepth)
		unsub, err := h.bus.SubscribeAgentRelay(lifecycleCtx, h.nodeID, ch)
		if err != nil {
			slog.Warn("agent relay subscriber failed to start", "err", err)
			return
		}
		defer unsub()

		workers := make(map[string]*agentRelayDeviceWorker)
		idle := make(chan agentRelayWorkerIdle, maxAgentRelayDeviceWorkers)
		for {
			if lifecycleCtx.Err() != nil {
				return
			}
			select {
			case <-lifecycleCtx.Done():
				return
			case request := <-idle:
				current := workers[request.worker.deviceID]
				if current == request.worker && len(request.worker.queue) == 0 {
					delete(workers, request.worker.deviceID)
					request.resume <- false
				} else {
					request.resume <- current == request.worker
				}
			case msg, ok := <-ch:
				if !ok {
					return
				}
				if replay, admitted := h.admitAgentRelayDelivery(msg); !admitted {
					if replay != nil {
						h.publishRelayAckMessage(*replay)
					}
					continue
				}
				worker := workers[msg.DeviceID]
				if worker == nil {
					if len(workers) >= maxAgentRelayDeviceWorkers {
						h.completeAgentRelayDelivery(msg, AgentRelayAckMessage{RelayID: msg.RelayID, OK: false, Error: relayNackBackpressure, NotAttempted: true})
						continue
					}
					worker = &agentRelayDeviceWorker{
						deviceID: msg.DeviceID,
						queue:    make(chan AgentRelayMessage, agentRelayDeviceQueueDepth),
					}
					workers[msg.DeviceID] = worker
					workerForRun := worker
					if !h.goAgentWork(func(workerCtx context.Context) {
						h.runAgentRelayDeviceWorker(workerCtx, workerForRun, idle)
					}) {
						delete(workers, msg.DeviceID)
						h.completeAgentRelayDelivery(msg, AgentRelayAckMessage{RelayID: msg.RelayID, OK: false, Error: relayNackAgentNotConnected, NotAttempted: true})
						continue
					}
				}
				select {
				case worker.queue <- msg:
				default:
					// One active and one queued near-max frame are the hard
					// per-device memory bound. No write was attempted.
					h.completeAgentRelayDelivery(msg, AgentRelayAckMessage{RelayID: msg.RelayID, OK: false, Error: relayNackBackpressure, NotAttempted: true})
				}
			}
		}
	})
}

func (h *Handler) runAgentRelayDeviceWorker(ctx context.Context, worker *agentRelayDeviceWorker, idle chan<- agentRelayWorkerIdle) {
	for {
		if ctx.Err() != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case msg := <-worker.queue:
			h.deliverAdmittedAgentRelayMessage(msg)

			// Ask the dispatcher to reclaim the exact-key worker immediately
			// when its queue is empty. The dispatcher decides atomically with
			// enqueueing, so churn cannot leak worker slots and a just-arrived
			// same-device message cannot be reordered onto a second worker.
			resume := make(chan bool, 1)
			select {
			case idle <- agentRelayWorkerIdle{worker: worker, resume: resume}:
			case <-ctx.Done():
				return
			}
			select {
			case keep := <-resume:
				if !keep {
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}
}

func (h *Handler) deliverAgentRelayMessage(msg AgentRelayMessage) {
	if replay, admitted := h.admitAgentRelayDelivery(msg); !admitted {
		if replay != nil {
			h.publishRelayAckMessage(*replay)
		}
		return
	}
	h.deliverAdmittedAgentRelayMessage(msg)
}

func (h *Handler) deliverAdmittedAgentRelayMessage(msg AgentRelayMessage) {
	h.mu.RLock()
	conn := h.agents[msg.DeviceID]
	h.mu.RUnlock()
	if conn == nil {
		h.completeAgentRelayDelivery(msg, AgentRelayAckMessage{RelayID: msg.RelayID, OK: false, Error: relayNackAgentNotConnected, NotAttempted: true})
		return
	}
	if conn.enforceOwnership && !conn.ready.Load() {
		h.completeAgentRelayDelivery(msg, AgentRelayAckMessage{RelayID: msg.RelayID, OK: false, Error: relayNackAgentNotConnected, NotAttempted: true})
		return
	}
	// Serialize on the concrete local connection before holding the exact
	// generation fence through the write. Same-device messages reach this
	// point in Pub/Sub order; other devices use independent workers.
	fenceLease, ownerOK, ownerErr := h.acquireAgentConnectionOwnershipFence(context.Background(), msg.DeviceID, conn)
	if ownerErr != nil || !ownerOK {
		if agentFenceAdmissionStopped(ownerErr) {
			h.completeAgentRelayDelivery(msg, AgentRelayAckMessage{RelayID: msg.RelayID, OK: false, Error: relayNackAgentNotConnected, NotAttempted: true})
			return
		}
		slog.Info("agent relay: dropping frame, ownership unavailable, transferred, or replaced",
			"device", msg.DeviceID, "conn", conn.connID, "err", ownerErr)
		h.fenceAgentConnection(msg.DeviceID, conn, "ownership_lost")
		h.completeAgentRelayDelivery(msg, AgentRelayAckMessage{RelayID: msg.RelayID, OK: false, Error: relayNackNoLongerOwner, NotAttempted: true})
		return
	}
	var frame map[string]any
	if err := json.Unmarshal(msg.Payload, &frame); err != nil {
		_, _ = fenceLease.Release()
		h.completeAgentRelayDelivery(msg, AgentRelayAckMessage{RelayID: msg.RelayID, OK: false, Error: relayNackInvalidPayload, NotAttempted: true})
		return
	}
	if checkErr := fenceLease.Check(context.Background()); checkErr != nil {
		_, _ = fenceLease.Release()
		h.completeAgentRelayDelivery(msg, AgentRelayAckMessage{RelayID: msg.RelayID, OK: false, Error: relayNackNoLongerOwner, NotAttempted: true})
		return
	}
	writeErr := h.writeAgentFrame(conn, frame, true)
	fenceHeld, fenceReleaseErr := fenceLease.Release()
	if writeErr == nil && fenceHeld && fenceReleaseErr == nil {
		h.completeAgentRelayDelivery(msg, AgentRelayAckMessage{RelayID: msg.RelayID, OK: true})
		return
	}
	if !fenceHeld || fenceReleaseErr != nil {
		slog.Warn("agent relay ownership fence lost after attempted write", "device", msg.DeviceID, "conn", conn.connID, "held", fenceHeld, "err", fenceReleaseErr)
		// Delivery is ambiguous even when WriteMessage itself returned nil: the
		// old holder cannot prove it remained exclusive through the write.
		h.completeAgentRelayDelivery(msg, AgentRelayAckMessage{RelayID: msg.RelayID, OK: false, Error: relayNackWriteFailed})
		return
	}

	slog.Warn("agent relay delivery failed, evicting connection", "device", msg.DeviceID, "err", writeErr)
	// The write was attempted: the sender must treat this as ambiguous (keep
	// charge + reservations).
	h.completeAgentRelayDelivery(msg, AgentRelayAckMessage{RelayID: msg.RelayID, OK: false, Error: relayNackWriteFailed})
	h.mu.Lock()
	evicted := false
	if current, ok := h.agents[msg.DeviceID]; ok && current == conn {
		delete(h.agents, msg.DeviceID)
		h.agentConnCountByOwner[conn.ownerUID]--
		if h.agentConnCountByOwner[conn.ownerUID] <= 0 {
			delete(h.agentConnCountByOwner, conn.ownerUID)
		}
		evicted = true
	}
	h.mu.Unlock()
	if conn.conn != nil {
		conn.interruptTransport()
	}
	if evicted {
		h.clearAgentGeneration(msg.DeviceID, conn)
	}
}

// publishRelayAck sends a relay delivery ACK/NACK to the originating node.
// If the relayID is empty (e.g. from a message without ACK support), the
// call is a no-op.
func (h *Handler) publishRelayAck(relayID string, ok bool, errMsg string) {
	h.publishRelayAckMessage(AgentRelayAckMessage{RelayID: relayID, OK: ok, Error: errMsg})
}

// publishRelayNack sends a NACK. notAttempted must be true only when this
// node never tried to write the frame to the agent connection, so the
// sender can safely refund and release its reservations.
func (h *Handler) publishRelayNack(relayID, reason string, notAttempted bool) {
	h.publishRelayAckMessage(AgentRelayAckMessage{RelayID: relayID, OK: false, Error: reason, NotAttempted: notAttempted})
}

func (h *Handler) publishRelayAckMessage(ack AgentRelayAckMessage) {
	relayID := ack.RelayID
	if relayID == "" {
		return
	}
	ackCtx, ackCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer ackCancel()
	if err := h.bus.PublishAgentRelayAck(ackCtx, relayID, ack); err != nil {
		slog.Warn("agent relay ack publish failed", "relayID", relayID, "err", err)
	}
}
