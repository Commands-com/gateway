package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fastws "github.com/fasthttp/websocket"
	"github.com/gofiber/contrib/v3/websocket"
	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"oss-commands-gateway/internal/auth"
)

const (
	tunnelPingInterval           = 30 * time.Second
	tunnelPongTimeout            = 10 * time.Second
	wsReadDeadline               = 60 * time.Second
	inflightSweepInterval        = 10 * time.Second
	inflightRequestMaxAge        = 2 * time.Minute
	tunnelBusPublishTimeout      = 250 * time.Millisecond
	routeLeaseTTL                = 15 * time.Second
	routeLeaseRenewEvery         = 5 * time.Second
	routeLeaseRenewCallTimeout   = 1 * time.Second
	routeLeaseRenewConcurrency   = 32
	tunnelFrameDrainTimeout      = 2 * time.Second
	routeCleanupCallTimeout      = 1 * time.Second
	routeCleanupRetryBudget      = 5 * time.Second
	routeCleanupConcurrency      = 32
	maxTunnelConnectionsPerOwner = 50
	maxCompletedTunnelRequests   = 100_000
)

var wsConnIDCounter uint64
var errRouteStatusUpdateSkipped = errors.New("route_status_update_skipped")

type routeGenerationGate struct {
	mu   sync.Mutex
	refs int
}

// lockRouteGeneration serializes local activation-token changes with the
// final proof + bounded WebSocket write for one route only. The refcounted map
// avoids both a global slow-write lock and unbounded gate retention.
func (h *Handler) lockRouteGeneration(routeID string) func() {
	h.routeGenerationMu.Lock()
	if h.routeGenerationGates == nil {
		h.routeGenerationGates = make(map[string]*routeGenerationGate)
	}
	gate := h.routeGenerationGates[routeID]
	if gate == nil {
		gate = &routeGenerationGate{}
		h.routeGenerationGates[routeID] = gate
	}
	gate.refs++
	h.routeGenerationMu.Unlock()

	gate.mu.Lock()
	return func() {
		gate.mu.Unlock()
		h.routeGenerationMu.Lock()
		gate.refs--
		if gate.refs == 0 && h.routeGenerationGates[routeID] == gate {
			delete(h.routeGenerationGates, routeID)
		}
		h.routeGenerationMu.Unlock()
	}
}

func tunnelConnectionID(epoch string, counter uint64) string {
	return fmt.Sprintf("tun:%s:%d", epoch, counter)
}

func newTunnelConnectionID() string {
	// relayNonce is a per-process random epoch. Including it prevents a
	// restarted process with the same configured node ID from reusing `tun:1`
	// while the previous process's Redis activation lease is still alive.
	return tunnelConnectionID(relayNonce, atomic.AddUint64(&wsConnIDCounter, 1))
}

func newRouteActivationToken(connID string) string {
	return connID + ":act:" + randomAttemptNonce()
}

// routeBusSub wraps a bus subscription for a single tunnel route so the
// goroutine can identity-check whether its entry is still current in the map.
type routeBusSub struct {
	cancel   func()
	unsub    func()
	stopOnce sync.Once
}

func (rs *routeBusSub) stop() {
	if rs == nil {
		return
	}
	rs.stopOnce.Do(func() {
		rs.cancel()
		if rs.unsub != nil {
			rs.unsub()
		}
	})
}

type tunnelConn struct {
	deviceID string
	ownerUID string
	connID   string
	// The Fiber contrib wrapper is pooled once handleTunnelConnect returns;
	// reconnect/eviction work may still own this transport after that point.
	conn        *fastws.Conn
	ctx         context.Context
	cancel      context.CancelFunc
	connectedAt time.Time
	lastSeenAt  time.Time
	sendMu      sync.Mutex
	// frameGate covers one admitted inbound frame through all durable side
	// effects and response delivery. Reconnect marks draining under Handler.mu,
	// then waits on the context-aware gate before publishing the replacement.
	frameGateOnce   sync.Once
	frameGate       chan struct{}
	draining        atomic.Bool
	activatedRoutes map[string]bool
	// Each activation attempt gets a token finer-grained than connID. A stale
	// heartbeat result for an earlier activation can then only clean up that
	// exact attempt, never a later reactivation on the same live tunnel.
	routeActivationTokens map[string]string
	routeBusSubs          map[string]*routeBusSub
	lifecycle             *socketLifecycle
}

// Handler.mu must be held. The connID fallback supports rolling upgrades and
// synthetic tests; production activation always populates the token map.
func (tc *tunnelConn) routeActivationTokenLocked(routeID string) string {
	if tc != nil && tc.routeActivationTokens != nil {
		if token := strings.TrimSpace(tc.routeActivationTokens[routeID]); token != "" {
			return token
		}
	}
	if tc == nil {
		return ""
	}
	return tc.connID
}

func (tc *tunnelConn) ensureFrameGate() chan struct{} {
	tc.frameGateOnce.Do(func() {
		tc.frameGate = make(chan struct{}, 1)
		tc.frameGate <- struct{}{}
	})
	return tc.frameGate
}

func (tc *tunnelConn) acquireFrame(ctx context.Context) bool {
	if tc == nil {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-tc.ensureFrameGate():
		return true
	case <-ctx.Done():
		return false
	}
}

func (tc *tunnelConn) releaseFrame() {
	if tc != nil {
		tc.ensureFrameGate() <- struct{}{}
	}
}

type tunnelConnectLock struct {
	token chan struct{}
	refs  int
}

func (h *Handler) acquireTunnelConnectLock(ctx context.Context, deviceID string) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	h.tunnelConnectMu.Lock()
	entry := h.tunnelConnectLocks[deviceID]
	if entry == nil {
		entry = &tunnelConnectLock{token: make(chan struct{}, 1)}
		entry.token <- struct{}{}
		h.tunnelConnectLocks[deviceID] = entry
	}
	entry.refs++
	h.tunnelConnectMu.Unlock()

	releaseRef := func() {
		h.tunnelConnectMu.Lock()
		if current := h.tunnelConnectLocks[deviceID]; current == entry {
			entry.refs--
			if entry.refs == 0 {
				delete(h.tunnelConnectLocks, deviceID)
			}
		}
		h.tunnelConnectMu.Unlock()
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

func (tc *tunnelConn) interruptTransport() {
	if tc == nil {
		return
	}
	if tc.lifecycle != nil {
		tc.lifecycle.interrupt()
		return
	}
	interruptAgentTransport(tc.conn)
}

func (h *Handler) beginTunnelSocket(conn *fastws.Conn) (context.Context, *socketLifecycle, func(), bool) {
	h.agentLifecycleMu.Lock()
	if h.agentClosing {
		h.agentLifecycleMu.Unlock()
		return nil, nil, nil, false
	}
	baseCtx := h.ensureAgentLifecycleLocked()
	ctx, cancel := context.WithCancel(baseCtx)
	live := &socketLifecycle{conn: conn, cancel: cancel}
	if h.tunnelLiveSockets == nil {
		h.tunnelLiveSockets = make(map[*socketLifecycle]struct{})
	}
	h.tunnelLiveSockets[live] = struct{}{}
	h.agentWorkWG.Add(1)
	h.agentLifecycleMu.Unlock()

	var once sync.Once
	finish := func() {
		once.Do(func() {
			live.retire()
			h.agentLifecycleMu.Lock()
			delete(h.tunnelLiveSockets, live)
			h.agentLifecycleMu.Unlock()
			h.agentWorkWG.Done()
		})
	}
	return ctx, live, finish, true
}

func (tc *tunnelConn) writeJSON(payload map[string]any) error {
	return tc.writeJSONContext(context.Background(), payload)
}

func (tc *tunnelConn) writeJSONContext(ctx context.Context, payload map[string]any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return tc.withSendLockContext(ctx, func() error {
		return tc.writeJSONWhileSendLockedContext(ctx, payload)
	})
}

func (tc *tunnelConn) withSendLockContext(ctx context.Context, work func() error) error {
	if ctx == nil {
		ctx = context.Background()
	}
	// sync.Mutex has no context-aware Lock. TryLock plus a short timer keeps
	// the zero-value mutex and existing serialization semantics while ensuring
	// an expired ingress request never waits behind an unrelated tunnel write.
	lockPoll := time.NewTicker(time.Millisecond)
	defer lockPoll.Stop()
	for !tc.sendMu.TryLock() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-lockPoll.C:
		}
	}
	defer tc.sendMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return work()
}

// writeJSONWhileSendLockedContext writes only after the caller has acquired
// sendMu. Bus ingress uses this form so its final distributed route proof is
// obtained under the same socket serialization lock held through the bytes.
func (tc *tunnelConn) writeJSONWhileSendLockedContext(ctx context.Context, payload map[string]any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	writeDeadline := time.Now().Add(wsWriteTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(writeDeadline) {
		writeDeadline = ctxDeadline
	}
	if !writeDeadline.After(time.Now()) {
		return context.DeadlineExceeded
	}
	return tc.lifecycle.withTransport(func() error {
		_ = tc.conn.SetWriteDeadline(writeDeadline)
		return tc.conn.WriteMessage(websocket.TextMessage, raw)
	})
}

func (tc *tunnelConn) closeWithMessage(code int, reason string) {
	tc.sendMu.Lock()
	defer tc.sendMu.Unlock()
	_ = tc.lifecycle.withTransport(func() error {
		_ = tc.conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(code, reason),
			time.Now().Add(2*time.Second),
		)
		return tc.conn.Close()
	})
}

type inflightRequest struct {
	requestID  string
	routeID    string
	deviceID   string
	responseCh chan *tunnelResponse
	// publishResponseToBus marks requests that originated from MessageBus route
	// subscriptions and must be answered via PublishTunnelResponse.
	publishResponseToBus bool
	createdAt            time.Time
	expiresAt            time.Time
}

type tunnelResponse struct {
	Status     int        `json:"status"`
	Headers    [][]string `json:"headers"`
	BodyBase64 string     `json:"body_base64"`
}

func (h *Handler) RequireIntegrationTunnelUpgrade(c fiber.Ctx) error {
	if h.isAgentClosing() {
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": "gateway_shutting_down"})
	}
	principal := auth.PrincipalFromContext(c)
	if principal == nil || strings.TrimSpace(principal.UID) == "" {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}

	deviceID, err := validateID(strings.TrimSpace(c.Query("device_id")), "device_id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "device_id query param is required"})
	}

	device, found, err := h.store.GetDevice(c.Context(), deviceID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal_error"})
	}
	if !found {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "device_not_found"})
	}
	if device.OwnerUID != principal.UID {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}

	// Enforce per-owner tunnel connection limit (excluding reconnects for the same device)
	h.mu.RLock()
	ownerTunnelCount := h.tunnelConnCountByOwner[principal.UID]
	if existing, ok := h.tunnelConns[deviceID]; ok && existing.ownerUID == principal.UID && ownerTunnelCount > 0 {
		ownerTunnelCount--
	}
	h.mu.RUnlock()
	if ownerTunnelCount >= maxTunnelConnectionsPerOwner {
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "too many tunnel connections"})
	}

	if !websocket.IsWebSocketUpgrade(c) {
		return fiber.ErrUpgradeRequired
	}

	c.Locals("gateway_owner_uid", strings.Clone(strings.TrimSpace(principal.UID)))
	c.Locals("gateway_device_id", deviceID)
	return c.Next()
}

func (h *Handler) IntegrationTunnelWebSocket() fiber.Handler {
	return websocket.New(h.handleTunnelConnect, websocket.Config{EnableCompression: true})
}

func (h *Handler) handleTunnelConnect(c *websocket.Conn) {
	connCtx, liveSocket, finishSocket, admitted := h.beginTunnelSocket(c.Conn)
	if !admitted {
		interruptAgentTransport(c.Conn)
		return
	}
	defer finishSocket()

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
		ownerUID = "unknown"
	}
	// The upgrade middleware's device snapshot can race an account transfer.
	// Re-prove ownership after the socket is upgraded and immediately before
	// publishing this generation into the live tunnel map.
	device, found, ownerErr := h.store.GetDevice(connCtx, deviceID)
	if ownerErr != nil || !found || strings.TrimSpace(device.OwnerUID) != ownerUID {
		_ = c.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "device_ownership_changed"),
			time.Now().Add(2*time.Second),
		)
		_ = c.Close()
		return
	}

	now := time.Now().UTC()
	connID := newTunnelConnectionID()
	state := &tunnelConn{
		deviceID:              deviceID,
		ownerUID:              ownerUID,
		connID:                connID,
		conn:                  c.Conn,
		ctx:                   connCtx,
		cancel:                liveSocket.cancel,
		connectedAt:           now,
		lastSeenAt:            now,
		activatedRoutes:       make(map[string]bool),
		routeActivationTokens: make(map[string]string),
		routeBusSubs:          make(map[string]*routeBusSub),
		lifecycle:             liveSocket,
	}
	releaseTunnelSetup, err := h.acquireTunnelConnectLock(connCtx, deviceID)
	if err != nil {
		state.interruptTransport()
		return
	}
	setupReleased := false
	defer func() {
		if !setupReleased {
			releaseTunnelSetup()
		}
	}()

	var replaced *tunnelConn
	h.mu.Lock()
	// Re-check per-owner tunnel connection limit under write lock to prevent
	// concurrent connection attempts from exceeding the limit.
	ownerTunnelCount := h.tunnelConnCountByOwner[ownerUID]
	if existing, ok := h.tunnelConns[deviceID]; ok && existing.ownerUID == ownerUID && ownerTunnelCount > 0 {
		ownerTunnelCount--
	}
	if ownerTunnelCount >= maxTunnelConnectionsPerOwner {
		h.mu.Unlock()
		_ = c.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "too_many_connections"),
			time.Now().Add(2*time.Second),
		)
		_ = c.Close()
		return
	}
	if existing := h.tunnelConns[deviceID]; existing != nil {
		replaced = existing
		existing.draining.Store(true)
	}
	h.mu.Unlock()

	// No new predecessor frame can pass admission after draining is visible.
	// Wait for the one frame already admitted (if any) to complete every store
	// mutation and response delivery before publishing the new generation.
	lockedPredecessor := replaced
	if lockedPredecessor != nil {
		drainCtx, drainCancel := context.WithTimeout(connCtx, tunnelFrameDrainTimeout)
		drained := lockedPredecessor.acquireFrame(drainCtx)
		drainCancel()
		if !drained {
			if lockedPredecessor.cancel != nil {
				lockedPredecessor.cancel()
			}
			lockedPredecessor.interruptTransport()
			state.interruptTransport()
			return
		}
		// The admitted frame has now finished all durable work and response
		// delivery. Only now cancel the predecessor context; canceling it before
		// the frameGate drained could discard a response after removing inflight.
		if lockedPredecessor.cancel != nil {
			lockedPredecessor.cancel()
		}
	}
	h.mu.Lock()
	current := h.tunnelConns[deviceID]
	if current != replaced {
		// The predecessor disconnected while its frame drained.
		replaced = current
	}
	ownerTunnelCount = h.tunnelConnCountByOwner[ownerUID]
	if replaced != nil && replaced.ownerUID == ownerUID && ownerTunnelCount > 0 {
		ownerTunnelCount--
	}
	if ownerTunnelCount >= maxTunnelConnectionsPerOwner {
		h.mu.Unlock()
		if lockedPredecessor != nil {
			lockedPredecessor.releaseFrame()
		}
		_ = c.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "too_many_connections"),
			time.Now().Add(2*time.Second),
		)
		_ = c.Close()
		return
	}
	if replaced != nil {
		h.tunnelConnCountByOwner[replaced.ownerUID]--
		if h.tunnelConnCountByOwner[replaced.ownerUID] <= 0 {
			delete(h.tunnelConnCountByOwner, replaced.ownerUID)
		}
	}
	h.tunnelConns[deviceID] = state
	h.tunnelConnCountByOwner[ownerUID]++
	h.mu.Unlock()
	if lockedPredecessor != nil {
		lockedPredecessor.releaseFrame()
	}

	if replaced != nil && replaced != state {
		replaced.closeWithMessage(websocket.CloseNormalClosure, "replaced_by_new_connection")
		// fasthttp's hijacked connection may treat Close as a no-op while the
		// predecessor callback is running. Expiring both deadlines is required to
		// make its blocked ReadMessage return promptly.
		replaced.interruptTransport()
		h.deactivateAllTunnelRoutes(context.Background(), replaced, "superseded")
	}

	_ = state.writeJSON(map[string]any{
		"type":      "tunnel.connected",
		"device_id": deviceID,
		"at":        now.Format(time.RFC3339),
	})

	stopPing := make(chan struct{})
	stopLease := make(chan struct{})
	pingEvery := h.tunnelPingEvery
	if pingEvery <= 0 {
		pingEvery = tunnelPingInterval
	}
	pingControl := h.tunnelPingControlFn
	if pingControl == nil {
		pingControl = func(tc *tunnelConn) error {
			return tc.lifecycle.withTransport(func() error {
				return tc.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(tunnelPongTimeout))
			})
		}
	}
	h.goAgentWork(func(lifecycleCtx context.Context) {
		ticker := time.NewTicker(pingEvery)
		defer ticker.Stop()
		for {
			select {
			case <-lifecycleCtx.Done():
				return
			case <-state.ctx.Done():
				return
			case <-h.done:
				return
			case <-stopPing:
				return
			case <-ticker.C:
				// WriteControl is thread-safe in gorilla/websocket (has its own
				// internal lock), so we must NOT hold the application sendMu here.
				// Wrapping it would cause pings to block when data writes are
				// stalled by network backpressure, defeating the keep-alive.
				err := pingControl(state)
				if err != nil {
					state.interruptTransport()
					return
				}
			}
		}
	})
	h.goAgentWork(func(lifecycleCtx context.Context) {
		h.startTunnelLeaseHeartbeat(lifecycleCtx, state, stopLease)
	})

	// Enforce a maximum WebSocket frame size to prevent OOM from oversized
	// messages sent by malicious or buggy clients. The limit must accommodate
	// Base64-encoded payloads up to 10 MB (the max integration body size)
	// plus JSON framing overhead. Base64 inflates ~33%, so 16 MB covers the
	// worst case.
	const maxTunnelFrameSize = 16 * 1024 * 1024 // 16 MB
	c.SetReadLimit(maxTunnelFrameSize)

	_ = c.SetReadDeadline(time.Now().Add(wsReadDeadline))
	c.SetPongHandler(func(string) error {
		_ = c.SetReadDeadline(time.Now().Add(wsReadDeadline))
		// A pong may have renewed the deadline just as shutdown interrupted it.
		if err := connCtx.Err(); err != nil {
			return err
		}
		h.mu.Lock()
		current, isCurrent := h.tunnelConns[deviceID]
		if isCurrent && current == state {
			current.lastSeenAt = time.Now().UTC()
		} else {
			isCurrent = false
		}
		h.mu.Unlock()
		if !isCurrent {
			state.interruptTransport()
			return errors.New("tunnel generation superseded")
		}
		return nil
	})
	releaseTunnelSetup()
	setupReleased = true

	for connCtx.Err() == nil {
		messageType, payload, err := c.ReadMessage()
		if err != nil {
			break
		}

		_ = c.SetReadDeadline(time.Now().Add(wsReadDeadline))
		h.mu.Lock()
		current, isCurrent := h.tunnelConns[deviceID]
		if isCurrent && current == state {
			current.lastSeenAt = time.Now().UTC()
		} else {
			isCurrent = false
		}
		h.mu.Unlock()
		if !isCurrent {
			state.interruptTransport()
			break
		}

		if messageType != websocket.TextMessage && messageType != websocket.BinaryMessage {
			continue
		}
		h.handleTunnelFrame(connCtx, state, payload)
	}

	liveSocket.cancel()
	close(stopPing)
	close(stopLease)
	state.interruptTransport()

	wasActive := false
	h.mu.Lock()
	if current, ok := h.tunnelConns[deviceID]; ok && current == state {
		delete(h.tunnelConns, deviceID)
		h.tunnelConnCountByOwner[ownerUID]--
		if h.tunnelConnCountByOwner[ownerUID] <= 0 {
			delete(h.tunnelConnCountByOwner, ownerUID)
		}
		h.removeInflightRequestsForDeviceLocked(deviceID)
		wasActive = true
	}
	h.mu.Unlock()

	if wasActive {
		h.deactivateAllTunnelRoutes(context.Background(), state, "connection_lost")
	}
	h.stopAllRouteBusSubscriptions(state)
	_ = c.Close()
}

func (h *Handler) handleTunnelFrame(ctx context.Context, tc *tunnelConn, payload []byte) {
	if tc == nil {
		return
	}
	if !tc.acquireFrame(ctx) {
		return
	}
	defer tc.releaseFrame()
	if ctx == nil || ctx.Err() != nil || tc.draining.Load() || !h.isCurrentTunnelConnection(tc) {
		return
	}
	// Device ownership can transfer while an upgraded tunnel remains live.
	// Re-check at the frame boundary so the old account cannot keep mutating
	// routes until a reconnect happens. Empty ownerUID is retained only for
	// synthetic/legacy test connections that predate ownership stamping.
	if strings.TrimSpace(tc.ownerUID) != "" {
		device, found, err := h.store.GetDevice(ctx, tc.deviceID)
		if err != nil || !found || strings.TrimSpace(device.OwnerUID) != strings.TrimSpace(tc.ownerUID) {
			tc.draining.Store(true)
			if tc.cancel != nil {
				tc.cancel()
			}
			tc.interruptTransport()
			return
		}
	}
	var frame map[string]any
	if err := json.Unmarshal(payload, &frame); err != nil {
		_ = tc.writeJSON(map[string]any{"type": "tunnel.error", "error": "invalid_json"})
		return
	}

	switch firstStringMap(frame, "type") {
	case "tunnel.activate":
		h.handleTunnelActivate(ctx, tc, frame)
	case "tunnel.deactivate":
		h.handleTunnelDeactivate(ctx, tc, frame)
	case "tunnel.response":
		h.handleTunnelResponse(ctx, tc, frame)
	case "ping", "heartbeat":
		return
	default:
		_ = tc.writeJSON(map[string]any{"type": "tunnel.error", "error": "unknown_frame_type"})
	}
}

func (h *Handler) isCurrentTunnelConnection(tc *tunnelConn) bool {
	if tc == nil {
		return false
	}
	h.mu.RLock()
	current, ok := h.tunnelConns[tc.deviceID]
	h.mu.RUnlock()
	return ok && current == tc
}

func (h *Handler) startRouteBusSubscription(tc *tunnelConn, routeID string) error {
	routeID = strings.TrimSpace(routeID)
	if routeID == "" {
		return nil
	}

	h.mu.RLock()
	if tc.routeBusSubs != nil {
		if _, exists := tc.routeBusSubs[routeID]; exists {
			h.mu.RUnlock()
			return nil
		}
	}
	h.mu.RUnlock()

	reqCh := make(chan TunnelRequestMessage, 16)
	subCtx, subCancel := context.WithCancel(tc.ctx)
	unsub, err := h.bus.SubscribeTunnelRequests(subCtx, routeID, reqCh)
	if err != nil {
		subCancel()
		return err
	}

	rs := &routeBusSub{cancel: subCancel, unsub: unsub}

	h.mu.Lock()
	current, ok := h.tunnelConns[tc.deviceID]
	if !ok || current != tc || !tc.activatedRoutes[routeID] {
		h.mu.Unlock()
		rs.stop()
		return nil
	}
	if tc.routeBusSubs == nil {
		tc.routeBusSubs = make(map[string]*routeBusSub)
	}
	if _, exists := tc.routeBusSubs[routeID]; exists {
		h.mu.Unlock()
		rs.stop()
		return nil
	}
	tc.routeBusSubs[routeID] = rs
	h.mu.Unlock()

	started := h.goAgentWork(func(lifecycleCtx context.Context) {
		defer func() {
			rs.stop()
			// Remove our entry (only if it's still ours) so re-subscribe
			// is possible, then restart if the route is still activated.
			h.mu.Lock()
			if tc.routeBusSubs[routeID] == rs {
				delete(tc.routeBusSubs, routeID)
			}
			cur, isCurrent := h.tunnelConns[tc.deviceID]
			stillActive := isCurrent && cur == tc && tc.activatedRoutes[routeID]
			h.mu.Unlock()

			select {
			case <-h.done:
				return
			default:
			}
			select {
			case <-tc.ctx.Done():
				return
			default:
			}
			if stillActive {
				if err := h.startRouteBusSubscription(tc, routeID); err != nil {
					slog.Warn("route bus re-subscribe failed", "route", routeID, "err", err)
				}
			}
		}()
		for {
			select {
			case <-lifecycleCtx.Done():
				return
			case <-h.done:
				return
			case <-subCtx.Done():
				return
			case req, ok := <-reqCh:
				if !ok {
					return
				}
				if strings.TrimSpace(req.RequestID) == "" || strings.TrimSpace(req.RouteID) != routeID {
					continue
				}
				h.handleBusTunnelRequest(tc, req)
			}
		}
	})
	if !started {
		h.mu.Lock()
		if tc.routeBusSubs[routeID] == rs {
			delete(tc.routeBusSubs, routeID)
		}
		h.mu.Unlock()
		rs.stop()
		return context.Canceled
	}

	return nil
}

func (h *Handler) stopRouteBusSubscription(tc *tunnelConn, routeID string) {
	routeID = strings.TrimSpace(routeID)
	if routeID == "" {
		return
	}

	h.mu.Lock()
	rs := tc.routeBusSubs[routeID]
	delete(tc.routeBusSubs, routeID)
	h.mu.Unlock()

	rs.stop()
}

func (h *Handler) stopAllRouteBusSubscriptions(tc *tunnelConn) {
	if tc == nil {
		return
	}

	h.mu.Lock()
	subs := make([]*routeBusSub, 0, len(tc.routeBusSubs))
	for routeID, rs := range tc.routeBusSubs {
		delete(tc.routeBusSubs, routeID)
		subs = append(subs, rs)
	}
	h.mu.Unlock()

	for _, rs := range subs {
		rs.stop()
	}
}

func (h *Handler) handleBusTunnelRequest(tc *tunnelConn, req TunnelRequestMessage) {
	requestID := strings.TrimSpace(req.RequestID)
	routeID := strings.TrimSpace(req.RouteID)
	requestToken := strings.TrimSpace(req.ActivationToken)
	if requestID == "" || routeID == "" || requestToken == "" {
		return
	}
	unlockGeneration := h.lockRouteGeneration(routeID)
	defer unlockGeneration()
	receivedAt := req.ReceivedAt
	if receivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	}
	requestTTL := time.Duration(req.DeadlineMS) * time.Millisecond
	if requestTTL <= 0 || requestTTL > inflightRequestMaxAge {
		requestTTL = inflightRequestMaxAge
	}
	expiresAt := receivedAt.Add(requestTTL)
	if !expiresAt.After(time.Now().UTC()) {
		return
	}
	requestBaseCtx := tc.ctx
	if requestBaseCtx == nil {
		requestBaseCtx = context.Background()
	}
	requestCtx, requestCancel := context.WithDeadline(requestBaseCtx, expiresAt)
	defer requestCancel()
	h.mu.RLock()
	current, active := h.tunnelConns[tc.deviceID]
	expectedToken := tc.routeActivationTokenLocked(routeID)
	isActive := active && current == tc && tc.activatedRoutes[routeID]
	h.mu.RUnlock()
	if !isActive || expectedToken == "" {
		return
	}

	// Atomically revalidate the route status, binding, and lease generation.
	// A split GET/PTTL check can combine a predecessor lease body with a
	// successor TTL and let a stale subscription write to the device.
	activeDeviceID, routable, activationErr := h.store.GetRoutableRouteActivation(requestCtx, routeID, expectedToken)
	if activationErr != nil || !routable || activeDeviceID != tc.deviceID {
		return
	}
	if requestToken != expectedToken {
		// This subscription is the current lease owner, so it is the only one
		// allowed to reject an ingress request carrying a stale generation proof.
		// Superseded subscribers fail the lease check above and stay silent.
		_ = h.bus.PublishTunnelResponse(tc.ctx, requestID, TunnelResponseMessage{
			RequestID: requestID,
			RouteID:   routeID,
			Status:    fiber.StatusServiceUnavailable,
		})
		return
	}

	h.mu.Lock()
	current, ok := h.tunnelConns[tc.deviceID]
	if !ok || current != tc || !tc.activatedRoutes[routeID] || tc.routeActivationTokenLocked(routeID) != expectedToken {
		h.mu.Unlock()
		return
	}
	if expiry, completed := h.completedTunnelRequests[requestID]; completed {
		if expiry.After(time.Now().UTC()) {
			h.mu.Unlock()
			return
		}
		delete(h.completedTunnelRequests, requestID)
	}
	if len(h.inflightRequests) >= maxInflightRequests || len(h.completedTunnelRequests)+len(h.inflightRequests) >= maxCompletedTunnelRequests {
		h.mu.Unlock()
		_ = h.bus.PublishTunnelResponse(tc.ctx, requestID, TunnelResponseMessage{
			RequestID: requestID,
			RouteID:   routeID,
			Status:    fiber.StatusServiceUnavailable,
		})
		return
	}
	if _, exists := h.inflightRequests[requestID]; exists {
		h.mu.Unlock()
		return
	}
	h.inflightRequests[requestID] = &inflightRequest{
		requestID:            requestID,
		routeID:              routeID,
		deviceID:             tc.deviceID,
		publishResponseToBus: true,
		createdAt:            time.Now().UTC(),
		expiresAt:            expiresAt,
	}
	h.mu.Unlock()

	requestFrame := map[string]any{
		"type":              "tunnel.request",
		"request_id":        requestID,
		"route_id":          routeID,
		"method":            req.Method,
		"scheme":            req.Scheme,
		"host":              req.Host,
		"external_url":      req.ExternalURL,
		"raw_target":        req.RawTarget,
		"raw_target_base64": req.RawTargetBase64,
		"path":              req.Path,
		"query":             req.Query,
		"headers":           req.Headers,
		"body_base64":       req.BodyBase64,
		"received_at":       receivedAt.Format(time.RFC3339),
		"deadline_ms":       req.DeadlineMS,
		"activation_token":  expectedToken,
	}

	writeFn := h.tunnelWriteFn
	if writeFn == nil {
		writeFn = func(ctx context.Context, conn *tunnelConn, payload map[string]any) error {
			return conn.writeJSONWhileSendLockedContext(ctx, payload)
		}
	}
	writeAttempted := false
	retireBeforeWrite := func(publishUnavailable bool) {
		h.mu.Lock()
		if inflight := h.inflightRequests[requestID]; inflight != nil {
			h.completeInflightRequestLocked(requestID, inflight)
		}
		h.mu.Unlock()
		if publishUnavailable {
			_ = h.bus.PublishTunnelResponse(requestCtx, requestID, TunnelResponseMessage{
				RequestID: requestID,
				RouteID:   routeID,
				Status:    fiber.StatusServiceUnavailable,
			})
		}
	}
	writeErr := tc.withSendLockContext(requestCtx, func() error {
		// The socket lock is held before this just-in-time renewal/proof and
		// remains held through the bytes. No other-route write delay can create
		// an unverified gap in which the lease expires or a remote node claims a
		// successor generation.
		proofCtx, proofCancel := context.WithTimeout(requestCtx, routeLeaseRenewCallTimeout)
		defer proofCancel()
		_, renewed, renewErr := h.store.RenewRouteActivationLease(proofCtx, routeID, h.nodeID, expectedToken, routeLeaseTTL)
		if renewErr != nil || !renewed {
			retireBeforeWrite(true)
			return nil
		}
		activeDeviceID, routable, proofErr := h.store.GetRoutableRouteActivation(proofCtx, routeID, expectedToken)
		if proofErr != nil || !routable || activeDeviceID != tc.deviceID {
			retireBeforeWrite(true)
			return nil
		}
		h.mu.RLock()
		current, stillCurrent := h.tunnelConns[tc.deviceID]
		localGenerationCurrent := stillCurrent && current == tc && tc.activatedRoutes[routeID] && tc.routeActivationTokenLocked(routeID) == expectedToken
		h.mu.RUnlock()
		if !localGenerationCurrent {
			retireBeforeWrite(true)
			return nil
		}
		// A backend may report a late success after cancellation. The final
		// wall-clock check remains the device-action launch boundary.
		if requestCtx.Err() != nil || !expiresAt.After(time.Now().UTC()) {
			retireBeforeWrite(false)
			return nil
		}
		writeAttempted = true
		return writeFn(requestCtx, tc, requestFrame)
	})
	if writeErr != nil && writeAttempted {
		// WebSocket writes can report an error after partial or complete delivery.
		// Keep the inflight/dedup guard and wait for either a late authenticated
		// response or the original deadline; an immediate 503 would invite a
		// duplicate replay of an action the device may already be executing.
		slog.Warn("tunnel request write outcome ambiguous", "request", requestID, "route", routeID, "err", writeErr)
	} else if writeErr != nil {
		retireBeforeWrite(false)
	}
}

func (h *Handler) handleTunnelActivate(ctx context.Context, tc *tunnelConn, frame map[string]any) {
	requestID := firstStringMap(frame, "request_id")
	if requestID == "" {
		requestID = "act_" + uuid.New().String()[:8]
	}

	routesRaw, ok := frame["routes"].([]any)
	if !ok || len(routesRaw) == 0 {
		_ = tc.writeJSON(map[string]any{"type": "tunnel.activate.result", "request_id": requestID, "results": []any{}})
		return
	}

	now := time.Now().UTC().Format(time.RFC3339)
	results := make([]map[string]any, 0, len(routesRaw))

	for _, rawRoute := range routesRaw {
		routeID := ""
		switch value := rawRoute.(type) {
		case string:
			routeID = strings.TrimSpace(value)
		case map[string]any:
			routeID = firstStringMap(value, "route_id")
		}
		if routeID == "" {
			continue
		}
		unlockGeneration := h.lockRouteGeneration(routeID)

		activation := "clean"
		var supersededTunnel *tunnelConn
		result := map[string]any{}

		route, found, err := h.getIntegrationRoute(ctx, routeID)
		switch {
		case err != nil:
			result = map[string]any{
				"route_id": routeID,
				"status":   "rejected",
				"error": map[string]string{
					"code":    "internal_error",
					"message": "Failed to load route state",
				},
			}
		case !found || route == nil:
			result = map[string]any{
				"route_id": routeID,
				"status":   "rejected",
				"error": map[string]string{
					"code":    "route_not_found",
					"message": "Route not found",
				},
			}
		case route.OwnerUID != tc.ownerUID:
			result = map[string]any{
				"route_id": routeID,
				"status":   "rejected",
				"error": map[string]string{
					"code":    "route_not_owned",
					"message": "Route not owned by authenticated user",
				},
			}
		case route.DeviceID != tc.deviceID:
			result = map[string]any{
				"route_id": routeID,
				"status":   "rejected",
				"error": map[string]string{
					"code":    "device_mismatch",
					"message": "Route is bound to a different device",
				},
			}
		case route.Status == "revoked":
			result = map[string]any{
				"route_id": routeID,
				"status":   "rejected",
				"error": map[string]string{
					"code":    "token_revoked",
					"message": "Route has been revoked",
				},
			}
		default:
			activationToken := newRouteActivationToken(tc.connID)
			lease, existingDeviceID, claimed, err := h.store.ClaimRouteActivation(
				ctx, routeID, h.nodeID, tc.deviceID, activationToken, routeLeaseTTL,
			)
			if err != nil {
				result = map[string]any{
					"route_id": routeID,
					"status":   "rejected",
					"error": map[string]string{
						"code":    "internal_error",
						"message": "Failed to claim route lease",
					},
				}
				break
			}
			if !claimed {
				result = map[string]any{
					"route_id": routeID,
					"status":   "rejected",
					"error": map[string]string{
						"code":    "route_claimed_elsewhere",
						"message": fmt.Sprintf("Route is currently claimed by node %s", lease.NodeID),
					},
				}
				break
			}

			if existingDeviceID != "" && existingDeviceID != tc.deviceID {
				activation = "superseded"
				// Look up the old tunnel connection but do NOT tear it down yet.
				// We only remove the old subscription after the new activation
				// has fully succeeded.
				h.mu.RLock()
				if old, hasOld := h.tunnelConns[existingDeviceID]; hasOld {
					supersededTunnel = old
				}
				h.mu.RUnlock()
			}
			h.mu.Lock()
			tc.activatedRoutes[routeID] = true
			if tc.routeActivationTokens == nil {
				tc.routeActivationTokens = make(map[string]string)
			}
			tc.routeActivationTokens[routeID] = activationToken
			h.mu.Unlock()
			if err := h.startRouteBusSubscription(tc, routeID); err != nil {
				// Always release the lease and clear the active route on
				// rollback. We cannot safely restore the previous device
				// because this node now owns the lease — the old device's
				// node would be unable to renew it, stranding the route.
				h.clearTunnelRouteGeneration(tc, routeID, activationToken)
				h.scheduleTunnelRouteGenerationCleanup(tc, routeID, activationToken, "provisioned", now)
				supersededTunnel = nil
				result = map[string]any{
					"route_id": routeID,
					"status":   "rejected",
					"error": map[string]string{
						"code":    "internal_error",
						"message": "Failed to subscribe route bus",
					},
				}
				break
			}
			statusUpdated, statusErr := h.store.SetRouteActivationStatus(
				ctx, routeID, h.nodeID, tc.deviceID, activationToken, "active", now,
			)
			if statusErr != nil || !statusUpdated {
				// Always release the lease and clear the active route.
				// We cannot safely restore the previous device because
				// this node now owns the lease — the old device's node
				// would be unable to renew it, stranding the route.
				// A lost SetStatus reply may mean the distributed activation is
				// already active. Remove the local consumer first so the rejected
				// activation fails closed while exact-token cleanup retries.
				h.clearTunnelRouteGeneration(tc, routeID, activationToken)
				h.scheduleTunnelRouteGenerationCleanup(tc, routeID, activationToken, "provisioned", now)
				supersededTunnel = nil
				result = map[string]any{
					"route_id": routeID,
					"status":   "rejected",
					"error": map[string]string{
						"code":    "internal_error",
						"message": "Failed to persist route activation",
					},
				}
				break
			}
			// Activation fully succeeded — now tear down the old tunnel's
			// route subscription so the switchover is atomic.
			if supersededTunnel != nil {
				h.mu.Lock()
				delete(supersededTunnel.activatedRoutes, routeID)
				delete(supersededTunnel.routeActivationTokens, routeID)
				h.mu.Unlock()
			}
			result = map[string]any{
				"route_id":   routeID,
				"status":     "active",
				"activation": activation,
			}
		}

		if supersededTunnel != nil {
			h.stopRouteBusSubscription(supersededTunnel, routeID)
			_ = supersededTunnel.writeJSON(map[string]any{
				"type":     "tunnel.route_deactivated",
				"route_id": routeID,
				"reason":   "superseded",
				"at":       now,
			})
		}
		unlockGeneration()
		results = append(results, result)
	}

	_ = tc.writeJSON(map[string]any{
		"type":       "tunnel.activate.result",
		"request_id": requestID,
		"results":    results,
	})
}

func (h *Handler) handleTunnelDeactivate(ctx context.Context, tc *tunnelConn, frame map[string]any) {
	requestID := firstStringMap(frame, "request_id")
	if requestID == "" {
		requestID = "deact_" + uuid.New().String()[:8]
	}

	routesRaw, ok := frame["routes"].([]any)
	if !ok || len(routesRaw) == 0 {
		_ = tc.writeJSON(map[string]any{"type": "tunnel.deactivate.result", "request_id": requestID, "results": []any{}})
		return
	}

	now := time.Now().UTC().Format(time.RFC3339)
	results := make([]map[string]any, 0, len(routesRaw))
	for _, rawRoute := range routesRaw {
		routeID := ""
		switch value := rawRoute.(type) {
		case string:
			routeID = strings.TrimSpace(value)
		case map[string]any:
			routeID = firstStringMap(value, "route_id")
		}
		if routeID == "" {
			continue
		}
		unlockGeneration := h.lockRouteGeneration(routeID)
		h.mu.RLock()
		activationToken := tc.routeActivationTokenLocked(routeID)
		h.mu.RUnlock()

		deactivated, err := h.store.DeactivateRouteActivation(
			ctx, routeID, h.nodeID, tc.deviceID, activationToken, "inactive", now,
		)
		if err != nil {
			results = append(results, map[string]any{
				"route_id": routeID,
				"status":   "rejected",
				"error": map[string]string{
					"code":    "internal_error",
					"message": "Failed to deactivate route",
				},
			})
			unlockGeneration()
			continue
		}
		if deactivated {
			h.mu.Lock()
			if tc.routeActivationTokenLocked(routeID) == activationToken {
				delete(tc.activatedRoutes, routeID)
				delete(tc.routeActivationTokens, routeID)
			}
			h.mu.Unlock()
			h.stopRouteBusSubscription(tc, routeID)
			results = append(results, map[string]any{"route_id": routeID, "status": "inactive"})
			unlockGeneration()
			continue
		}
		results = append(results, map[string]any{
			"route_id": routeID,
			"status":   "rejected",
			"error": map[string]string{
				"code":    "route_not_found",
				"message": "Route not active on this tunnel",
			},
		})
		unlockGeneration()
	}

	_ = tc.writeJSON(map[string]any{
		"type":       "tunnel.deactivate.result",
		"request_id": requestID,
		"results":    results,
	})
}

func (h *Handler) handleTunnelResponse(ctx context.Context, tc *tunnelConn, frame map[string]any) {
	requestID := firstStringMap(frame, "request_id")
	if requestID == "" {
		return
	}

	status := 200
	switch rawStatus := frame["status"].(type) {
	case float64:
		status = int(rawStatus)
	case int:
		status = rawStatus
	case int32:
		status = int(rawStatus)
	case int64:
		status = int(rawStatus)
	}

	headers := make([][]string, 0)
	if rawHeaders, ok := frame["headers"].([]any); ok {
		for _, rawHeader := range rawHeaders {
			pair, ok := rawHeader.([]any)
			if !ok || len(pair) != 2 {
				continue
			}
			key, _ := pair[0].(string)
			value, _ := pair[1].(string)
			if strings.TrimSpace(key) == "" {
				continue
			}
			headers = append(headers, []string{key, value})
		}
	}

	resp := &tunnelResponse{
		Status:     status,
		Headers:    headers,
		BodyBase64: firstStringMap(frame, "body_base64"),
	}

	h.mu.Lock()
	if current, ok := h.tunnelConns[tc.deviceID]; !ok || current != tc {
		h.mu.Unlock()
		return
	}
	inflight, found := h.inflightRequests[requestID]
	if found {
		if inflight.deviceID != tc.deviceID {
			h.mu.Unlock()
			slog.Warn("response ownership mismatch", "request", requestID, "expected_device", inflight.deviceID, "got_device", tc.deviceID)
			_ = tc.writeJSON(map[string]any{
				"type":       "tunnel.error",
				"error":      "response_ownership_mismatch",
				"request_id": requestID,
				"message":    "You do not own this inflight request",
			})
			return
		}
		if !inflight.publishResponseToBus {
			h.completeInflightRequestLocked(requestID, inflight)
		}
	}
	h.mu.Unlock()

	if !found || inflight == nil {
		return
	}

	if inflight.publishResponseToBus {
		// Delivery belongs to this admitted request, not to the socket
		// generation's lifetime. Reconnect drains frameGate, while this detached
		// publish remains bounded by the original ingress deadline.
		publishCtx := context.Background()
		publishCancel := func() {}
		if !inflight.expiresAt.IsZero() {
			publishCtx, publishCancel = context.WithDeadline(context.Background(), inflight.expiresAt)
		}
		publishErr := h.bus.PublishTunnelResponse(publishCtx, requestID, TunnelResponseMessage{
			RequestID:  requestID,
			RouteID:    inflight.routeID,
			Status:     resp.Status,
			Headers:    resp.Headers,
			BodyBase64: resp.BodyBase64,
		})
		publishCancel()
		if publishErr != nil {
			slog.Warn("bus publish response failed", "request", requestID, "route", inflight.routeID, "err", publishErr)
		}
		h.mu.Lock()
		if current := h.inflightRequests[requestID]; current == inflight {
			h.completeInflightRequestLocked(requestID, inflight)
		}
		h.mu.Unlock()
		return
	}

	if inflight.responseCh != nil {
		select {
		case inflight.responseCh <- resp:
		default:
		}
	}
}

func (h *Handler) deactivateAllTunnelRoutes(ctx context.Context, tc *tunnelConn, reason string) {
	// Connection teardown must not inherit a canceled socket/frame context.
	// Exact-token cleanup is detached, bounded, and joined by Handler.Close.
	h.deactivateAllTunnelRoutesWithRetryLimits(context.Background(), tc, reason, routeCleanupCallTimeout, routeCleanupRetryBudget, routeCleanupConcurrency, true)
}

func (h *Handler) deactivateRouteGenerationWithRetry(
	ctx context.Context,
	routeID, deviceID, token, status, updatedAt string,
	callTimeout, retryBudget time.Duration,
) (deactivated, settled bool, retErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if callTimeout <= 0 {
		callTimeout = routeCleanupCallTimeout
	}
	if retryBudget <= 0 {
		retryBudget = callTimeout
	}
	retryCtx, retryCancel := context.WithTimeout(ctx, retryBudget)
	defer retryCancel()
	backoff := 25 * time.Millisecond
	for {
		callCtx, callCancel := context.WithTimeout(retryCtx, callTimeout)
		deactivated, err := h.store.DeactivateRouteActivation(
			callCtx, routeID, h.nodeID, deviceID, token, status, updatedAt,
		)
		callCancel()
		if err == nil {
			// false is also a settled exact outcome: this token no longer owns
			// the binding, so forgetting the stale local reference is safe.
			return deactivated, true, nil
		}
		retErr = err
		select {
		case <-retryCtx.Done():
			return false, false, retErr
		case <-time.After(backoff):
		}
		if backoff < 400*time.Millisecond {
			backoff *= 2
		}
	}
}

func (h *Handler) clearTunnelRouteGeneration(tc *tunnelConn, routeID, token string) {
	if tc == nil {
		return
	}
	h.mu.Lock()
	if !tc.activatedRoutes[routeID] || tc.routeActivationTokenLocked(routeID) != token {
		h.mu.Unlock()
		return
	}
	delete(tc.activatedRoutes, routeID)
	delete(tc.routeActivationTokens, routeID)
	rs := tc.routeBusSubs[routeID]
	delete(tc.routeBusSubs, routeID)
	h.mu.Unlock()
	rs.stop()
}

func (h *Handler) scheduleTunnelRouteGenerationCleanup(tc *tunnelConn, routeID, token, status, updatedAt string) {
	work := func(context.Context) {
		_, settled, err := h.deactivateRouteGenerationWithRetry(
			context.Background(), routeID, tc.deviceID, token, status, updatedAt,
			routeCleanupCallTimeout, routeCleanupRetryBudget,
		)
		if err != nil {
			slog.Warn("detached route generation cleanup failed", "route", routeID, "device", tc.deviceID, "err", err)
		}
		if settled {
			h.clearTunnelRouteGeneration(tc, routeID, token)
		}
	}
	if !h.goAgentWork(work) {
		// The caller is an already-admitted tunnel callback. During shutdown,
		// run the bounded exact cleanup before that existing token is released.
		work(context.Background())
	}
}

func (h *Handler) deactivateAllTunnelRoutesWithLimits(
	ctx context.Context,
	tc *tunnelConn,
	reason string,
	callTimeout time.Duration,
	concurrency int,
) {
	h.deactivateAllTunnelRoutesWithRetryLimits(ctx, tc, reason, callTimeout, callTimeout, concurrency, false)
}

func (h *Handler) deactivateAllTunnelRoutesWithRetryLimits(
	ctx context.Context,
	tc *tunnelConn,
	reason string,
	callTimeout time.Duration,
	retryBudget time.Duration,
	concurrency int,
	scheduleRetry bool,
) {
	if tc == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	now := time.Now().UTC().Format(time.RFC3339)

	h.mu.RLock()
	routes := make([]routeActivationRef, 0, len(tc.activatedRoutes))
	for routeID := range tc.activatedRoutes {
		routes = append(routes, routeActivationRef{routeID: routeID, token: tc.routeActivationTokenLocked(routeID)})
	}
	h.mu.RUnlock()

	if len(routes) == 0 {
		if reason != "" {
			slog.Info("deactivated routes", "count", 0, "device", tc.deviceID, "reason", reason)
		}
		return
	}
	if callTimeout <= 0 {
		callTimeout = routeCleanupCallTimeout
	}
	if concurrency <= 0 {
		concurrency = 1
	}
	if concurrency > len(routes) {
		concurrency = len(routes)
	}

	jobs := make(chan routeActivationRef)
	results := make(chan bool, len(routes))
	var workers sync.WaitGroup
	workers.Add(concurrency)
	for i := 0; i < concurrency; i++ {
		go func() {
			defer workers.Done()
			for route := range jobs {
				unlockGeneration := h.lockRouteGeneration(route.routeID)
				h.mu.RLock()
				if !tc.activatedRoutes[route.routeID] || tc.routeActivationTokenLocked(route.routeID) != route.token {
					h.mu.RUnlock()
					unlockGeneration()
					results <- false
					continue
				}
				h.mu.RUnlock()
				deactivated, settled, err := h.deactivateRouteGenerationWithRetry(
					ctx, route.routeID, tc.deviceID, route.token, "provisioned", now, callTimeout, retryBudget,
				)
				if err != nil {
					slog.Warn("failed to deactivate route generation", "route", route.routeID, "err", err)
				}
				if settled {
					h.clearTunnelRouteGeneration(tc, route.routeID, route.token)
				} else if scheduleRetry {
					h.scheduleTunnelRouteGenerationCleanup(tc, route.routeID, route.token, "provisioned", now)
				}
				unlockGeneration()
				results <- deactivated && settled
			}
		}()
	}
	for _, route := range routes {
		jobs <- route
	}
	close(jobs)
	workers.Wait()
	close(results)

	deactivated := 0
	for ok := range results {
		if ok {
			deactivated++
		}
	}

	if reason != "" {
		slog.Info("deactivated routes", "count", deactivated, "device", tc.deviceID, "reason", reason)
	}
}

func coerceHeaderPairs(raw any) [][]string {
	if raw == nil {
		return nil
	}
	switch typed := raw.(type) {
	case [][]string:
		out := make([][]string, 0, len(typed))
		for _, pair := range typed {
			if len(pair) != 2 {
				continue
			}
			if strings.TrimSpace(pair[0]) == "" {
				continue
			}
			out = append(out, []string{pair[0], pair[1]})
		}
		return out
	case []any:
		out := make([][]string, 0, len(typed))
		for _, item := range typed {
			switch pair := item.(type) {
			case []any:
				if len(pair) != 2 {
					continue
				}
				key, _ := pair[0].(string)
				value, _ := pair[1].(string)
				if strings.TrimSpace(key) == "" {
					continue
				}
				out = append(out, []string{key, value})
			case []string:
				if len(pair) != 2 {
					continue
				}
				if strings.TrimSpace(pair[0]) == "" {
					continue
				}
				out = append(out, []string{pair[0], pair[1]})
			}
		}
		return out
	default:
		return nil
	}
}

func intFromAny(raw any, fallback int) int {
	switch value := raw.(type) {
	case int:
		return value
	case int32:
		return int(value)
	case int64:
		return int(value)
	case float64:
		return int(value)
	case float32:
		return int(value)
	case string:
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			return fallback
		}
		parsed, err := strconv.Atoi(trimmed)
		if err != nil {
			return fallback
		}
		return parsed
	default:
		return fallback
	}
}

func (h *Handler) sendTunnelRequest(ctx context.Context, routeID, activationToken string, requestFrame map[string]any) (*inflightRequest, error) {
	requestID := firstStringMap(requestFrame, "request_id")
	if requestID == "" {
		requestID = "req_" + uuid.New().String()[:12]
		requestFrame["request_id"] = requestID
	}

	activationToken = strings.TrimSpace(activationToken)
	deviceID, active, err := h.store.GetRoutableRouteActivation(ctx, routeID, activationToken)
	if err != nil {
		return nil, fmt.Errorf("active_route_lookup_failed: %w", err)
	}
	if !active {
		return nil, fmt.Errorf("tunnel_not_connected")
	}

	deadlineMS := intFromAny(requestFrame["deadline_ms"], 0)
	waitTimeout := inflightRequestMaxAge
	if deadlineMS > 0 {
		waitTimeout = time.Duration(deadlineMS) * time.Millisecond
	}
	if waitTimeout <= 0 {
		waitTimeout = inflightRequestMaxAge
	}

	waiter := &inflightRequest{
		requestID:  requestID,
		routeID:    routeID,
		deviceID:   deviceID,
		responseCh: make(chan *tunnelResponse, 1),
		createdAt:  time.Now().UTC(),
	}

	respCh := make(chan TunnelResponseMessage, 1)
	subCtx, cancel := context.WithTimeout(ctx, waitTimeout)
	unsub, subErr := h.bus.SubscribeTunnelResponses(subCtx, requestID, respCh)
	if subErr != nil {
		cancel()
		return nil, fmt.Errorf("cross_node_subscribe_failed: %w", subErr)
	}
	go func() {
		defer cancel()
		defer unsub()
		select {
		case resp, ok := <-respCh:
			if !ok {
				return
			}
			tr := &tunnelResponse{
				Status:     resp.Status,
				Headers:    resp.Headers,
				BodyBase64: resp.BodyBase64,
			}
			select {
			case waiter.responseCh <- tr:
			default:
			}
		case <-subCtx.Done():
		}
	}()

	busReceivedAt := time.Now().UTC()
	busDeadline := waitTimeout
	if ctxDeadline, ok := ctx.Deadline(); ok {
		remaining := ctxDeadline.Sub(busReceivedAt)
		if remaining < time.Millisecond {
			cancel()
			unsub()
			return nil, context.DeadlineExceeded
		}
		if remaining < busDeadline {
			busDeadline = remaining
		}
	}
	// Millisecond flooring is deliberate: ReceivedAt+DeadlineMS must never
	// extend beyond the caller's absolute deadline. A zero value would mean
	// "use the maximum" to older receivers, so reject sub-millisecond budgets
	// above instead of publishing an accidentally long-lived request.
	busDeadlineMS := int(busDeadline / time.Millisecond)
	if busDeadlineMS <= 0 {
		cancel()
		unsub()
		return nil, context.DeadlineExceeded
	}
	busReq := TunnelRequestMessage{
		RequestID:       requestID,
		RouteID:         routeID,
		ActivationToken: activationToken,
		Method:          asString(requestFrame["method"]),
		Scheme:          asString(requestFrame["scheme"]),
		Host:            asString(requestFrame["host"]),
		ExternalURL:     asString(requestFrame["external_url"]),
		RawTarget:       asString(requestFrame["raw_target"]),
		RawTargetBase64: asString(requestFrame["raw_target_base64"]),
		Path:            asString(requestFrame["path"]),
		Query:           asString(requestFrame["query"]),
		Headers:         coerceHeaderPairs(requestFrame["headers"]),
		BodyBase64:      asString(requestFrame["body_base64"]),
		DeadlineMS:      busDeadlineMS,
		ReceivedAt:      busReceivedAt,
	}

	publishTimeout := tunnelBusPublishTimeout
	if waitTimeout > 0 && waitTimeout < publishTimeout {
		publishTimeout = waitTimeout
	}
	if publishTimeout <= 0 {
		publishTimeout = tunnelBusPublishTimeout
	}
	// Subscription setup can block long enough for a route handoff. Re-prove
	// the same generation atomically immediately before publish; an old active
	// route snapshot must never be combined with a successor lease/binding.
	currentDeviceID, stillRoutable, routeErr := h.store.GetRoutableRouteActivation(ctx, routeID, activationToken)
	if routeErr != nil || !stillRoutable || currentDeviceID != deviceID {
		cancel()
		unsub()
		if routeErr != nil {
			return nil, fmt.Errorf("route_activation_recheck_failed: %w", routeErr)
		}
		return nil, fmt.Errorf("route_activation_changed")
	}
	publishCtx, publishCancel := context.WithTimeout(ctx, publishTimeout)
	defer publishCancel()
	if err := h.bus.PublishTunnelRequest(publishCtx, routeID, busReq); err != nil {
		if errors.Is(err, ErrMessageBusPartialDelivery) {
			// A subscriber may already be processing this exact request. Keep the
			// response subscription alive and let the original absolute deadline
			// decide the HTTP outcome; replaying or returning early could duplicate
			// a device-side action.
			return waiter, nil
		}
		cancel()
		unsub()
		if errors.Is(err, ErrMessageBusNoSubscribers) || errors.Is(err, ErrMessageBusBackpressure) {
			return nil, fmt.Errorf("tunnel_dispatch_unavailable: %w", err)
		}
		return nil, fmt.Errorf("cross_node_publish_failed: %w", err)
	}

	return waiter, nil
}

func (h *Handler) startTunnelLeaseHeartbeat(lifecycleCtx context.Context, tc *tunnelConn, stop <-chan struct{}) {
	every := h.tunnelLeaseRenewEvery
	if every <= 0 {
		every = routeLeaseRenewEvery
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()

	for {
		select {
		case <-lifecycleCtx.Done():
			return
		case <-tc.ctx.Done():
			return
		case <-h.done:
			return
		case <-stop:
			return
		case <-ticker.C:
			h.renewTunnelLeases(tc)
		}
	}
}

func (h *Handler) renewTunnelLeases(tc *tunnelConn) {
	h.renewTunnelLeasesWithLimits(tc, routeLeaseRenewCallTimeout, routeLeaseRenewConcurrency)
}

type routeLeaseRenewResult struct {
	routeID string
	token   string
	renewed bool
	err     error
}

type routeActivationRef struct {
	routeID string
	token   string
}

// renewTunnelLeasesWithLimits bounds each store call and renews independent
// routes concurrently. With the production limits, even 100 slow routes are
// attempted within four one-second batches, comfortably inside the five-second
// cadence and fifteen-second lease TTL.
func (h *Handler) renewTunnelLeasesWithLimits(tc *tunnelConn, callTimeout time.Duration, concurrency int) {
	if tc == nil {
		return
	}
	h.mu.RLock()
	current, ok := h.tunnelConns[tc.deviceID]
	if !ok || current != tc {
		h.mu.RUnlock()
		return
	}
	routes := make([]routeActivationRef, 0, len(tc.activatedRoutes))
	for routeID := range tc.activatedRoutes {
		routes = append(routes, routeActivationRef{routeID: routeID, token: tc.routeActivationTokenLocked(routeID)})
	}
	h.mu.RUnlock()

	if len(routes) == 0 {
		return
	}
	if callTimeout <= 0 {
		callTimeout = routeLeaseRenewCallTimeout
	}
	if concurrency <= 0 {
		concurrency = 1
	}
	if concurrency > len(routes) {
		concurrency = len(routes)
	}

	jobs := make(chan routeActivationRef)
	results := make(chan routeLeaseRenewResult, len(routes))
	var workers sync.WaitGroup
	workers.Add(concurrency)
	for i := 0; i < concurrency; i++ {
		go func() {
			defer workers.Done()
			for route := range jobs {
				callCtx, cancel := context.WithTimeout(tc.ctx, callTimeout)
				_, renewed, err := h.store.RenewRouteActivationLease(callCtx, route.routeID, h.nodeID, route.token, routeLeaseTTL)
				cancel()
				results <- routeLeaseRenewResult{routeID: route.routeID, token: route.token, renewed: renewed, err: err}
			}
		}()
	}
	for _, route := range routes {
		jobs <- route
	}
	close(jobs)
	workers.Wait()
	close(results)

	for result := range results {
		if result.err != nil {
			slog.Warn("lease renew failed", "route", result.routeID, "err", result.err)
			continue
		}
		if !result.renewed {
			h.handleLostTunnelLease(tc, result.routeID, result.token)
		}
	}
}

func (h *Handler) handleLostTunnelLease(tc *tunnelConn, routeID, expectedToken string) {
	unlockGeneration := h.lockRouteGeneration(routeID)
	defer unlockGeneration()
	now := time.Now().UTC().Format(time.RFC3339)

	h.mu.Lock()
	current, ok := h.tunnelConns[tc.deviceID]
	if !ok || current != tc {
		h.mu.Unlock()
		return
	}
	if !tc.activatedRoutes[routeID] || tc.routeActivationTokenLocked(routeID) != expectedToken {
		h.mu.Unlock()
		return
	}
	delete(tc.activatedRoutes, routeID)
	delete(tc.routeActivationTokens, routeID)
	rs := tc.routeBusSubs[routeID]
	delete(tc.routeBusSubs, routeID)
	h.mu.Unlock()
	rs.stop()

	if _, err := h.store.DeactivateRouteActivation(
		tc.ctx, routeID, h.nodeID, tc.deviceID, expectedToken, "inactive", now,
	); err != nil {
		slog.Warn("failed to persist lost-lease", "route", routeID, "err", err)
	}

	if tc.conn != nil {
		_ = tc.writeJSON(map[string]any{
			"type":     "tunnel.route_deactivated",
			"route_id": routeID,
			"reason":   "lease_lost",
			"at":       now,
		})
	}
}

func (h *Handler) setTunnelRouteStatus(ctx context.Context, routeID, expectedDeviceID, nextStatus, updatedAt string, strict bool) error {
	_, err := h.store.UpdateIntegrationRoute(ctx, routeID, func(route *integrationRoute) error {
		if route == nil {
			return ErrRouteNotFound
		}
		if expectedDeviceID != "" && route.DeviceID != expectedDeviceID {
			return errRouteStatusUpdateSkipped
		}
		if route.Status == "revoked" {
			return errRouteStatusUpdateSkipped
		}
		route.Status = nextStatus
		route.UpdatedAt = updatedAt
		return nil
	})
	if err == nil {
		return nil
	}
	if strict {
		return err
	}
	if errors.Is(err, ErrRouteNotFound) || errors.Is(err, errRouteStatusUpdateSkipped) {
		return nil
	}
	return err
}

func (h *Handler) startInflightSweeper() {
	h.goAgentWork(func(lifecycleCtx context.Context) {
		ticker := time.NewTicker(inflightSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-lifecycleCtx.Done():
				return
			case <-h.done:
				return
			case now := <-ticker.C:
				h.mu.Lock()
				pruned := h.pruneStaleInflightRequestsLocked(now.UTC())
				h.mu.Unlock()
				if pruned > 0 {
					slog.Info("pruned stale inflight", "count", pruned)
				}
			}
		}
	})
}

func (h *Handler) removeInflightRequestsForDeviceLocked(deviceID string) {
	for requestID, inflight := range h.inflightRequests {
		if inflight != nil && inflight.deviceID == deviceID {
			h.dropInflightRequestLocked(requestID, inflight)
		}
	}
}

func (h *Handler) pruneStaleInflightRequestsLocked(now time.Time) int {
	cutoff := now.Add(-inflightRequestMaxAge)
	pruned := 0
	for requestID, inflight := range h.inflightRequests {
		if inflight == nil {
			h.dropInflightRequestLocked(requestID, inflight)
			pruned++
			continue
		}
		if (!inflight.expiresAt.IsZero() && !inflight.expiresAt.After(now)) || inflight.createdAt.Before(cutoff) {
			h.dropInflightRequestLocked(requestID, inflight)
			pruned++
		}
	}
	for requestID, expiresAt := range h.completedTunnelRequests {
		if !expiresAt.After(now) {
			delete(h.completedTunnelRequests, requestID)
		}
	}
	for relayID, outcome := range h.completedAgentRelays {
		if outcome == nil || !outcome.expiresAt.After(now) {
			delete(h.completedAgentRelays, relayID)
		}
	}
	return pruned
}

func (h *Handler) completeInflightRequestLocked(requestID string, inflight *inflightRequest) {
	delete(h.inflightRequests, requestID)
	if inflight == nil || !inflight.publishResponseToBus || inflight.expiresAt.IsZero() || !inflight.expiresAt.After(time.Now().UTC()) {
		return
	}
	if len(h.completedTunnelRequests) < maxCompletedTunnelRequests {
		h.completedTunnelRequests[requestID] = inflight.expiresAt
	}
}

func (h *Handler) dropInflightRequestLocked(requestID string, inflight *inflightRequest) {
	h.completeInflightRequestLocked(requestID, inflight)
	if inflight == nil {
		return
	}
	select {
	case inflight.responseCh <- nil:
	default:
	}
}
