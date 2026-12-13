package gateway

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/auth"
	"oss-commands-gateway/internal/config"
)

type delayedTunnelResponseSubscriptionBus struct {
	MessageBus
	delay     time.Duration
	published chan<- TunnelRequestMessage
}

type reactivateImmediatelyBeforeAdminDeactivateStore struct {
	StateStore
	nodeID   string
	deviceID string
	token    string
	invoked  atomic.Bool
}

func (s *reactivateImmediatelyBeforeAdminDeactivateStore) AdminDeactivateRouteActivation(ctx context.Context, routeID, expectedOwnerToken string) (string, bool, error) {
	if s.invoked.CompareAndSwap(false, true) {
		if _, err := s.StateStore.SetRouteActivationStatus(
			ctx, routeID, s.nodeID, s.deviceID, s.token, "active", time.Now().UTC().Format(time.RFC3339Nano),
		); err != nil {
			return "", false, err
		}
	}
	return s.StateStore.AdminDeactivateRouteActivation(ctx, routeID, expectedOwnerToken)
}

func (b *delayedTunnelResponseSubscriptionBus) SubscribeTunnelResponses(ctx context.Context, requestID string, ch chan<- TunnelResponseMessage) (func(), error) {
	timer := time.NewTimer(b.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
	}
	return b.MessageBus.SubscribeTunnelResponses(ctx, requestID, ch)
}

func (b *delayedTunnelResponseSubscriptionBus) PublishTunnelRequest(ctx context.Context, routeID string, req TunnelRequestMessage) error {
	if b.published != nil {
		select {
		case b.published <- req:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return b.MessageBus.PublishTunnelRequest(ctx, routeID, req)
}

func TestIngressRelaysThroughActiveTunnel(t *testing.T) {
	h := NewHandler(&config.Config{
		FrontendURL:   "https://frontend.example",
		StateBackend:  config.StateBackendMemory,
		PublicBaseURL: "http://localhost:8080",
	})
	app := newGatewayIntegrationTestApp(h)

	ownerIdentityKey, _ := testEd25519Identity("owner1")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)
	createResp := mustDoJSON(t, app, "POST", "/gateway/v1/integrations/routes", map[string]any{
		"device_id":       "devowner1",
		"interface_type":  "slack_events",
		"token_auth_mode": "path",
	}, "owner1", "owner@example.com", fiber.StatusCreated)

	routeObj, ok := createResp["route"].(map[string]any)
	if !ok {
		t.Fatalf("expected route object in create response")
	}
	routeID, _ := routeObj["route_id"].(string)
	routeToken, _ := createResp["route_token"].(string)
	if routeID == "" || routeToken == "" {
		t.Fatalf("expected route_id and route_token in create response")
	}

	tcCtx, tcCancel := context.WithCancel(context.Background())
	defer tcCancel()
	tc := &tunnelConn{
		deviceID:        "devowner1",
		ownerUID:        "owner1",
		connID:          "lost-lease-conn",
		ctx:             tcCtx,
		cancel:          tcCancel,
		activatedRoutes: map[string]bool{routeID: true},
	}
	route, found, err := h.store.GetIntegrationRoute(context.Background(), routeID)
	if err != nil || !found || route == nil {
		t.Fatalf("expected route to exist, found=%v err=%v", found, err)
	}
	route.Status = "active"
	route.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := h.store.SaveIntegrationRoute(context.Background(), route); err != nil {
		t.Fatalf("save route failed: %v", err)
	}
	h.mu.Lock()
	h.tunnelConns[tc.deviceID] = tc
	h.mu.Unlock()
	if _, _, ok, err := h.store.ClaimRouteActivation(context.Background(), routeID, h.nodeID, tc.deviceID, tc.connID, routeLeaseTTL); err != nil || !ok {
		t.Fatalf("expected exact route activation claim to succeed, err=%v", err)
	}
	if err := h.startRouteBusSubscription(tc, routeID); err != nil {
		t.Fatalf("start route bus subscription failed: %v", err)
	}
	if updated, err := h.store.SetRouteActivationStatus(context.Background(), routeID, h.nodeID, tc.deviceID, tc.connID, "active", time.Now().UTC().Format(time.RFC3339Nano)); err != nil || !updated {
		t.Fatalf("persist active route after subscription: updated=%v err=%v", updated, err)
	}

	h.tunnelWriteFn = func(_ context.Context, conn *tunnelConn, frame map[string]any) error {
		requestID := firstStringMap(frame, "request_id")
		h.handleTunnelResponse(context.Background(), conn, map[string]any{
			"type":       "tunnel.response",
			"request_id": requestID,
			"status":     201,
			"headers": []any{
				[]any{"Content-Type", "text/plain"},
				[]any{"X-Relay", "ok"},
			},
			"body_base64": base64.StdEncoding.EncodeToString([]byte("relayed")),
		})
		return nil
	}

	req := httptest.NewRequest("POST", "/integrations/"+routeID+"/"+routeToken+"?source=test", strings.NewReader(`{"hello":"world"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("ingress request failed: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != fiber.StatusCreated {
		t.Fatalf("expected status 201, got %d body=%s", resp.StatusCode, string(body))
	}
	if string(body) != "relayed" {
		t.Fatalf("expected relayed body, got %q", string(body))
	}
	if resp.Header.Get("X-Relay") != "ok" {
		t.Fatalf("expected X-Relay header from tunnel response")
	}
}

func TestIngressDeadlineIncludesTunnelSetupTime(t *testing.T) {
	baseBus := NewInMemoryMessageBus()
	// Setup itself exceeds the route deadline. This must still be reported as
	// a gateway timeout (504), not as a generic tunnel-unavailable 503.
	bus := &delayedTunnelResponseSubscriptionBus{MessageBus: baseBus, delay: 600 * time.Millisecond}
	h := NewHandlerWithOptions(&config.Config{
		FrontendURL:   "https://frontend.example",
		StateBackend:  config.StateBackendMemory,
		PublicBaseURL: "http://localhost:8080",
	}, HandlerOptions{Bus: bus})
	defer h.Close()
	app := newGatewayIntegrationTestApp(h)

	ownerIdentityKey, _ := testEd25519Identity("deadline-owner")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/deadline-device/identity-key", identityPayload(ownerIdentityKey), "deadline-owner", "deadline@example.com", fiber.StatusNoContent)
	createResp := mustDoJSON(t, app, "POST", "/gateway/v1/integrations/routes", map[string]any{
		"device_id":       "deadline-device",
		"interface_type":  "slack_events",
		"token_auth_mode": "path",
	}, "deadline-owner", "deadline@example.com", fiber.StatusCreated)
	routeObj := createResp["route"].(map[string]any)
	routeID := routeObj["route_id"].(string)
	routeToken := createResp["route_token"].(string)
	route, found, err := h.store.GetIntegrationRoute(context.Background(), routeID)
	if err != nil || !found || route == nil {
		t.Fatalf("route lookup: found=%v err=%v", found, err)
	}
	route.DeadlineMs = 500
	if err := h.store.SaveIntegrationRoute(context.Background(), route); err != nil {
		t.Fatal(err)
	}

	tcCtx, tcCancel := context.WithCancel(context.Background())
	defer tcCancel()
	tc := &tunnelConn{
		deviceID:              "deadline-device",
		ownerUID:              "deadline-owner",
		connID:                "deadline-conn",
		ctx:                   tcCtx,
		cancel:                tcCancel,
		activatedRoutes:       map[string]bool{routeID: true},
		routeActivationTokens: map[string]string{routeID: "deadline-activation"},
		routeBusSubs:          make(map[string]*routeBusSub),
	}
	h.mu.Lock()
	h.tunnelConns[tc.deviceID] = tc
	h.mu.Unlock()
	if _, _, claimed, err := h.store.ClaimRouteActivation(context.Background(), routeID, h.nodeID, tc.deviceID, "deadline-activation", routeLeaseTTL); err != nil || !claimed {
		t.Fatalf("claim: claimed=%v err=%v", claimed, err)
	}
	if err := h.startRouteBusSubscription(tc, routeID); err != nil {
		t.Fatal(err)
	}
	if updated, err := h.store.SetRouteActivationStatus(context.Background(), routeID, h.nodeID, tc.deviceID, "deadline-activation", "active", time.Now().UTC().Format(time.RFC3339Nano)); err != nil || !updated {
		t.Fatalf("status: updated=%v err=%v", updated, err)
	}
	h.tunnelWriteFn = func(context.Context, *tunnelConn, map[string]any) error { return nil }

	started := time.Now()
	resp, err := app.Test(httptest.NewRequest("POST", "/integrations/"+routeID+"/"+routeToken, nil), fiber.TestConfig{Timeout: 2 * time.Second})
	elapsed := time.Since(started)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != fiber.StatusGatewayTimeout {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if elapsed > 750*time.Millisecond {
		t.Fatalf("setup time was added to response deadline: elapsed=%s", elapsed)
	}
}

func TestTunnelEnvelopeCannotRestartDeadlineAfterSubscriptionSetup(t *testing.T) {
	baseBus := NewInMemoryMessageBus()
	published := make(chan TunnelRequestMessage, 1)
	bus := &delayedTunnelResponseSubscriptionBus{
		MessageBus: baseBus,
		delay:      200 * time.Millisecond,
		published:  published,
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Bus: bus})
	defer h.Close()

	const (
		routeID  = "deadline-envelope-route"
		deviceID = "deadline-envelope-device"
		token    = "deadline-envelope-token"
	)
	ctx := context.Background()
	if err := h.store.SaveIntegrationRoute(ctx, &integrationRoute{
		RouteID: routeID, OwnerUID: "owner", DeviceID: deviceID, Status: "provisioned", Version: 1,
	}); err != nil {
		t.Fatal(err)
	}
	tcCtx, tcCancel := context.WithCancel(context.Background())
	defer tcCancel()
	tc := &tunnelConn{
		deviceID: deviceID, ownerUID: "owner", connID: "deadline-envelope-conn", ctx: tcCtx, cancel: tcCancel,
		activatedRoutes: map[string]bool{routeID: true}, routeActivationTokens: map[string]string{routeID: token},
		routeBusSubs: make(map[string]*routeBusSub),
	}
	h.mu.Lock()
	h.tunnelConns[deviceID] = tc
	h.mu.Unlock()
	if _, _, claimed, err := h.store.ClaimRouteActivation(ctx, routeID, h.nodeID, deviceID, token, routeLeaseTTL); err != nil || !claimed {
		t.Fatalf("claim: claimed=%v err=%v", claimed, err)
	}
	if err := h.startRouteBusSubscription(tc, routeID); err != nil {
		t.Fatal(err)
	}
	if updated, err := h.store.SetRouteActivationStatus(ctx, routeID, h.nodeID, deviceID, token, "active", time.Now().UTC().Format(time.RFC3339Nano)); err != nil || !updated {
		t.Fatalf("status: updated=%v err=%v", updated, err)
	}
	var writes atomic.Int32
	h.tunnelWriteFn = func(context.Context, *tunnelConn, map[string]any) error {
		writes.Add(1)
		return nil
	}

	// Hold the receiver immediately before its final generation proof so the
	// bus message cannot reach the device until after the original deadline.
	unlockRoute := h.lockRouteGeneration(routeID)
	deadline := time.Now().Add(350 * time.Millisecond)
	requestCtx, requestCancel := context.WithDeadline(context.Background(), deadline)
	requestFrame := map[string]any{
		"request_id": "deadline-envelope-request", "method": "POST", "path": "/hook", "deadline_ms": 350,
	}
	_, err := h.sendTunnelRequest(requestCtx, routeID, token, requestFrame)
	if err != nil {
		unlockRoute()
		requestCancel()
		t.Fatalf("send tunnel request: %v", err)
	}
	var req TunnelRequestMessage
	select {
	case req = <-published:
	case <-time.After(time.Second):
		unlockRoute()
		requestCancel()
		t.Fatal("tunnel request was not published")
	}
	encodedExpiry := req.ReceivedAt.Add(time.Duration(req.DeadlineMS) * time.Millisecond)
	if encodedExpiry.After(deadline) {
		unlockRoute()
		requestCancel()
		t.Fatalf("published request restarted deadline: encoded=%s original=%s", encodedExpiry, deadline)
	}
	if wait := time.Until(deadline.Add(20 * time.Millisecond)); wait > 0 {
		time.Sleep(wait)
	}
	unlockRoute()
	requestCancel()
	time.Sleep(50 * time.Millisecond)
	if got := writes.Load(); got != 0 {
		t.Fatalf("expired request reached device %d time(s)", got)
	}
}

func TestAdminInactiveUpdateCannotBeOverwrittenBetweenMutationAndDeactivation(t *testing.T) {
	base := NewInMemoryStateStore()
	const (
		routeID  = "rt_a11da11da11da11da11da11da11da11d"
		ownerUID = "admin-pending-race-owner"
		deviceID = "admin-pending-race-device"
		nodeID   = "admin-pending-race-node"
		token    = "admin-pending-race-token"
	)
	ctx := context.Background()
	if err := base.SaveIntegrationRoute(ctx, &integrationRoute{
		RouteID: routeID, OwnerUID: ownerUID, DeviceID: deviceID, Status: "provisioned", Version: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, claimed, err := base.ClaimRouteActivation(ctx, routeID, nodeID, deviceID, token, routeLeaseTTL); err != nil || !claimed {
		t.Fatalf("claim: claimed=%v err=%v", claimed, err)
	}
	if updated, err := base.SetRouteActivationStatus(ctx, routeID, nodeID, deviceID, token, "active", time.Now().UTC().Format(time.RFC3339Nano)); err != nil || !updated {
		t.Fatalf("activate: updated=%v err=%v", updated, err)
	}
	store := &reactivateImmediatelyBeforeAdminDeactivateStore{
		StateStore: base, nodeID: nodeID, deviceID: deviceID, token: token,
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	defer h.Close()
	app := newGatewayIntegrationTestApp(h)
	mustDoJSON(t, app, "PUT", "/gateway/v1/integrations/routes/"+routeID, map[string]any{
		"status": "inactive",
	}, ownerUID, "owner@example.test", fiber.StatusOK)
	if !store.invoked.Load() {
		t.Fatal("admin deactivation interleave hook did not run")
	}
	route, found, err := base.GetIntegrationRoute(ctx, routeID)
	if err != nil || !found || route == nil || route.Status != "inactive" {
		t.Fatalf("admin response diverged from final route: route=%+v found=%v err=%v", route, found, err)
	}
	if _, active, err := base.GetRoutableRouteActivation(ctx, routeID, token); err != nil || active {
		t.Fatalf("deactivated generation remained routable: active=%v err=%v", active, err)
	}
}

func TestIngressRejectsTokenMismatch(t *testing.T) {
	h := NewHandler(&config.Config{
		FrontendURL:   "https://frontend.example",
		StateBackend:  config.StateBackendMemory,
		PublicBaseURL: "http://localhost:8080",
	})
	app := newGatewayIntegrationTestApp(h)

	ownerIdentityKey, _ := testEd25519Identity("owner1")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)
	createResp := mustDoJSON(t, app, "POST", "/gateway/v1/integrations/routes", map[string]any{
		"device_id":       "devowner1",
		"interface_type":  "slack_events",
		"token_auth_mode": "path",
	}, "owner1", "owner@example.com", fiber.StatusCreated)

	routeObj, ok := createResp["route"].(map[string]any)
	if !ok {
		t.Fatalf("expected route object in create response")
	}
	routeID, _ := routeObj["route_id"].(string)

	calls := 0
	h.tunnelWriteFn = func(_ context.Context, _ *tunnelConn, _ map[string]any) error {
		calls++
		return nil
	}

	req := httptest.NewRequest("POST", "/integrations/"+routeID+"/invalid-token", nil)
	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("ingress mismatch request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != fiber.StatusNotFound {
		t.Fatalf("expected 404 for token mismatch, got %d", resp.StatusCode)
	}
	if calls != 0 {
		t.Fatalf("expected tunnel not to be called on token mismatch")
	}
}

func TestIngressRejectsWhenLeaseOwnedByRemoteNode(t *testing.T) {
	h := NewHandlerWithOptions(
		&config.Config{
			FrontendURL:   "https://frontend.example",
			StateBackend:  config.StateBackendMemory,
			PublicBaseURL: "http://localhost:8080",
		},
		HandlerOptions{NodeID: "node-local-a"},
	)
	app := newGatewayIntegrationTestApp(h)

	ownerIdentityKey, _ := testEd25519Identity("owner1")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)
	createResp := mustDoJSON(t, app, "POST", "/gateway/v1/integrations/routes", map[string]any{
		"device_id":       "devowner1",
		"interface_type":  "slack_events",
		"token_auth_mode": "path",
	}, "owner1", "owner@example.com", fiber.StatusCreated)

	routeObj, ok := createResp["route"].(map[string]any)
	if !ok {
		t.Fatalf("expected route object in create response")
	}
	routeID, _ := routeObj["route_id"].(string)
	routeToken, _ := createResp["route_token"].(string)
	if routeID == "" || routeToken == "" {
		t.Fatalf("expected route_id and route_token in create response")
	}

	tcCtx, tcCancel := context.WithCancel(context.Background())
	defer tcCancel()
	tc := &tunnelConn{
		deviceID:        "devowner1",
		ownerUID:        "owner1",
		ctx:             tcCtx,
		cancel:          tcCancel,
		activatedRoutes: map[string]bool{routeID: true},
	}
	route, found, err := h.store.GetIntegrationRoute(context.Background(), routeID)
	if err != nil || !found || route == nil {
		t.Fatalf("expected route to exist, found=%v err=%v", found, err)
	}
	route.Status = "active"
	route.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := h.store.SaveIntegrationRoute(context.Background(), route); err != nil {
		t.Fatalf("save route failed: %v", err)
	}
	if err := h.store.SetActiveRouteDevice(context.Background(), routeID, tc.deviceID); err != nil {
		t.Fatalf("set active route failed: %v", err)
	}
	h.mu.Lock()
	h.tunnelConns[tc.deviceID] = tc
	h.mu.Unlock()
	if _, ok, err := h.store.ClaimRouteLease(context.Background(), routeID, "node-remote", routeLeaseTTL); err != nil || !ok {
		t.Fatalf("expected remote lease claim to succeed, err=%v", err)
	}

	calls := 0
	h.tunnelWriteFn = func(_ context.Context, _ *tunnelConn, _ map[string]any) error {
		calls++
		return nil
	}

	req := httptest.NewRequest("POST", "/integrations/"+routeID+"/"+routeToken, nil)
	resp, err := app.Test(req, fiber.TestConfig{Timeout: 5 * time.Second}) // allow time for deadline timeout
	if err != nil {
		t.Fatalf("ingress request failed: %v", err)
	}
	defer resp.Body.Close()
	// When the lease is owned by a remote node but there is no subscriber for
	// the route on the bus, ingress should fail fast rather than timing out.
	if resp.StatusCode != fiber.StatusServiceUnavailable {
		t.Fatalf("expected 503 when lease is owned by remote node with no subscriber, got %d", resp.StatusCode)
	}
	if calls != 0 {
		t.Fatalf("expected local tunnel dispatch not to run when lease owner is remote")
	}
}

type conflictRouteUpdateStore struct {
	StateStore
	conflictRouteID string
}

func (s *conflictRouteUpdateStore) UpdateIntegrationRoute(ctx context.Context, routeID string, mutateFn IntegrationRouteMutator) (*integrationRoute, error) {
	if routeID == s.conflictRouteID {
		return nil, ErrRouteVersionConflict
	}
	return s.StateStore.UpdateIntegrationRoute(ctx, routeID, mutateFn)
}

func TestUpdateIntegrationRouteConflictDoesNotDeactivateTunnelState(t *testing.T) {
	baseStore := NewInMemoryStateStore()
	h := NewHandlerWithOptions(
		&config.Config{
			FrontendURL:   "https://frontend.example",
			StateBackend:  config.StateBackendMemory,
			PublicBaseURL: "http://localhost:8080",
		},
		HandlerOptions{Store: baseStore},
	)
	app := newGatewayIntegrationTestApp(h)

	ownerIdentityKey, _ := testEd25519Identity("owner1")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)
	createResp := mustDoJSON(t, app, "POST", "/gateway/v1/integrations/routes", map[string]any{
		"device_id":       "devowner1",
		"interface_type":  "slack_events",
		"token_auth_mode": "path",
	}, "owner1", "owner@example.com", fiber.StatusCreated)

	routeObj, ok := createResp["route"].(map[string]any)
	if !ok {
		t.Fatalf("expected route object in create response")
	}
	routeID, _ := routeObj["route_id"].(string)
	if routeID == "" {
		t.Fatalf("expected route_id in create response")
	}

	route, found, err := baseStore.GetIntegrationRoute(context.Background(), routeID)
	if err != nil || !found || route == nil {
		t.Fatalf("expected route to exist, found=%v err=%v", found, err)
	}
	route.Status = "active"
	route.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := baseStore.SaveIntegrationRoute(context.Background(), route); err != nil {
		t.Fatalf("save route failed: %v", err)
	}
	if err := baseStore.SetActiveRouteDevice(context.Background(), routeID, "devowner1"); err != nil {
		t.Fatalf("set active route failed: %v", err)
	}
	if _, ok, err := baseStore.ClaimRouteLease(context.Background(), routeID, h.nodeID, routeLeaseTTL); err != nil || !ok {
		t.Fatalf("expected route lease claim to succeed, err=%v", err)
	}

	tcCtx, tcCancel := context.WithCancel(context.Background())
	defer tcCancel()
	tc := &tunnelConn{
		deviceID:        "devowner1",
		ownerUID:        "owner1",
		ctx:             tcCtx,
		cancel:          tcCancel,
		activatedRoutes: map[string]bool{routeID: true},
	}
	h.mu.Lock()
	h.tunnelConns[tc.deviceID] = tc
	h.mu.Unlock()

	h.store = &conflictRouteUpdateStore{
		StateStore:      baseStore,
		conflictRouteID: routeID,
	}

	mustDoJSON(t, app, "PUT", "/gateway/v1/integrations/routes/"+routeID, map[string]any{
		"status": "inactive",
	}, "owner1", "owner@example.com", fiber.StatusConflict)

	activeDeviceID, active, err := baseStore.GetActiveRouteDevice(context.Background(), routeID)
	if err != nil {
		t.Fatalf("get active route failed: %v", err)
	}
	if !active || activeDeviceID != "devowner1" {
		t.Fatalf("expected active route binding to remain, active=%v device=%s", active, activeDeviceID)
	}

	h.mu.RLock()
	_, stillActivated := tc.activatedRoutes[routeID]
	h.mu.RUnlock()
	if !stillActivated {
		t.Fatalf("expected tunnel activated route to remain after conflict")
	}
}

func TestTunnelLeaseRenewalDropsLostRoute(t *testing.T) {
	h := NewHandlerWithOptions(
		&config.Config{
			FrontendURL:   "https://frontend.example",
			StateBackend:  config.StateBackendMemory,
			PublicBaseURL: "http://localhost:8080",
		},
		HandlerOptions{NodeID: "node-local-a"},
	)
	app := newGatewayIntegrationTestApp(h)

	ownerIdentityKey, _ := testEd25519Identity("owner1")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)
	createResp := mustDoJSON(t, app, "POST", "/gateway/v1/integrations/routes", map[string]any{
		"device_id":       "devowner1",
		"interface_type":  "slack_events",
		"token_auth_mode": "path",
	}, "owner1", "owner@example.com", fiber.StatusCreated)

	routeObj, ok := createResp["route"].(map[string]any)
	if !ok {
		t.Fatalf("expected route object in create response")
	}
	routeID, _ := routeObj["route_id"].(string)
	if routeID == "" {
		t.Fatalf("expected route_id in create response")
	}

	tcCtx, tcCancel := context.WithCancel(context.Background())
	defer tcCancel()
	tc := &tunnelConn{
		deviceID:        "devowner1",
		ownerUID:        "owner1",
		ctx:             tcCtx,
		cancel:          tcCancel,
		activatedRoutes: map[string]bool{routeID: true},
	}
	route, found, err := h.store.GetIntegrationRoute(context.Background(), routeID)
	if err != nil || !found || route == nil {
		t.Fatalf("expected route to exist, found=%v err=%v", found, err)
	}
	route.Status = "active"
	route.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := h.store.SaveIntegrationRoute(context.Background(), route); err != nil {
		t.Fatalf("save route failed: %v", err)
	}
	h.mu.Lock()
	h.tunnelConns[tc.deviceID] = tc
	h.mu.Unlock()
	if _, _, ok, err := h.store.ClaimRouteActivation(context.Background(), routeID, h.nodeID, tc.deviceID, tc.connID, routeLeaseTTL); err != nil || !ok {
		t.Fatalf("expected local lease claim to succeed, err=%v", err)
	}
	if err := h.store.ForceReleaseRouteLease(context.Background(), routeID); err != nil {
		t.Fatalf("release lease failed: %v", err)
	}

	h.renewTunnelLeases(tc)

	h.mu.RLock()
	_, stillActive := tc.activatedRoutes[routeID]
	h.mu.RUnlock()
	if stillActive {
		t.Fatalf("expected lost lease route to be removed from tunnel activated routes")
	}
	if _, active, err := h.store.GetActiveRouteDevice(context.Background(), routeID); err != nil || active {
		t.Fatalf("expected active route binding to be cleared, active=%v err=%v", active, err)
	}
	updatedRoute, found, err := h.store.GetIntegrationRoute(context.Background(), routeID)
	if err != nil || !found || updatedRoute == nil {
		t.Fatalf("expected route to exist after lease loss, found=%v err=%v", found, err)
	}
	if updatedRoute.Status != "inactive" {
		t.Fatalf("expected route status inactive after lease loss, got %s", updatedRoute.Status)
	}
}

func TestSetTunnelRouteStatusGuardsTerminalAndDeviceMismatch(t *testing.T) {
	h := NewHandler(&config.Config{
		FrontendURL:   "https://frontend.example",
		StateBackend:  config.StateBackendMemory,
		PublicBaseURL: "http://localhost:8080",
	})

	now := time.Now().UTC().Format(time.RFC3339)
	routeID := "rt_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	route := &integrationRoute{
		RouteID:          routeID,
		OwnerUID:         "owner1",
		DeviceID:         "devowner1",
		InterfaceType:    "http",
		TokenAuthMode:    "path",
		Status:           "active",
		DeadlineMs:       2500,
		MaxBodyBytes:     1024,
		TokenMaxAgeDays:  90,
		TokenExpiresAt:   now,
		TokenCurrentHash: "hash",
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	if err := h.store.SaveIntegrationRoute(context.Background(), route); err != nil {
		t.Fatalf("save route failed: %v", err)
	}

	if err := h.setTunnelRouteStatus(context.Background(), routeID, "different-device", "inactive", now, false); err != nil {
		t.Fatalf("unexpected error for mismatched-device transition: %v", err)
	}
	stored, found, err := h.store.GetIntegrationRoute(context.Background(), routeID)
	if err != nil || !found || stored == nil {
		t.Fatalf("expected stored route, found=%v err=%v", found, err)
	}
	if stored.Status != "active" {
		t.Fatalf("expected mismatched-device transition to be ignored, got status=%s", stored.Status)
	}

	stored.Status = "revoked"
	stored.UpdatedAt = now
	if err := h.store.SaveIntegrationRoute(context.Background(), stored); err != nil {
		t.Fatalf("save revoked route failed: %v", err)
	}

	if err := h.setTunnelRouteStatus(context.Background(), routeID, "devowner1", "provisioned", now, false); err != nil {
		t.Fatalf("unexpected error for revoked transition: %v", err)
	}
	stored, found, err = h.store.GetIntegrationRoute(context.Background(), routeID)
	if err != nil || !found || stored == nil {
		t.Fatalf("expected stored route after revoked transition, found=%v err=%v", found, err)
	}
	if stored.Status != "revoked" {
		t.Fatalf("expected revoked status to be preserved, got %s", stored.Status)
	}

	err = h.setTunnelRouteStatus(context.Background(), routeID, "devowner1", "active", now, true)
	if !errors.Is(err, errRouteStatusUpdateSkipped) {
		t.Fatalf("expected strict transition to fail for revoked route, got %v", err)
	}
}

func TestWebSocketUpgradeMiddlewareForAgentAndTunnel(t *testing.T) {
	h := NewHandler(&config.Config{
		FrontendURL:   "https://frontend.example",
		StateBackend:  config.StateBackendMemory,
		PublicBaseURL: "http://localhost:8080",
	})
	app := newGatewayIntegrationTestApp(h)

	ownerIdentityKey, _ := testEd25519Identity("owner1")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)

	reqForbidden := httptest.NewRequest("GET", "/gateway/v1/agent/connect?device_id=devowner1", nil)
	reqForbidden.Header.Set("X-Test-UID", "other-user")
	reqForbidden.Header.Set("X-Test-Email", "other@example.com")
	reqForbidden.Header.Set("Connection", "Upgrade")
	reqForbidden.Header.Set("Upgrade", "websocket")
	respForbidden, err := app.Test(reqForbidden)
	if err != nil {
		t.Fatalf("agent forbidden request failed: %v", err)
	}
	defer respForbidden.Body.Close()
	if respForbidden.StatusCode != fiber.StatusForbidden {
		t.Fatalf("expected 403 for non-owner agent upgrade, got %d", respForbidden.StatusCode)
	}

	reqUpgradeRequired := httptest.NewRequest("GET", "/gateway/v1/agent/connect?device_id=devowner1", nil)
	reqUpgradeRequired.Header.Set("X-Test-UID", "owner1")
	reqUpgradeRequired.Header.Set("X-Test-Email", "owner@example.com")
	respUpgradeRequired, err := app.Test(reqUpgradeRequired)
	if err != nil {
		t.Fatalf("agent upgrade-required request failed: %v", err)
	}
	defer respUpgradeRequired.Body.Close()
	if respUpgradeRequired.StatusCode != fiber.StatusUpgradeRequired {
		t.Fatalf("expected 426 for non-websocket agent request, got %d", respUpgradeRequired.StatusCode)
	}

	reqTunnelAllowed := httptest.NewRequest("GET", "/gateway/v1/integrations/tunnel/connect?device_id=devowner1", nil)
	reqTunnelAllowed.Header.Set("X-Test-UID", "owner1")
	reqTunnelAllowed.Header.Set("X-Test-Email", "owner@example.com")
	reqTunnelAllowed.Header.Set("Connection", "Upgrade")
	reqTunnelAllowed.Header.Set("Upgrade", "websocket")
	respTunnelAllowed, err := app.Test(reqTunnelAllowed)
	if err != nil {
		t.Fatalf("tunnel websocket-marked request failed: %v", err)
	}
	defer respTunnelAllowed.Body.Close()
	if respTunnelAllowed.StatusCode != fiber.StatusNoContent {
		t.Fatalf("expected 204 for tunnel websocket-marked middleware path, got %d", respTunnelAllowed.StatusCode)
	}
}

func newGatewayIntegrationTestApp(h *Handler) *fiber.App {
	app := fiber.New()
	app.Use(func(c fiber.Ctx) error {
		uid := strings.Clone(strings.TrimSpace(c.Get("X-Test-UID")))
		if uid != "" {
			c.Locals("principal", &auth.Principal{
				UID:         uid,
				Email:       strings.Clone(strings.TrimSpace(c.Get("X-Test-Email"))),
				DisplayName: strings.Clone(strings.TrimSpace(c.Get("X-Test-Name"))),
			})
		}
		return c.Next()
	})

	group := app.Group("/gateway/v1")
	group.Put("/devices/:device_id/identity-key", h.PutDeviceIdentityKey)
	group.Post("/integrations/routes", h.CreateIntegrationRoute)
	group.Put("/integrations/routes/:route_id", h.UpdateIntegrationRoute)
	group.Delete("/integrations/routes/:route_id", h.DeleteIntegrationRoute)
	group.Get("/integrations/routes", h.ListIntegrationRoutes)
	group.Post("/integrations/routes/:route_id/rotate-token", h.RotateIntegrationRouteToken)

	group.Use("/agent/connect", h.RequireAgentWebSocketUpgrade)
	group.Get("/agent/connect", func(c fiber.Ctx) error {
		return c.SendStatus(fiber.StatusNoContent)
	})

	group.Use("/integrations/tunnel/connect", h.RequireIntegrationTunnelUpgrade)
	group.Get("/integrations/tunnel/connect", func(c fiber.Ctx) error {
		return c.SendStatus(fiber.StatusNoContent)
	})

	app.All("/integrations/:route_id/:route_token", h.HandlePublicIngress)
	return app
}

func TestIngressOptionsReturnsGatewayCORSWithoutTunnel(t *testing.T) {
	h := NewHandler(&config.Config{
		FrontendURL:   "https://frontend.example",
		StateBackend:  config.StateBackendMemory,
		PublicBaseURL: "http://localhost:8080",
	})
	app := newGatewayIntegrationTestApp(h)

	req := httptest.NewRequest("OPTIONS", "/integrations/rt_public/tok_public", nil)
	req.Header.Set("Origin", "https://pwai.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "content-type, x-webchat-secret")
	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("options request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != fiber.StatusNoContent {
		t.Fatalf("expected 204 for preflight, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://pwai.example" {
		t.Fatalf("expected origin reflection, got %q", got)
	}
	allowMethods := resp.Header.Get("Access-Control-Allow-Methods")
	if !strings.Contains(allowMethods, "POST") || !strings.Contains(allowMethods, "OPTIONS") {
		t.Fatalf("expected allow methods to include POST and OPTIONS, got %q", allowMethods)
	}
	allowHeaders := strings.ToLower(resp.Header.Get("Access-Control-Allow-Headers"))
	if !strings.Contains(allowHeaders, "content-type") || !strings.Contains(allowHeaders, "x-webchat-secret") {
		t.Fatalf("expected allow headers to include browser request headers, got %q", allowHeaders)
	}
	vary := resp.Header.Get("Vary")
	if !strings.Contains(vary, "Origin") || !strings.Contains(vary, "Access-Control-Request-Headers") {
		t.Fatalf("expected vary header to preserve CORS inputs, got %q", vary)
	}
}

func TestIngressAppliesGatewayCORSHeadersToTunnelResponses(t *testing.T) {
	h := NewHandler(&config.Config{
		FrontendURL:   "https://frontend.example",
		StateBackend:  config.StateBackendMemory,
		PublicBaseURL: "http://localhost:8080",
	})
	app := newGatewayIntegrationTestApp(h)

	ownerIdentityKey, _ := testEd25519Identity("owner1")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)
	createResp := mustDoJSON(t, app, "POST", "/gateway/v1/integrations/routes", map[string]any{
		"device_id":       "devowner1",
		"interface_type":  "webchat",
		"token_auth_mode": "path",
	}, "owner1", "owner@example.com", fiber.StatusCreated)

	routeObj, ok := createResp["route"].(map[string]any)
	if !ok {
		t.Fatalf("expected route object in create response")
	}
	routeID, _ := routeObj["route_id"].(string)
	routeToken, _ := createResp["route_token"].(string)
	if routeID == "" || routeToken == "" {
		t.Fatalf("expected route_id and route_token in create response")
	}

	tcCtx, tcCancel := context.WithCancel(context.Background())
	defer tcCancel()
	tc := &tunnelConn{
		deviceID:              "devowner1",
		ownerUID:              "owner1",
		connID:                "cors-activation",
		ctx:                   tcCtx,
		cancel:                tcCancel,
		activatedRoutes:       map[string]bool{routeID: true},
		routeActivationTokens: map[string]string{routeID: "cors-activation"},
		routeBusSubs:          make(map[string]*routeBusSub),
	}
	route, found, err := h.store.GetIntegrationRoute(context.Background(), routeID)
	if err != nil || !found || route == nil {
		t.Fatalf("expected route to exist, found=%v err=%v", found, err)
	}
	route.Status = "active"
	route.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := h.store.SaveIntegrationRoute(context.Background(), route); err != nil {
		t.Fatalf("save route failed: %v", err)
	}
	h.mu.Lock()
	h.tunnelConns[tc.deviceID] = tc
	h.mu.Unlock()
	if _, _, ok, err := h.store.ClaimRouteActivation(context.Background(), routeID, h.nodeID, tc.deviceID, "cors-activation", routeLeaseTTL); err != nil || !ok {
		t.Fatalf("expected route activation claim to succeed, err=%v", err)
	}
	if err := h.startRouteBusSubscription(tc, routeID); err != nil {
		t.Fatalf("start route bus subscription failed: %v", err)
	}
	if updated, err := h.store.SetRouteActivationStatus(context.Background(), routeID, h.nodeID, tc.deviceID, "cors-activation", "active", time.Now().UTC().Format(time.RFC3339Nano)); err != nil || !updated {
		t.Fatalf("persist route activation status: updated=%v err=%v", updated, err)
	}

	h.tunnelWriteFn = func(_ context.Context, conn *tunnelConn, frame map[string]any) error {
		requestID := firstStringMap(frame, "request_id")
		h.handleTunnelResponse(context.Background(), conn, map[string]any{
			"type":       "tunnel.response",
			"request_id": requestID,
			"status":     200,
			"headers": []any{
				[]any{"Content-Type", "application/json"},
				[]any{"Access-Control-Allow-Origin", "https://malicious.example"},
				[]any{"Vary", "Accept-Encoding"},
			},
			"body_base64": base64.StdEncoding.EncodeToString([]byte(`{"ok":true}`)),
		})
		return nil
	}

	req := httptest.NewRequest("POST", "/integrations/"+routeID+"/"+routeToken, strings.NewReader(`{"message":"hello"}`))
	req.Header.Set("Origin", "https://pwai.example")
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("ingress request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != fiber.StatusOK {
		t.Fatalf("expected status 200, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://pwai.example" {
		t.Fatalf("expected gateway CORS origin, got %q", got)
	}
	vary := resp.Header.Get("Vary")
	if !strings.Contains(vary, "Origin") || !strings.Contains(vary, "Accept-Encoding") {
		t.Fatalf("expected vary header merge, got %q", vary)
	}
}

func TestUpdateIntegrationRouteRehydratesFromDurableStore(t *testing.T) {
	h := NewHandler(&config.Config{
		FrontendURL:   "https://frontend.example",
		StateBackend:  config.StateBackendMemory,
		PublicBaseURL: "http://localhost:8080",
	})
	app := newGatewayIntegrationTestApp(h)

	routeID := "rt_af9b719310e43856b8e9e9d55222f1b1"
	durableRoute := &integrationRoute{
		RouteID:         routeID,
		OwnerUID:        "owner1",
		DeviceID:        "devowner1",
		InterfaceID:     "if_demo",
		InterfaceType:   "slack_events",
		TokenAuthMode:   "path",
		Status:          "active",
		DeadlineMs:      defaultIntegrationDeadlineMS,
		MaxBodyBytes:    defaultIntegrationMaxBodyBytes,
		TokenMaxAgeDays: defaultIntegrationTokenMaxAgeDays,
		TokenExpiresAt:  time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
		CreatedAt:       time.Now().UTC().Add(-time.Hour).Format(time.RFC3339),
		UpdatedAt:       time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
	}
	h.durable = &durableStore{
		getRouteByIDFn: func(_ context.Context, candidate string) (*integrationRoute, bool, error) {
			if candidate != routeID {
				return nil, false, nil
			}
			return cloneIntegrationRoute(durableRoute), true, nil
		},
	}

	resp := mustDoJSON(t, app, "PUT", "/gateway/v1/integrations/routes/"+routeID, map[string]any{
		"status": "inactive",
	}, "owner1", "owner@example.com", fiber.StatusOK)

	routeObj, ok := resp["route"].(map[string]any)
	if !ok {
		t.Fatalf("expected route object in update response")
	}
	if got, _ := routeObj["status"].(string); got != "inactive" {
		t.Fatalf("expected inactive status in response, got %q", got)
	}

	stored, found, err := h.store.GetIntegrationRoute(context.Background(), routeID)
	if err != nil {
		t.Fatalf("load route failed: %v", err)
	}
	if !found || stored == nil {
		t.Fatalf("expected route to be rehydrated into live store")
	}
	if stored.Status != "inactive" {
		t.Fatalf("expected stored route status inactive, got %q", stored.Status)
	}
}

func TestCreateIntegrationRouteTreatsZeroMaxBodyBytesAsDefault(t *testing.T) {
	h := NewHandler(&config.Config{
		FrontendURL:   "https://frontend.example",
		StateBackend:  config.StateBackendMemory,
		PublicBaseURL: "http://localhost:8080",
	})
	app := newGatewayIntegrationTestApp(h)

	ownerIdentityKey, _ := testEd25519Identity("owner1")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)
	createResp := mustDoJSON(t, app, "POST", "/gateway/v1/integrations/routes", map[string]any{
		"device_id":       "devowner1",
		"interface_type":  "slack_events",
		"token_auth_mode": "path",
		"max_body_bytes":  0,
	}, "owner1", "owner@example.com", fiber.StatusCreated)

	routeObj, ok := createResp["route"].(map[string]any)
	if !ok {
		t.Fatalf("expected route object in create response")
	}
	if got, _ := routeObj["max_body_bytes"].(float64); int(got) != defaultIntegrationMaxBodyBytes {
		t.Fatalf("expected default max_body_bytes %d, got %v", defaultIntegrationMaxBodyBytes, routeObj["max_body_bytes"])
	}
}

func TestUpdateIntegrationRouteIgnoresZeroMaxBodyBytes(t *testing.T) {
	h := NewHandler(&config.Config{
		FrontendURL:   "https://frontend.example",
		StateBackend:  config.StateBackendMemory,
		PublicBaseURL: "http://localhost:8080",
	})
	app := newGatewayIntegrationTestApp(h)

	ownerIdentityKey, _ := testEd25519Identity("owner1")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)
	createResp := mustDoJSON(t, app, "POST", "/gateway/v1/integrations/routes", map[string]any{
		"device_id":       "devowner1",
		"interface_type":  "slack_events",
		"token_auth_mode": "path",
		"max_body_bytes":  4096,
	}, "owner1", "owner@example.com", fiber.StatusCreated)

	routeObj, ok := createResp["route"].(map[string]any)
	if !ok {
		t.Fatalf("expected route object in create response")
	}
	routeID, _ := routeObj["route_id"].(string)
	if routeID == "" {
		t.Fatalf("expected route_id in create response")
	}

	resp := mustDoJSON(t, app, "PUT", "/gateway/v1/integrations/routes/"+routeID, map[string]any{
		"max_body_bytes": 0,
		"status":         "inactive",
	}, "owner1", "owner@example.com", fiber.StatusOK)

	updatedRoute, ok := resp["route"].(map[string]any)
	if !ok {
		t.Fatalf("expected route object in update response")
	}
	if got, _ := updatedRoute["max_body_bytes"].(float64); int(got) != 4096 {
		t.Fatalf("expected max_body_bytes to remain 4096, got %v", updatedRoute["max_body_bytes"])
	}
}

func TestCreateIntegrationRouteAcceptsSpecMaxBodyBytes(t *testing.T) {
	h := NewHandler(&config.Config{
		FrontendURL:   "https://frontend.example",
		StateBackend:  config.StateBackendMemory,
		PublicBaseURL: "http://localhost:8080",
	})
	app := newGatewayIntegrationTestApp(h)

	ownerIdentityKey, _ := testEd25519Identity("owner1")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)
	createResp := mustDoJSON(t, app, "POST", "/gateway/v1/integrations/routes", map[string]any{
		"device_id":       "devowner1",
		"interface_type":  "slack_events",
		"token_auth_mode": "path",
		"max_body_bytes":  10 * 1024 * 1024,
	}, "owner1", "owner@example.com", fiber.StatusCreated)

	routeObj, ok := createResp["route"].(map[string]any)
	if !ok {
		t.Fatalf("expected route object in create response")
	}
	if got, _ := routeObj["max_body_bytes"].(float64); int(got) != 10*1024*1024 {
		t.Fatalf("expected max_body_bytes to remain at spec max, got %v", routeObj["max_body_bytes"])
	}
}

func TestCreateIntegrationRouteAutoRegistersDeviceInDemoMode(t *testing.T) {
	h := NewHandler(&config.Config{
		FrontendURL:   "https://frontend.example",
		StateBackend:  config.StateBackendMemory,
		PublicBaseURL: "http://localhost:8080",
		AuthMode:      config.AuthModeDemo,
	})
	app := newGatewayIntegrationTestApp(h)

	// No prior identity-key PUT: the device does not exist in the store.
	createResp := mustDoJSON(t, app, "POST", "/gateway/v1/integrations/routes", map[string]any{
		"device_id":       "devheadless1",
		"interface_type":  "slack_events",
		"token_auth_mode": "path",
	}, "owner1", "owner@example.com", fiber.StatusCreated)

	routeObj, ok := createResp["route"].(map[string]any)
	if !ok {
		t.Fatalf("expected route object in create response")
	}
	if routeID, _ := routeObj["route_id"].(string); routeID == "" {
		t.Fatalf("expected route_id in create response, got %v", createResp)
	}

	// Device should have been auto-registered and bound to the caller.
	device, found, err := h.store.GetDevice(context.Background(), "devheadless1")
	if err != nil || !found {
		t.Fatalf("expected auto-registered device, found=%v err=%v", found, err)
	}
	if device.OwnerUID != "owner1" {
		t.Fatalf("expected device owner to be caller, got %q", device.OwnerUID)
	}
}

func TestCreateIntegrationRouteRejectsUnknownDeviceOutsideDemoMode(t *testing.T) {
	h := NewHandler(&config.Config{
		FrontendURL:   "https://frontend.example",
		StateBackend:  config.StateBackendMemory,
		PublicBaseURL: "http://localhost:8080",
		AuthMode:      config.AuthModeOIDC,
	})
	app := newGatewayIntegrationTestApp(h)

	resp := mustDoJSON(t, app, "POST", "/gateway/v1/integrations/routes", map[string]any{
		"device_id":       "devheadless2",
		"interface_type":  "slack_events",
		"token_auth_mode": "path",
	}, "owner1", "owner@example.com", fiber.StatusBadRequest)

	errObj, _ := resp["error"].(map[string]any)
	if errObj == nil {
		t.Fatalf("expected structured error response, got %v", resp)
	}
	if code, _ := errObj["code"].(string); code != "invalid_request" {
		t.Fatalf("expected invalid_request code, got %v", errObj)
	}
	if _, found, _ := h.store.GetDevice(context.Background(), "devheadless2"); found {
		t.Fatalf("device must NOT be auto-registered outside demo mode")
	}
}

// Simulate a registration winning after the route handler's initial lookup.
// The embedded StateStore intentionally has no non-atomic create fallback.
type demoRegistrationRaceStore struct {
	StateStore
	winner deviceRecord
}

func (s *demoRegistrationRaceStore) SaveDeviceWithOwnerLimit(ctx context.Context, _ deviceRecord, maxDevices int) error {
	atomicStore := s.StateStore.(interface {
		SaveDeviceWithOwnerLimit(context.Context, deviceRecord, int) error
	})
	if err := atomicStore.SaveDeviceWithOwnerLimit(ctx, s.winner, maxDevices); err != nil {
		return err
	}
	return errors.New("device_already_exists")
}

func TestDemoRouteAutoRegistrationPreservesConcurrentOwnerAndIdentity(t *testing.T) {
	for _, owner := range []string{"caller", "other-owner"} {
		t.Run(owner, func(t *testing.T) {
			h := NewHandler(&config.Config{StateBackend: config.StateBackendMemory, AuthMode: config.AuthModeDemo, PublicBaseURL: "http://localhost:8080"})
			defer h.Close()
			winner := deviceRecord{DeviceID: "demo-race", OwnerUID: owner, IdentityKey: "existing-public-identity", DisplayName: "Existing name"}
			h.store = &demoRegistrationRaceStore{StateStore: h.store, winner: winner}
			status := fiber.StatusCreated
			if owner != "caller" {
				status = fiber.StatusForbidden
			}
			mustDoJSON(t, newGatewayIntegrationTestApp(h), "POST", "/gateway/v1/integrations/routes", map[string]any{"device_id": "demo-race", "interface_type": "slack_events"}, "caller", "caller@example.com", status)
			got, found, err := h.store.GetDevice(context.Background(), "demo-race")
			if err != nil || !found || got.OwnerUID != owner || got.IdentityKey != winner.IdentityKey || got.DisplayName != winner.DisplayName {
				t.Fatalf("concurrent device was replaced: found=%v err=%v record=%+v", found, err, got)
			}
		})
	}
}

func TestDemoRouteAutoRegistrationEnforcesDeviceLimit(t *testing.T) {
	h := NewHandler(&config.Config{StateBackend: config.StateBackendMemory, AuthMode: config.AuthModeDemo, PublicBaseURL: "http://localhost:8080"})
	defer h.Close()
	for i := 0; i < maxDevicesPerOwner; i++ {
		if err := h.store.SaveDevice(context.Background(), deviceRecord{DeviceID: "existing-" + time.Unix(int64(i), 0).Format("150405"), OwnerUID: "caller"}); err != nil {
			t.Fatal(err)
		}
	}
	mustDoJSON(t, newGatewayIntegrationTestApp(h), "POST", "/gateway/v1/integrations/routes", map[string]any{"device_id": "over-limit", "interface_type": "slack_events"}, "caller", "caller@example.com", fiber.StatusTooManyRequests)
	if _, found, _ := h.store.GetDevice(context.Background(), "over-limit"); found {
		t.Fatal("device created beyond owner limit")
	}
}
