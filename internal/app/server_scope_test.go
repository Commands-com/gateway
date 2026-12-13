package app

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
	"oss-commands-gateway/internal/gateway"
	"oss-commands-gateway/internal/jwt"
)

func TestContextBoundGatewayRedisClientPreservesDisabledRetries(t *testing.T) {
	base := redis.NewClient(&redis.Options{Addr: "unused", MaxRetries: -1})
	defer base.Close()
	if got := base.Options().MaxRetries; got != 0 {
		t.Fatalf("test precondition: disabled retries should normalize to zero, got %d", got)
	}
	derived := newContextBoundGatewayRedisClient(base)
	defer derived.Close()
	if !derived.Options().ContextTimeoutEnabled {
		t.Fatal("derived app Redis client must honor command contexts")
	}
	if got := derived.Options().MaxRetries; got != 0 {
		t.Fatalf("derived app Redis client silently re-enabled retries: %d", got)
	}
}

type callerOwnedStore struct {
	gateway.StateStore
	closeCalls atomic.Int32
}

func (s *callerOwnedStore) Close() error {
	s.closeCalls.Add(1)
	return nil
}

// TestAllEndpointsAccessibleWithBasicScopes verifies that any authenticated
// user can access device, integration, session, and share endpoints without
// needing a special "device" scope. All authorization is handled by
// RequireUser — there are no per-route scope gates.
func TestAllEndpointsAccessibleWithBasicScopes(t *testing.T) {
	validIdentityKey := "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="

	cfg := &config.Config{
		Port:                        "8080",
		PublicBaseURL:               "http://localhost:8080",
		AllowOrigins:                []string{"*"},
		RedirectAllowlist:           []string{"http://localhost:61696/callback", "http://localhost:3000/callback", "urn:ietf:wg:oauth:2.0:oob"},
		FrontendURL:                 "https://example.com",
		JWTSigningKey:               "test-signing-key-that-is-at-least-thirty-two-bytes",
		AccessTokenTTL:              time.Hour,
		AuthCodeTTL:                 5 * time.Minute,
		RefreshTokenTTL:             24 * time.Hour,
		DemoTokenTTL:                time.Hour,
		Audience:                    "commands-gateway",
		StateBackend:                config.StateBackendMemory,
		AuthMode:                    config.AuthModeDemo,
		IngressRateWindowSeconds:    60,
		IngressGlobalLimitPerWindow: 1000,
		IngressIPLimitPerWindow:     1000,
		IngressRouteLimitPerWindow:  1000,
	}

	app, err := New(cfg)
	if err != nil {
		t.Fatalf("app init failed: %v", err)
	}

	issuer, err := jwt.NewManager(cfg.JWTSigningKey, cfg.PublicBaseURL, cfg.Audience)
	if err != nil {
		t.Fatalf("jwt init failed: %v", err)
	}

	// A token with only profile (no "device" scope) should have
	// full access to all gateway endpoints.
	token := issueTestToken(t, issuer, []string{"profile"})

	// Device registration — previously required "device" scope.
	status, body := doJSON(t, app, fiber.MethodPut, "/gateway/v1/devices/dev1/identity-key", map[string]any{
		"algorithm":  "ed25519",
		"public_key": validIdentityKey,
	}, token)
	if status != fiber.StatusNoContent {
		t.Fatalf("expected 204 for authenticated identity-key PUT, got %d body=%v", status, body)
	}

	// Device listing.
	status, body = doJSON(t, app, fiber.MethodGet, "/gateway/v1/devices", nil, token)
	if status != fiber.StatusOK {
		t.Fatalf("expected authenticated token to list devices, got %d body=%v", status, body)
	}
	if _, ok := body["devices"]; !ok {
		t.Fatalf("expected devices in the successful list response, got %v", body)
	}

	// Share invite creation.
	status, body = doJSON(t, app, fiber.MethodPost, "/gateway/v1/shares/invites", map[string]any{
		"deviceId": "dev1",
		"email":    "invitee@example.com",
	}, token)
	if status != fiber.StatusCreated {
		t.Fatalf("expected 201 for authenticated share invite, got %d body=%v", status, body)
	}

	// Authentication succeeds before normal message-admission validation.
	status, body = doJSON(t, app, fiber.MethodPost, "/gateway/v1/sessions/scope-test/messages", map[string]any{"message_id": "m-1"}, token)
	if status != fiber.StatusBadRequest || body["error"] != "missing X-Idempotency-Key header" {
		t.Fatalf("expected message validation after authentication, got %d body=%v", status, body)
	}

	// Integration route creation — previously required "device" scope.
	status, body = doJSON(t, app, fiber.MethodPost, "/gateway/v1/integrations/routes", map[string]any{
		"device_id":      "dev1",
		"interface_type": "http",
	}, token)
	if status != fiber.StatusCreated {
		t.Fatalf("expected 201 for authenticated integration route, got %d body=%v", status, body)
	}
}

func TestUnauthenticatedRequestsRejected(t *testing.T) {
	cfg := &config.Config{
		PublicBaseURL: "http://localhost:8080",
		AllowOrigins:  []string{"http://localhost:8080"},
		JWTSigningKey: "test-signing-key-that-is-at-least-thirty-two-bytes",
		Audience:      "commands-gateway",
		AuthMode:      config.AuthModeDemo,
		StateBackend:  config.StateBackendMemory,
	}
	app, err := New(cfg)
	if err != nil {
		t.Fatalf("app init failed: %v", err)
	}
	t.Cleanup(func() { _ = app.Shutdown() })
	// /gateway/v1/health is deliberately public. Every route registered
	// after RequireUser must reject before body parsing, streaming or upgrade.
	endpoints := []struct{ method, path string }{
		{fiber.MethodGet, "/gateway/v1/devices"},
		{fiber.MethodGet, "/gateway/v1/devices/events"},
		{fiber.MethodGet, "/gateway/v1/usage"},
		{fiber.MethodPut, "/gateway/v1/devices/dev1/identity-key"},
		{fiber.MethodGet, "/gateway/v1/devices/dev1/identity-key"},
		{fiber.MethodPost, "/gateway/v1/shares/invites"},
		{fiber.MethodPost, "/gateway/v1/shares/invites/accept"},
		{fiber.MethodGet, "/gateway/v1/shares/devices/dev1/grants"},
		{fiber.MethodPost, "/gateway/v1/shares/grants/gr_1/revoke"},
		{fiber.MethodPost, "/gateway/v1/shares/grants/gr_1/leave"},
		{fiber.MethodPost, "/gateway/v1/sessions/s1/handshake/client-init"},
		{fiber.MethodGet, "/gateway/v1/sessions/s1/handshake/h1"},
		{fiber.MethodPost, "/gateway/v1/sessions/s1/handshake/agent-ack"},
		{fiber.MethodPost, "/gateway/v1/sessions/s1/messages"},
		{fiber.MethodPost, "/gateway/v1/sessions/s1/cancel"},
		{fiber.MethodGet, "/gateway/v1/sessions/s1/events"},
		{fiber.MethodGet, "/gateway/v1/agent/connect"},
		{fiber.MethodPost, "/gateway/v1/integrations/routes"},
		{fiber.MethodPut, "/gateway/v1/integrations/routes/rt_1"},
		{fiber.MethodDelete, "/gateway/v1/integrations/routes/rt_1"},
		{fiber.MethodGet, "/gateway/v1/integrations/routes"},
		{fiber.MethodPost, "/gateway/v1/integrations/routes/rt_1/rotate-token"},
		{fiber.MethodGet, "/gateway/v1/integrations/tunnel/connect"},
	}
	for _, token := range []string{"", "not-a-valid-token"} {
		label := "missing"
		if token != "" {
			label = "invalid"
		}
		for _, endpoint := range endpoints {
			t.Run(label+" "+endpoint.method+" "+endpoint.path, func(t *testing.T) {
				status, body := doJSON(t, app, endpoint.method, endpoint.path, nil, token)
				if status != fiber.StatusUnauthorized {
					t.Fatalf("expected 401 before endpoint handling, got %d body=%v", status, body)
				}
			})
		}
	}
}

func TestPublicIngressOptionsUsesHandlerCORS(t *testing.T) {
	cfg := &config.Config{
		Port:                        "8080",
		PublicBaseURL:               "http://localhost:8080",
		AllowOrigins:                []string{"https://gateway.example"},
		RedirectAllowlist:           []string{"http://localhost:61696/callback", "http://localhost:3000/callback", "urn:ietf:wg:oauth:2.0:oob"},
		FrontendURL:                 "https://example.com",
		JWTSigningKey:               "test-signing-key-that-is-at-least-thirty-two-bytes",
		AccessTokenTTL:              time.Hour,
		AuthCodeTTL:                 5 * time.Minute,
		RefreshTokenTTL:             24 * time.Hour,
		DemoTokenTTL:                time.Hour,
		Audience:                    "commands-gateway",
		StateBackend:                config.StateBackendMemory,
		AuthMode:                    config.AuthModeDemo,
		IngressRateWindowSeconds:    60,
		IngressGlobalLimitPerWindow: 1000,
		IngressIPLimitPerWindow:     1000,
		IngressRouteLimitPerWindow:  1000,
	}

	app, err := New(cfg)
	if err != nil {
		t.Fatalf("app init failed: %v", err)
	}

	req := httptest.NewRequest(http.MethodOptions, "/integrations/rt_11111111111111111111111111111111/tok_public", nil)
	req.Header.Set("Origin", "https://www.portwashingtonai.com")
	req.Header.Set("Access-Control-Request-Method", "POST")
	req.Header.Set("Access-Control-Request-Headers", "content-type, x-webchat-secret")

	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("app test failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != fiber.StatusNoContent {
		t.Fatalf("expected 204 for public ingress preflight, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://www.portwashingtonai.com" {
		t.Fatalf("expected dynamic allow origin, got %q", got)
	}
	if got := resp.Header.Get("Access-Control-Max-Age"); got != "86400" {
		t.Fatalf("expected public ingress max age, got %q", got)
	}
	if got := resp.Header.Get("Access-Control-Allow-Methods"); !strings.Contains(got, "PATCH") {
		t.Fatalf("expected handler-managed allow methods including PATCH, got %q", got)
	}
	if got := strings.ToLower(resp.Header.Get("Access-Control-Allow-Headers")); got != "content-type, x-webchat-secret" {
		t.Fatalf("expected requested allow headers to be echoed, got %q", got)
	}
}

func TestShutdownDoesNotCloseCallerOwnedStore(t *testing.T) {
	cfg := &config.Config{
		Port:                        "8080",
		PublicBaseURL:               "http://localhost:8080",
		AllowOrigins:                []string{"*"},
		RedirectAllowlist:           []string{"urn:ietf:wg:oauth:2.0:oob"},
		FrontendURL:                 "https://example.com",
		JWTSigningKey:               "test-signing-key-that-is-at-least-thirty-two-bytes",
		AccessTokenTTL:              time.Hour,
		AuthCodeTTL:                 5 * time.Minute,
		RefreshTokenTTL:             24 * time.Hour,
		DemoTokenTTL:                time.Hour,
		Audience:                    "commands-gateway",
		StateBackend:                config.StateBackendMemory,
		AuthMode:                    config.AuthModeDemo,
		IngressRateWindowSeconds:    60,
		IngressGlobalLimitPerWindow: 1000,
		IngressIPLimitPerWindow:     1000,
		IngressRouteLimitPerWindow:  1000,
	}
	store := &callerOwnedStore{StateStore: gateway.NewInMemoryStateStore()}
	fiberApp, err := NewWithGatewayOptions(cfg, gateway.HandlerOptions{Store: store})
	if err != nil {
		t.Fatalf("app init failed: %v", err)
	}
	if err := fiberApp.Shutdown(); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}
	if got := store.closeCalls.Load(); got != 0 {
		t.Fatalf("shutdown closed caller-owned store %d times", got)
	}
}

func TestShutdownDoesNotCloseCallerOwnedRedisMessageBus(t *testing.T) {
	cfg := &config.Config{
		Port: "8080", PublicBaseURL: "http://localhost:8080", AllowOrigins: []string{"*"},
		RedirectAllowlist: []string{"urn:ietf:wg:oauth:2.0:oob"}, FrontendURL: "https://example.com",
		JWTSigningKey: "test-signing-key-that-is-at-least-thirty-two-bytes", AccessTokenTTL: time.Hour,
		AuthCodeTTL: 5 * time.Minute, RefreshTokenTTL: 24 * time.Hour, DemoTokenTTL: time.Hour,
		Audience: "commands-gateway", StateBackend: config.StateBackendMemory, AuthMode: config.AuthModeDemo,
		IngressRateWindowSeconds: 60, IngressGlobalLimitPerWindow: 1000,
		IngressIPLimitPerWindow: 1000, IngressRouteLimitPerWindow: 1000,
	}
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: time.Millisecond, ReadTimeout: time.Millisecond, WriteTimeout: time.Millisecond})
	defer rdb.Close()
	bus := gateway.NewRedisMessageBus(rdb)
	fiberApp, err := NewWithGatewayOptions(cfg, gateway.HandlerOptions{Bus: bus})
	if err != nil {
		t.Fatalf("app init failed: %v", err)
	}
	if err := fiberApp.Shutdown(); err != nil {
		t.Fatalf("shutdown failed: %v", err)
	}
	closed := reflect.ValueOf(bus).Elem().FieldByName("closed").Bool()
	if closed {
		t.Fatal("shutdown closed caller-owned Redis message bus")
	}
	bus.Close()
}

func TestShutdownDrainsConnectedDeviceAndSessionSSE(t *testing.T) {
	cfg := &config.Config{
		Port:                        "8080",
		PublicBaseURL:               "http://localhost:8080",
		AllowOrigins:                []string{"*"},
		RedirectAllowlist:           []string{"urn:ietf:wg:oauth:2.0:oob"},
		FrontendURL:                 "https://example.com",
		JWTSigningKey:               "test-signing-key-that-is-at-least-thirty-two-bytes",
		AccessTokenTTL:              time.Hour,
		AuthCodeTTL:                 5 * time.Minute,
		RefreshTokenTTL:             24 * time.Hour,
		DemoTokenTTL:                time.Hour,
		Audience:                    "commands-gateway",
		StateBackend:                config.StateBackendMemory,
		AuthMode:                    config.AuthModeDemo,
		IngressRateWindowSeconds:    60,
		IngressGlobalLimitPerWindow: 1000,
		IngressIPLimitPerWindow:     1000,
		IngressRouteLimitPerWindow:  1000,
	}
	fiberApp, err := New(cfg)
	if err != nil {
		t.Fatalf("app init failed: %v", err)
	}
	issuer, err := jwt.NewManager(cfg.JWTSigningKey, cfg.PublicBaseURL, cfg.Audience)
	if err != nil {
		t.Fatalf("jwt init failed: %v", err)
	}
	token := issueTestToken(t, issuer, []string{"profile", "email"})

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- fiberApp.Listener(listener) }()
	baseURL := "http://" + listener.Addr().String()

	clientTransport := &http.Transport{DisableKeepAlives: true}
	defer clientTransport.CloseIdleConnections()
	client := &http.Client{Transport: clientTransport, Timeout: 2 * time.Second}
	doRequest := func(method, path string, payload map[string]any, want int) {
		t.Helper()
		var body io.Reader
		if payload != nil {
			raw, marshalErr := json.Marshal(payload)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			body = bytes.NewReader(raw)
		}
		req, requestErr := http.NewRequest(method, baseURL+path, body)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, requestErr := client.Do(req)
		if requestErr != nil {
			t.Fatalf("%s %s failed: %v", method, path, requestErr)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s %s: want %d, got %d body=%s", method, path, want, resp.StatusCode, raw)
		}
	}

	const (
		deviceID    = "shutdown-sse-device"
		sessionID   = "shutdown-sse-session"
		handshakeID = "shutdown-sse-handshake"
	)
	doRequest(http.MethodPut, "/gateway/v1/devices/"+deviceID+"/identity-key", map[string]any{
		"algorithm":  "ed25519",
		"public_key": "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=",
	}, http.StatusNoContent)
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("generate client nonce: %v", err)
	}
	doRequest(http.MethodPost, "/gateway/v1/sessions/"+sessionID+"/handshake/client-init", map[string]any{
		"device_id":                   deviceID,
		"handshake_id":                handshakeID,
		"client_ephemeral_public_key": base64.StdEncoding.EncodeToString(clientKey.PublicKey().Bytes()),
		"client_session_nonce":        base64.StdEncoding.EncodeToString(nonce),
	}, http.StatusAccepted)

	type liveStream struct {
		body   io.ReadCloser
		reader *bufio.Reader
	}
	openStream := func(path string) liveStream {
		t.Helper()
		req, requestErr := http.NewRequest(http.MethodGet, baseURL+path, nil)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, requestErr := (&http.Client{Transport: clientTransport}).Do(req)
		if requestErr != nil {
			t.Fatalf("open SSE %s: %v", path, requestErr)
		}
		if resp.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("open SSE %s: status=%d body=%s", path, resp.StatusCode, raw)
		}
		reader := bufio.NewReader(resp.Body)
		line, readErr := reader.ReadString('\n')
		if readErr != nil || line != ":connected\n" {
			resp.Body.Close()
			t.Fatalf("open SSE %s: first line=%q err=%v", path, line, readErr)
		}
		if line, readErr = reader.ReadString('\n'); readErr != nil || line != "\n" {
			resp.Body.Close()
			t.Fatalf("open SSE %s: terminator=%q err=%v", path, line, readErr)
		}
		return liveStream{body: resp.Body, reader: reader}
	}
	deviceStream := openStream("/gateway/v1/devices/events")
	defer deviceStream.body.Close()
	sessionStream := openStream("/gateway/v1/sessions/" + sessionID + "/events")
	defer sessionStream.body.Close()

	deviceEOF := make(chan error, 1)
	sessionEOF := make(chan error, 1)
	go func() { _, err := io.Copy(io.Discard, deviceStream.reader); deviceEOF <- err }()
	go func() { _, err := io.Copy(io.Discard, sessionStream.reader); sessionEOF <- err }()

	shutdownDone := make(chan error, 1)
	go func() { shutdownDone <- fiberApp.Shutdown() }()
	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatalf("shutdown failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		deviceStream.body.Close()
		sessionStream.body.Close()
		listener.Close()
		t.Fatal("Shutdown deadlocked behind connected SSE callbacks")
	}
	for name, done := range map[string]<-chan error{"device": deviceEOF, "session": sessionEOF} {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("%s SSE did not close after Shutdown", name)
		}
	}
	select {
	case <-serveDone:
	case <-time.After(time.Second):
		t.Fatal("listener did not stop after Shutdown")
	}
}

func issueTestToken(t *testing.T, jm *jwt.Manager, scopes []string) string {
	t.Helper()
	token, _, err := jm.IssueAccessToken("user-scope-test", "scope@example.com", "Scope Test", scopes, "demo", time.Hour)
	if err != nil {
		t.Fatalf("issue token failed: %v", err)
	}
	return token
}

func doJSON(t *testing.T, app *fiber.App, method, path string, payload map[string]any, token string) (int, map[string]any) {
	t.Helper()
	var raw []byte
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload failed: %v", err)
		}
		raw = encoded
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("app test failed: %v", err)
	}
	defer resp.Body.Close()

	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body == nil {
		body = map[string]any{}
	}
	return resp.StatusCode, body
}
