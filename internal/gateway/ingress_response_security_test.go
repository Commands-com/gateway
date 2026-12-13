package gateway

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/config"
)

func checkIngressBrowserPolicy(t *testing.T, headers http.Header) {
	t.Helper()
	for name, want := range map[string]string{
		"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; sandbox",
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Cache-Control":           "no-store",
		"Referrer-Policy":         "no-referrer",
	} {
		if values := headers.Values(name); len(values) != 1 || values[0] != want {
			t.Errorf("%s = %v, want %q", name, values, want)
		}
	}
}

func ingressReply(t *testing.T, reply *tunnelResponse) (int, http.Header, string) {
	t.Helper()
	app := fiber.New()
	app.Get("/integrations/test", PublicIngressSecurityHeaders, func(c fiber.Ctx) error {
		return sendPublicIngressResponse(c, reply, false)
	})
	resp, err := app.Test(httptest.NewRequest("GET", "/integrations/test", nil))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	checkIngressBrowserPolicy(t, resp.Header)
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, string(body)
}

func TestIngressTunnelResponseHeadersAndMedia(t *testing.T) {
	for _, tc := range []struct {
		media  string
		inline bool
	}{
		{"application/json; charset=utf-8", true},
		{"application/problem+json", true},
		{"text/plain", true},
		{"text/event-stream", true},
		{"text/HTML; charset=UTF-8", false},
		{"image/svg+xml", false},
		{"application/javascript", false},
		{"application/javascript+json", false},
		{"text/ecmascript", false},
		{"text/plain, text/html", false},
		{"application/xhtml+xml", false},
	} {
		t.Run(tc.media, func(t *testing.T) {
			status, headers, body := ingressReply(t, &tunnelResponse{
				Status: 201, BodyBase64: base64.StdEncoding.EncodeToString([]byte("data")),
				Headers: [][]string{
					{"Content-Type", tc.media}, {"Content-Disposition", "inline"},
					{"Service-Worker-Allowed", "/"}, {"Content-Security-Policy", "sandbox allow-forms"},
					{"X-Frame-Options", "SAMEORIGIN"}, {"X-Content-Type-Options", "ignored"},
					{"Clear-Site-Data", "ignored"}, {"Refresh", "1"}, {"sEt-cOoKiE", "ignored"},
					{"Connection", "close"}, {"X-Bad:Name", "ignored"}, {"X-Bad Name", "ignored"},
					{"X-Control", "value\x00"}, {"X-Invalid", "value\r\n"}, {"X-Valid-1", "kept"},
				},
			})
			if status != 201 || body != "data" || headers.Get("X-Valid-1") != "kept" {
				t.Fatalf("valid data lost: %d %v %q", status, headers, body)
			}
			for _, blocked := range []string{"Set-Cookie", "Service-Worker-Allowed", "Clear-Site-Data", "Refresh", "X-Bad", "X-Control", "X-Invalid"} {
				if headers.Get(blocked) != "" {
					t.Errorf("unexpected header %s", blocked)
				}
			}
			wantType, wantDisposition := "application/octet-stream", "attachment"
			if tc.inline {
				wantType, wantDisposition = tc.media, ""
			}
			if headers.Get("Content-Type") != wantType || headers.Get("Content-Disposition") != wantDisposition {
				t.Errorf("unexpected media response %v", headers)
			}
		})
	}
	_, headers, _ := ingressReply(t, &tunnelResponse{Status: 200, Headers: [][]string{{"Content-Type", "text/html"}, {"content-type", "text/plain"}}, BodyBase64: "eA=="})
	if headers.Get("Content-Disposition") != "attachment" {
		t.Fatal("ambiguous media types must remain downloads")
	}
}

func TestIngressInvalidRepliesFailBeforeForwarding(t *testing.T) {
	for _, reply := range []*tunnelResponse{
		{Status: 0, BodyBase64: "eA=="}, {Status: 100, BodyBase64: "eA=="}, {Status: 199},
		{Status: 600, BodyBase64: "eA=="}, {Status: 200, BodyBase64: "invalid body"},
	} {
		reply.Headers = [][]string{{"X-Relay", "test"}}
		status, headers, body := ingressReply(t, reply)
		if status != 502 || headers.Get("X-Relay") != "" || body == "x" {
			t.Errorf("invalid reply forwarded for %d: %d %v %q", reply.Status, status, headers, body)
		}
	}
}

func TestIngressDeniesServiceWorkerFetchBeforeDispatch(t *testing.T) {
	app := fiber.New()
	app.Get("/integrations/test", PublicIngressSecurityHeaders, func(c fiber.Ctx) error { return c.SendStatus(204) })
	for k, v := range map[string]string{"Service-Worker": "script", "Sec-Fetch-Dest": "serviceworker"} {
		req := httptest.NewRequest("GET", "/integrations/test", nil)
		req.Header.Set(k, v)
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Fatalf("%s returned %d", k, resp.StatusCode)
		}
		checkIngressBrowserPolicy(t, resp.Header)
	}
}

type captureIngressBus struct {
	MessageBus
	received chan TunnelRequestMessage
}

func (b *captureIngressBus) PublishTunnelRequest(ctx context.Context, routeID string, req TunnelRequestMessage) error {
	b.received <- req
	return b.PublishTunnelResponse(ctx, req.RequestID, TunnelResponseMessage{RequestID: req.RequestID, RouteID: routeID, Status: 204})
}

func TestIngressRetainsHTTPFrameAfterRequestBuffersReused(t *testing.T) {
	bus := &captureIngressBus{MessageBus: NewInMemoryMessageBus(), received: make(chan TunnelRequestMessage, 1)}
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory}, HandlerOptions{Bus: bus})
	defer h.Close()
	ctx := context.Background()
	id := "rt_0123456789abcdef0123456789abcdef"
	const token = "test"
	if err := h.store.SaveIntegrationRoute(ctx, &integrationRoute{RouteID: id, DeviceID: "device", OwnerUID: "owner", TokenCurrentHash: hashRouteToken(token)}); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := h.store.ClaimRouteActivation(ctx, id, h.nodeID, "device", "lease", time.Minute); err != nil || !ok {
		t.Fatalf("claim %v %v", ok, err)
	}
	if ok, err := h.store.SetRouteActivationStatus(ctx, id, h.nodeID, "device", "lease", "active", time.Now().UTC().Format(time.RFC3339Nano)); err != nil || !ok {
		t.Fatalf("activate %v %v", ok, err)
	}
	app := fiber.New()
	app.Get("/integrations/:route_id/:route_token", func(c fiber.Ctx) error {
		err := h.HandlePublicIngress(c)
		// Force the same pooled buffers to change before inspecting the bus copy.
		clear(c.Request().Header.RequestURI())
		clear(c.Request().URI().Host())
		clear(c.Request().URI().Path())
		clear(c.Request().URI().QueryString())
		return err
	})
	path := "/integrations/" + id + "/" + token
	target := path + "?id=5"
	req := httptest.NewRequest("GET", target, nil)
	req.Host = "hooks.example:8080"
	resp, err := app.Test(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("ingress status %d", resp.StatusCode)
	}
	frame := <-bus.received
	if frame.RouteID != id || frame.Scheme != "http" || frame.Host != "hooks.example" ||
		frame.RawTarget != target || frame.Path != path || frame.Query != "id=5" ||
		frame.ExternalURL != "http://hooks.example:8080"+target {
		t.Fatalf("unexpected retained frame %+v", frame)
	}
}

func TestIngressRotationHonorsOriginalExpiryAndOrigin(t *testing.T) {
	const origin = "https://hooks.example"
	h := NewHandler(&config.Config{StateBackend: config.StateBackendMemory, PublicBaseURL: "https://gateway.example", PublicIngressBaseURL: origin})
	defer h.Close()
	app := newGatewayIntegrationTestApp(h)
	key, _ := testEd25519Identity("owner1")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(key), "owner1", "owner@example.com", 204)
	for _, remaining := range []time.Duration{-time.Hour, time.Minute} {
		created := mustDoJSON(t, app, "POST", "/gateway/v1/integrations/routes", map[string]any{
			"device_id": "devowner1", "interface_type": "webchat", "token_auth_mode": "path",
		}, "owner1", "owner@example.com", 201)
		id := created["route"].(map[string]any)["route_id"].(string)
		old := created["route_token"].(string)
		ctx := context.Background()
		expiry := time.Now().UTC().Add(remaining).Format(time.RFC3339)
		if _, err := h.store.UpdateIntegrationRoute(ctx, id, func(r *integrationRoute) error {
			r.TokenExpiresAt = expiry
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		rotated := mustDoJSON(t, app, "POST", "/gateway/v1/integrations/routes/"+id+"/rotate-token", map[string]any{
			"grace_seconds": 300,
		}, "owner1", "owner@example.com", 200)
		for _, result := range []map[string]any{created, rotated} {
			if !strings.HasPrefix(result["public_url"].(string), origin+"/integrations/"+id+"/") {
				t.Fatalf("unexpected public origin")
			}
		}
		route, found, err := h.store.GetIntegrationRoute(ctx, id)
		if err != nil || !found {
			t.Fatalf("missing route %v", err)
		}
		if !constantTimeRouteTokenMatch(route, rotated["route_token"].(string), time.Now()) {
			t.Error("new token not accepted")
		}
		if remaining < 0 {
			if route.TokenPreviousHash != "" || route.TokenPreviousExpiresAt != "" || constantTimeRouteTokenMatch(route, old, time.Now()) {
				t.Error("expired token received grace")
			}
		} else if route.TokenPreviousExpiresAt != expiry || !constantTimeRouteTokenMatch(route, old, time.Now()) {
			t.Error("grace must end at the old token's original expiry")
		}
	}
}
