package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPublicWebhookOriginPolicy(t *testing.T) {
	cfg := shutdownBarrierTestConfig()
	cfg.PublicIngressBaseURL = "https://hooks.example.test"
	app, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Shutdown()
	path := "/integrations/rt_" + strings.Repeat("a", 32) + "/token"
	for _, tc := range []struct {
		host, method, path, mode, dest string
		status                         int
	}{
		{"hooks.example.test", "GET", "/console", "", "", 404},
		{"HOOKS.example.test:443", "GET", "/oauth/authorize", "", "", 404},
		{"hooks.example.test.", "GET", "/gateway/v1/devices", "", "", 404},
		{"hooks.example.test", "GET", "/readyz", "", "", 200},
		{"hooks.example.test", "OPTIONS", path, "cors", "empty", 204},
		{"api.example.test", "GET", "/console", "", "", 200},
		{"api.example.test", "OPTIONS", path, "cors", "empty", 204},
		{"api.example.test", "OPTIONS", path, "navigate", "document", 404},
		{"api.example.test", "OPTIONS", path, "no-cors", "script", 404},
		{"api.example.test", "GET", path, "same-origin", "serviceworker", 403},
		{"hooks.example.test", "GET", path, "same-origin", "serviceworker", 403},
		{"hooks.example.test", "GET", "/integrations/missing", "", "", 404},
	} {
		req := httptest.NewRequest(tc.method, "https://"+tc.host+tc.path, nil)
		if tc.mode != "" {
			req.Header.Set("Sec-Fetch-Mode", tc.mode)
			req.Header.Set("Sec-Fetch-Dest", tc.dest)
			req.Header.Set("Origin", "https://widget.example.test")
		}
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Errorf("%+v: got %d", tc, resp.StatusCode)
		}
		if strings.HasPrefix(tc.path, "/integrations/") && (resp.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "sandbox")) {
			t.Errorf("missing policy for %+v", tc)
		}
	}
}

func TestRejectedIngressDoesNotSpendGlobalAllowance(t *testing.T) {
	cfg := shutdownBarrierTestConfig()
	cfg.ProxyHeader = "X-Real-IP"
	cfg.TrustedProxyIPs = []string{"127.0.0.1"}
	cfg.IngressRateWindowSeconds = 86400
	cfg.IngressGlobalLimitPerWindow = 2
	cfg.IngressIPLimitPerWindow = 1
	cfg.IngressRouteLimitPerWindow = 1
	app, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	listener, done := listenForShutdownBarrierTest(t, app)
	defer func() { _ = app.Shutdown(); waitForServeExit(t, done) }()
	client := &http.Client{Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	a, b, c := "rt_"+strings.Repeat("a", 32), "rt_"+strings.Repeat("b", 32), "rt_"+strings.Repeat("c", 32)
	for _, tc := range []struct {
		ip, id string
		status int
	}{
		{"192.0.2.1", a, 204}, {"192.0.2.1", b, 429}, {"192.0.2.2", a, 429},
		{"192.0.2.3", "invalid", 404}, {"192.0.2.4", b, 204}, {"192.0.2.5", c, 429},
	} {
		req, err := http.NewRequest("OPTIONS", "http://"+listener.Addr().String()+"/integrations/"+tc.id+"/token", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Real-IP", tc.ip)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%+v: got status %d, headers %v", tc, resp.StatusCode, resp.Header)
		}
	}
}
