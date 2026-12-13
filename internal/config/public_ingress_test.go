package config

import (
	"strings"
	"testing"
)

func TestRailwayPublicProxyRequired(t *testing.T) {
	t.Setenv("RAILWAY_PUBLIC_DOMAIN", "example.up.railway.app")
	t.Setenv("PUBLIC_BASE_URL", "https://api.example.test")
	t.Setenv("PUBLIC_INGRESS_BASE_URL", "https://hooks.example.test")
	t.Setenv("AUTH_MODE", "demo")
	t.Setenv("DEMO_AUTH_DISABLED", "false")
	t.Setenv("JWT_SIGNING_KEY", "synthetic-configuration-test-key-32-bytes")
	t.Setenv("STATE_BACKEND", "memory")
	t.Setenv("GATEWAY_USAGE_TABLE_NAME", "")
	t.Setenv("PROXY_HEADER", "")
	t.Setenv("TRUSTED_PROXY_IPS", "")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "TRUSTED_PROXY_IPS") {
		t.Fatal("unconfigured public proxy accepted", err)
	}
	t.Setenv("PROXY_HEADER", "X-Real-IP")
	t.Setenv("TRUSTED_PROXY_IPS", "192.0.2.5")
	cfg, err := Load()
	if err != nil || cfg.IngressBaseURL() != "https://hooks.example.test" {
		t.Fatal("dedicated origin", err)
	}
	for _, bad := range []string{"http://hooks.example.test", "https://user@hooks.example.test", "https://api.example.test", "https://api.example.test.:9443", "https://hooks.example.test/path", "https://hooks.example.test?test=1", "https://hooks.example.test#fragment"} {
		cfg.PublicIngressBaseURL = bad
		if _, err := cfg.IngressHostname(); err == nil {
			t.Fatalf("invalid origin %q", bad)
		}
	}
	cfg.PublicIngressBaseURL = ""
	if cfg.IngressBaseURL() != cfg.PublicBaseURL {
		t.Fatal("unexpected default webhook URL")
	}
}
