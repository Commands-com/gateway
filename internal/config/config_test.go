package config

import (
	"strings"
	"testing"
	"time"
)

func TestValidateRequiresJWTSigningKey(t *testing.T) {
	cfg := &Config{
		AuthMode:                    AuthModeDemo,
		StateBackend:                StateBackendMemory,
		NodeID:                      "test",
		OAuthDefaultClientID:        "client",
		OAuthClientName:             "name",
		OAuthRedirectURIs:           []string{"http://localhost/cb"},
		IngressRateWindowSeconds:    60,
		IngressGlobalLimitPerWindow: 100,
		IngressIPLimitPerWindow:     50,
		IngressRouteLimitPerWindow:  25,
		IdempotencyTTLSeconds:       300,
		DynamoDBUpdateInterval:      1000,
		TransportTokenTTL:           time.Hour,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for missing JWT signing key")
	}
}

func TestValidateRequiresMinKeyLength(t *testing.T) {
	cfg := &Config{
		JWTSigningKey:               "short",
		AuthMode:                    AuthModeDemo,
		StateBackend:                StateBackendMemory,
		NodeID:                      "test",
		OAuthDefaultClientID:        "client",
		OAuthClientName:             "name",
		OAuthRedirectURIs:           []string{"http://localhost/cb"},
		IngressRateWindowSeconds:    60,
		IngressGlobalLimitPerWindow: 100,
		IngressIPLimitPerWindow:     50,
		IngressRouteLimitPerWindow:  25,
		IdempotencyTTLSeconds:       300,
		DynamoDBUpdateInterval:      1000,
		TransportTokenTTL:           time.Hour,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for short JWT signing key")
	}
}

func TestValidateAcceptsValidConfig(t *testing.T) {
	cfg := &Config{
		JWTSigningKey:               "this-is-a-valid-signing-key-with-32b",
		AuthMode:                    AuthModeDemo,
		StateBackend:                StateBackendMemory,
		NodeID:                      "test-node",
		OAuthDefaultClientID:        "client-id",
		OAuthClientName:             "Test App",
		OAuthRedirectURIs:           []string{"http://localhost/cb"},
		IngressRateWindowSeconds:    60,
		IngressGlobalLimitPerWindow: 100,
		IngressIPLimitPerWindow:     50,
		IngressRouteLimitPerWindow:  25,
		IdempotencyTTLSeconds:       300,
		DynamoDBUpdateInterval:      1000,
		TransportTokenTTL:           time.Hour,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	cfg.ProxyHeader = "X-Real-IP"
	cfg.TrustedProxyIPs = []string{"127.0.0.1", "::1", "192.0.2.0/24"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid trusted proxies: %v", err)
	}
	cfg.TrustedProxyIPs = []string{"proxy.example.invalid"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("accepted a proxy hostname instead of a fixed IP or CIDR")
	}
}

func TestProxyAndListenerConfiguration(t *testing.T) {
	t.Setenv("AUTH_MODE", "demo")
	t.Setenv("DEMO_AUTH_DISABLED", "false")
	t.Setenv("JWT_SIGNING_KEY", "synthetic-configuration-test-key-32-bytes")
	t.Setenv("STATE_BACKEND", "memory")
	t.Setenv("GATEWAY_USAGE_TABLE_NAME", "")
	t.Setenv("PROXY_HEADER", "")
	t.Setenv("TRUSTED_PROXY_IPS", "")
	t.Setenv("BIND_ADDRESS", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BindAddress != "127.0.0.1" {
		t.Fatalf("default bind address = %q", cfg.BindAddress)
	}
	for _, pair := range [][2]string{{"X-Real-IP", ""}, {"", "127.0.0.1"}} {
		t.Setenv("PROXY_HEADER", pair[0])
		t.Setenv("TRUSTED_PROXY_IPS", pair[1])
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "PROXY_HEADER") || !strings.Contains(err.Error(), "TRUSTED_PROXY_IPS") {
			t.Fatalf("incomplete proxy settings %q: %v", pair, err)
		}
	}
	t.Setenv("BIND_ADDRESS", "::1")
	t.Setenv("PROXY_HEADER", "X-Real-IP")
	t.Setenv("TRUSTED_PROXY_IPS", "0:0:0:0:0:0:0:1, 2001:0DB8:0:0:0:0:0:4, 192.0.2.0/24")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BindAddress != "::1" || strings.Join(cfg.TrustedProxyIPs, ",") != "::1,2001:db8::4,192.0.2.0/24" {
		t.Fatalf("bind = %q, proxies = %q", cfg.BindAddress, cfg.TrustedProxyIPs)
	}
	t.Setenv("BIND_ADDRESS", "127.0.0.1:8080")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "BIND_ADDRESS") {
		t.Fatalf("invalid bind address accepted: %v", err)
	}
}

func TestValidateTransportTokenTTLLeavesRenewalHeadroom(t *testing.T) {
	cfg := &Config{
		JWTSigningKey:               "this-is-a-valid-signing-key-with-32b",
		AuthMode:                    AuthModeDemo,
		StateBackend:                StateBackendMemory,
		NodeID:                      "test-node",
		OAuthDefaultClientID:        "client-id",
		OAuthClientName:             "Test App",
		OAuthRedirectURIs:           []string{"http://localhost/cb"},
		IngressRateWindowSeconds:    60,
		IngressGlobalLimitPerWindow: 100,
		IngressIPLimitPerWindow:     50,
		IngressRouteLimitPerWindow:  25,
		IdempotencyTTLSeconds:       300,
		DynamoDBUpdateInterval:      1000,
		TransportTokenTTL:           MinimumTransportTokenTTL - time.Second,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected transport TTL without bounded-write renewal headroom to fail")
	}
	cfg.TransportTokenTTL = MinimumTransportTokenTTL
	if err := cfg.Validate(); err != nil {
		t.Fatalf("minimum safe transport TTL should validate: %v", err)
	}
}

func TestValidateRejectsRedisWithoutURL(t *testing.T) {
	cfg := &Config{
		JWTSigningKey:               "this-is-a-valid-signing-key-with-32b",
		AuthMode:                    AuthModeDemo,
		StateBackend:                StateBackendRedis,
		NodeID:                      "test-node",
		OAuthDefaultClientID:        "client-id",
		OAuthClientName:             "Test App",
		OAuthRedirectURIs:           []string{"http://localhost/cb"},
		IngressRateWindowSeconds:    60,
		IngressGlobalLimitPerWindow: 100,
		IngressIPLimitPerWindow:     50,
		IngressRouteLimitPerWindow:  25,
		IdempotencyTTLSeconds:       300,
		DynamoDBUpdateInterval:      1000,
		TransportTokenTTL:           time.Hour,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for redis without REDIS_URL")
	}
}

func TestValidateRejectsDynamoUsageSnapshotsWithoutRedisJournal(t *testing.T) {
	cfg := &Config{
		JWTSigningKey:               "this-is-a-valid-signing-key-with-32b",
		AuthMode:                    AuthModeDemo,
		StateBackend:                StateBackendMemory,
		NodeID:                      "test-node",
		OAuthDefaultClientID:        "client-id",
		OAuthClientName:             "Test App",
		OAuthRedirectURIs:           []string{"http://localhost/cb"},
		IngressRateWindowSeconds:    60,
		IngressGlobalLimitPerWindow: 100,
		IngressIPLimitPerWindow:     50,
		IngressRouteLimitPerWindow:  25,
		IdempotencyTTLSeconds:       300,
		DynamoDBUpdateInterval:      1000,
		TransportTokenTTL:           time.Hour,
		GatewayUsageTableName:       "gateway-usage",
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("durable usage snapshots without the Redis refund journal must fail startup")
	}
	cfg.RedisURL = "redis://localhost:6379/0"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("durable usage snapshots with Redis journal should validate: %v", err)
	}
}

func TestValidateRejectsUnsupportedStateBackend(t *testing.T) {
	cfg := &Config{
		JWTSigningKey:               "this-is-a-valid-signing-key-with-32b",
		AuthMode:                    AuthModeDemo,
		StateBackend:                "dynamodb",
		NodeID:                      "test-node",
		OAuthDefaultClientID:        "client-id",
		OAuthClientName:             "Test App",
		OAuthRedirectURIs:           []string{"http://localhost/cb"},
		IngressRateWindowSeconds:    60,
		IngressGlobalLimitPerWindow: 100,
		IngressIPLimitPerWindow:     50,
		IngressRouteLimitPerWindow:  25,
		IdempotencyTTLSeconds:       300,
		DynamoDBUpdateInterval:      1000,
		TransportTokenTTL:           time.Hour,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for unsupported state backend")
	}
}

func TestValidateRejectsFirebaseWithoutProjectID(t *testing.T) {
	cfg := &Config{
		JWTSigningKey:               "this-is-a-valid-signing-key-with-32b",
		AuthMode:                    AuthModeFirebase,
		StateBackend:                StateBackendMemory,
		NodeID:                      "test-node",
		OAuthDefaultClientID:        "client-id",
		OAuthClientName:             "Test App",
		OAuthRedirectURIs:           []string{"http://localhost/cb"},
		IngressRateWindowSeconds:    60,
		IngressGlobalLimitPerWindow: 100,
		IngressIPLimitPerWindow:     50,
		IngressRouteLimitPerWindow:  25,
		IdempotencyTTLSeconds:       300,
		DynamoDBUpdateInterval:      1000,
		TransportTokenTTL:           time.Hour,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for firebase without project ID")
	}
}

func TestValidateRejectsOIDCWithoutIssuer(t *testing.T) {
	cfg := &Config{
		JWTSigningKey:               "this-is-a-valid-signing-key-with-32b",
		AuthMode:                    AuthModeOIDC,
		StateBackend:                StateBackendMemory,
		NodeID:                      "test-node",
		OAuthDefaultClientID:        "client-id",
		OAuthClientName:             "Test App",
		OAuthRedirectURIs:           []string{"http://localhost/cb"},
		IngressRateWindowSeconds:    60,
		IngressGlobalLimitPerWindow: 100,
		IngressIPLimitPerWindow:     50,
		IngressRouteLimitPerWindow:  25,
		IdempotencyTTLSeconds:       300,
		DynamoDBUpdateInterval:      1000,
		TransportTokenTTL:           time.Hour,
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for OIDC without issuer")
	}
}

func TestValidateCancelGraceMustExceedCatchup(t *testing.T) {
	base := func() *Config {
		return &Config{
			JWTSigningKey:               "this-is-a-valid-signing-key-with-32b",
			AuthMode:                    AuthModeDemo,
			StateBackend:                StateBackendMemory,
			NodeID:                      "test-node",
			OAuthDefaultClientID:        "client-id",
			OAuthClientName:             "Test App",
			OAuthRedirectURIs:           []string{"http://localhost/cb"},
			IngressRateWindowSeconds:    60,
			IngressGlobalLimitPerWindow: 100,
			IngressIPLimitPerWindow:     50,
			IngressRouteLimitPerWindow:  25,
			IdempotencyTTLSeconds:       300,
			DynamoDBUpdateInterval:      1000,
			TransportTokenTTL:           time.Hour,
		}
	}

	cfg := base()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.SSECatchupInterval != DefaultSSECatchupIntervalSeconds*time.Second || cfg.SessionCancelGrace != DefaultSessionCancelGraceSeconds*time.Second {
		t.Fatalf("zero values must take the defaults, got catchup=%s grace=%s", cfg.SSECatchupInterval, cfg.SessionCancelGrace)
	}
	if cfg.SessionCancelGrace <= cfg.SSECatchupInterval {
		t.Fatalf("default grace must exceed the catch-up interval: grace=%s catchup=%s", cfg.SessionCancelGrace, cfg.SSECatchupInterval)
	}

	cfg = base()
	cfg.SSECatchupInterval = 20 * time.Second
	cfg.SessionCancelGrace = 20 * time.Second
	if err := cfg.Validate(); err == nil {
		t.Fatalf("grace == catch-up must be rejected")
	}
	cfg = base()
	cfg.SSECatchupInterval = 20 * time.Second
	cfg.SessionCancelGrace = 10 * time.Second
	if err := cfg.Validate(); err == nil {
		t.Fatalf("grace < catch-up must be rejected")
	}
	cfg = base()
	cfg.SSECatchupInterval = 20 * time.Second
	cfg.SessionCancelGrace = 21 * time.Second
	if err := cfg.Validate(); err != nil {
		t.Fatalf("grace > catch-up must be accepted: %v", err)
	}
}

// Review hardening round 4 (P1 #4): RETAINED_GUARD_TTL_SECONDS defaults to
// 24h and must be >= IDEMPOTENCY_TTL_SECONDS.
func TestValidateRetainedGuardTTL(t *testing.T) {
	base := func() *Config {
		return &Config{
			JWTSigningKey:               "this-is-a-valid-signing-key-with-32b",
			AuthMode:                    AuthModeDemo,
			StateBackend:                StateBackendMemory,
			NodeID:                      "test-node",
			OAuthDefaultClientID:        "client-id",
			OAuthClientName:             "Test App",
			OAuthRedirectURIs:           []string{"http://localhost/cb"},
			IngressRateWindowSeconds:    60,
			IngressGlobalLimitPerWindow: 100,
			IngressIPLimitPerWindow:     50,
			IngressRouteLimitPerWindow:  25,
			IdempotencyTTLSeconds:       300,
			DynamoDBUpdateInterval:      1000,
			TransportTokenTTL:           time.Hour,
		}
	}

	// The active request guard must outlive the complete bounded relay path;
	// values accepted by older releases (as low as 30s) could expire before a
	// 32s cross-node ACK wait completed.
	cfg := base()
	cfg.IdempotencyTTLSeconds = MinimumIdempotencyTTLSeconds - 1
	if err := cfg.Validate(); err == nil {
		t.Fatalf("idempotency TTL below the active-request minimum must be rejected")
	}

	// Zero takes the 24h default (>= idempotency).
	cfg = base()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.RetainedGuardTTLSeconds != DefaultRetainedGuardTTLSeconds {
		t.Fatalf("zero must take the default %d, got %d", DefaultRetainedGuardTTLSeconds, cfg.RetainedGuardTTLSeconds)
	}
	if cfg.RetainedGuardTTLSeconds < cfg.IdempotencyTTLSeconds {
		t.Fatalf("default retained-guard TTL must be >= idempotency TTL")
	}

	// A value below the idempotency window is rejected.
	cfg = base()
	cfg.IdempotencyTTLSeconds = 600
	cfg.RetainedGuardTTLSeconds = 300
	if err := cfg.Validate(); err == nil {
		t.Fatalf("retained-guard TTL below idempotency TTL must be rejected")
	}

	// Equal is accepted.
	cfg = base()
	cfg.IdempotencyTTLSeconds = 300
	cfg.RetainedGuardTTLSeconds = 300
	if err := cfg.Validate(); err != nil {
		t.Fatalf("retained-guard TTL == idempotency TTL must be accepted: %v", err)
	}
}
