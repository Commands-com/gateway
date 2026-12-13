package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"

	"oss-commands-gateway/internal/config"
	"oss-commands-gateway/internal/gateway"
)

func TestDurableUsageRequiresReachableJournal(t *testing.T) {
	for _, backend := range []config.StateBackend{config.StateBackendMemory, config.StateBackendRedis} {
		t.Run(string(backend), func(t *testing.T) {
			cfg := shutdownBarrierTestConfig()
			cfg.StateBackend = backend
			cfg.GatewayUsageTableName = "usage-fixture"
			// A nonexistent local socket cannot resolve to a developer's Redis.
			cfg.RedisURL = "unix://" + t.TempDir() + "/missing.sock"
			app, err := New(cfg)
			if app != nil {
				_ = app.Shutdown()
			}
			if err == nil || !strings.Contains(err.Error(), "ping failed") {
				t.Fatalf("expected refusal to start without a refund journal, got %v", err)
			}
		})
	}
}

func TestMemoryWithConfiguredRedisRequiresSharedState(t *testing.T) {
	cfg := shutdownBarrierTestConfig()
	cfg.StateBackend = config.StateBackendMemory
	cfg.RedisURL = "unix://" + t.TempDir() + "/missing.sock"
	app, err := New(cfg)
	if app != nil {
		_ = app.Shutdown()
		t.Fatal("started with disconnected shared OAuth and message bus")
	}
	if err == nil || !strings.Contains(err.Error(), "ping failed") {
		t.Fatalf("missing Redis startup error: %v", err)
	}
}

func TestProxyClientAddressesHaveSeparateOAuthLimits(t *testing.T) {
	for _, tc := range []struct {
		name    string
		proxies []string
		want    int
	}{
		{"trusted", []string{"127.0.0.1"}, 200},
		{"untrusted", []string{"192.0.2.10"}, 429},
		{"direct", nil, 429},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := shutdownBarrierTestConfig()
			cfg.ProxyHeader = "X-Real-IP"
			cfg.TrustedProxyIPs = tc.proxies
			app, err := New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			listener, done := listenForShutdownBarrierTest(t, app)
			defer func() { _ = app.Shutdown(); waitForServeExit(t, done) }()
			client := &http.Client{Timeout: 2 * time.Second}
			defer client.CloseIdleConnections()
			request := func(ip string) int {
				t.Helper()
				req, err := http.NewRequest("POST", "http://"+listener.Addr().String()+"/oauth/token/revoke", nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("X-Real-IP", ip)
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				return resp.StatusCode
			}
			for range 30 {
				if got := request("192.0.2.1"); got != 200 {
					t.Fatalf("unexpected response %d", got)
				}
			}
			if got := request("192.0.2.1"); got != 429 {
				t.Fatalf("expected rate limit, got %d", got)
			}
			if got := request("192.0.2.2"); got != tc.want {
				t.Fatalf("changed header: got %d want %d", got, tc.want)
			}
		})
	}
}

func TestHydrationFailureStopsStartup(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer stub.Close()
	db := dynamodb.NewFromConfig(aws.Config{
		BaseEndpoint: aws.String(stub.URL), Region: "us-east-1", RetryMaxAttempts: 1,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, nil
		}),
	})
	cfg := shutdownBarrierTestConfig()
	cfg.GatewayIntegrationRoutesTableName = "routes"
	app, err := NewWithGatewayOptions(cfg, gateway.HandlerOptions{DynamoClient: db})
	if app != nil {
		_ = app.Shutdown()
		t.Fatal("served a partially restored store")
	}
	if err == nil || !strings.Contains(err.Error(), "hydrate routes") {
		t.Fatalf("expected route hydration failure, got %v", err)
	}
}
