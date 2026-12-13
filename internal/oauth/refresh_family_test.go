package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
	"oss-commands-gateway/internal/jwt"
)

// Gateway conformance tests flush TEST_REDIS_URL in a different Go package.
// Use a separate database so go test ./... can run both packages in parallel.
func oauthTestRedis(t *testing.T) *redis.Client {
	t.Helper()
	endpoint := os.Getenv("TEST_OAUTH_REDIS_URL")
	if endpoint == "" {
		if os.Getenv("CI") == "true" || os.Getenv("CI") == "1" {
			t.Fatal("TEST_OAUTH_REDIS_URL is required in CI")
		}
		t.Skip("set TEST_OAUTH_REDIS_URL to a disposable Redis instance")
	}
	if endpoint == os.Getenv("TEST_REDIS_URL") {
		t.Fatal("use a separate OAuth test database")
	}
	options, err := redis.ParseURL(endpoint)
	if err != nil {
		t.Fatal("invalid TEST_OAUTH_REDIS_URL")
	}
	client := redis.NewClient(options)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestRefreshFamilyLifecycle(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		s := newMemoryStore()
		defer s.close()
		exerciseRefreshFamily(t, s, s)
	})
	t.Run("redis", func(t *testing.T) {
		domain := uuid.NewString()
		exerciseRefreshFamily(t, newRedisStore(oauthTestRedis(t), domain), newRedisStore(oauthTestRedis(t), domain))
	})
}

func exerciseRefreshFamily(t *testing.T, a, b OAuthStore) {
	t.Helper()
	const ttl = time.Minute
	// Both nodes have already resolved the same active credential before
	// either one commits. Only one can advance the head; replay must retire it.
	initial := refreshTokenRecord{FamilyID: "parallel", ClientID: "client"}
	if err := a.putRefreshToken("first", initial, ttl); err != nil {
		t.Fatal(err)
	}
	rec, ok, err := b.getRefreshFamily("first")
	if err != nil || !ok {
		t.Fatalf("lookup: %v, %v", ok, err)
	}
	type result struct {
		rotated bool
		err     error
	}
	start := make(chan struct{})
	outcomes := make(chan result, 2)
	for replacement, store := range map[string]OAuthStore{"next-a": a, "next-b": b} {
		go func() {
			<-start
			rotated, err := store.rotateRefreshToken("first", replacement, rec, ttl)
			outcomes <- result{rotated, err}
		}()
	}
	close(start)
	one, two := <-outcomes, <-outcomes
	if one.err != nil || two.err != nil || one.rotated == two.rotated {
		t.Fatalf("rotations: %+v, %+v", one, two)
	}
	for _, token := range []string{"next-a", "next-b", "first"} {
		if _, ok, err := a.getRefreshFamily(token); err != nil || ok {
			t.Fatalf("family survived replay: %v, %v", ok, err)
		}
	}
	// Exercise both orderings of a revocation racing with a refresh that
	// already has its family in hand.
	for _, revokeFirst := range []bool{false, true} {
		family := uuid.NewString()
		if err := a.putRefreshToken(family, refreshTokenRecord{FamilyID: family}, ttl); err != nil {
			t.Fatal(err)
		}
		current, ok, err := a.getRefreshFamily(family)
		if err != nil || !ok {
			t.Fatal("missing current grant")
		}
		if revokeFirst {
			if err := b.revokeRefreshFamily(family); err != nil {
				t.Fatal(err)
			}
		}
		rotated, err := a.rotateRefreshToken(family, "new-"+family, current, ttl)
		if err != nil || rotated == revokeFirst {
			t.Fatalf("rotation after revoke=%v: %v, %v", revokeFirst, rotated, err)
		}
		if err := b.revokeRefreshFamily(family); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := a.getRefreshFamily("new-" + family); err != nil || ok {
			t.Fatal("rotation escaped revocation")
		}
	}

	// Resolve the family on two nodes, then race the actual commits. Either
	// may linearize first, but revocation must also retire a winning rotation.
	for range 8 {
		id := uuid.NewString()
		if err := a.putRefreshToken(id, refreshTokenRecord{FamilyID: id}, ttl); err != nil {
			t.Fatal(err)
		}
		current, ok, err := a.getRefreshFamily(id)
		if err != nil || !ok {
			t.Fatalf("current family: %v, %v", ok, err)
		}
		revoking, ok, err := b.getRefreshFamily(id)
		if err != nil || !ok {
			t.Fatalf("revoking family: %v, %v", ok, err)
		}
		start := make(chan struct{})
		done := make(chan error, 2)
		go func() {
			<-start
			_, err := a.rotateRefreshToken(id, "new-"+id, current, ttl)
			done <- err
		}()
		go func() {
			<-start
			done <- b.revokeRefreshFamily(revoking.FamilyID)
		}()
		close(start)
		if err := errors.Join(<-done, <-done); err != nil {
			t.Fatal(err)
		}
		for _, token := range []string{id, "new-" + id} {
			if _, found, err := a.getRefreshFamily(token); err != nil || found {
				t.Fatalf("grant survived concurrent revoke: found=%v error=%v", found, err)
			}
		}
	}
}

func TestRedisGrantsAndAccessTokensBoundToAuthProvider(t *testing.T) {
	client := oauthTestRedis(t)
	origin := config.Config{
		AuthMode: config.AuthModeOIDC, PublicBaseURL: "https://test.invalid/" + uuid.NewString(),
		OIDCIssuerURL: "https://issuer.invalid", OIDCClientID: "provider-client",
		Audience: "gateway", OAuthDefaultClientID: "test", JWTSigningKey: "synthetic-credential-for-tests-only",
	}
	manager := func(cfg config.Config) *jwt.Manager {
		m, err := jwt.NewGatewayManager(&cfg)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	original := manager(origin)
	access, _, err := original.IssueAccessToken("user", "", "", nil, string(origin.AuthMode), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	originalStore := NewHandlerWithRedis(&origin, original, nil, client).store
	if err := originalStore.putAuthCode("code", authorizationCodeRecord{ClientID: "test"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := originalStore.putRefreshToken("token", refreshTokenRecord{ClientID: "test", FamilyID: "fam"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*config.Config){
		"same":            func(c *config.Config) {},
		"demo":            func(c *config.Config) { c.AuthMode = config.AuthModeDemo },
		"firebase":        func(c *config.Config) { c.AuthMode = config.AuthModeFirebase; c.FirebaseProjectID = "project" },
		"issuer":          func(c *config.Config) { c.OIDCIssuerURL += "/other" },
		"upstream-client": func(c *config.Config) { c.OIDCClientID = "other" },
		"gateway":         func(c *config.Config) { c.PublicBaseURL += "/other" },
		"audience":        func(c *config.Config) { c.Audience = "other" },
		"client":          func(c *config.Config) { c.OAuthDefaultClientID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			next := origin
			mutate(&next)
			jm := manager(next)
			h := NewHandlerWithRedis(&next, jm, nil, client)
			want := name == "same"
			if _, err := jm.ParseAccessToken(access); (err == nil) != want {
				t.Fatalf("JWT accepted=%v, want %v", err == nil, want)
			}
			if _, ok, err := h.store.getAuthCode("code"); err != nil || ok != want {
				t.Fatalf("auth code accepted=%v, want %v: %v", ok, want, err)
			}
			if _, ok, err := h.store.getRefreshFamily("token"); err != nil || ok != want {
				t.Fatalf("refresh family accepted=%v, want %v: %v", ok, want, err)
			}
		})
	}
	demo := origin
	demo.AuthMode = config.AuthModeDemo
	demoManager := manager(demo)
	demoAccess, _, err := demoManager.IssueAccessToken("user", "", "", nil, "demo", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := original.ParseAccessToken(demoAccess); err == nil {
		t.Fatal("accepted a prior demo session")
	}
	demoStore := NewHandlerWithRedis(&demo, demoManager, nil, client).store
	if err := demoStore.putRefreshToken("demo-token", refreshTokenRecord{ClientID: "test", FamilyID: "demo"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := originalStore.getRefreshFamily("demo-token"); ok || err != nil {
		t.Fatal("production accepted demo grant")
	}
}

func TestRedisLegacyGrantsAreIgnored(t *testing.T) {
	client := oauthTestRedis(t)
	ctx := t.Context()
	id := uuid.NewString()
	code, token := "code-"+id, "token-"+id
	ttl := time.Minute
	expires := time.Now().Add(ttl).Unix()
	authCode, err := json.Marshal(authorizationCodeRecord{ClientID: "client", Subject: "alice", ExpiresAt: expires})
	if err != nil {
		t.Fatal(err)
	}
	// The old JSON format carried no provider or active hash.
	refresh, err := json.Marshal(map[string]any{"client_id": "client", "subject": "alice", "family_id": id, "expires_at": expires})
	if err != nil {
		t.Fatal(err)
	}
	hash := hashRefreshToken(token)
	keys := []string{"oauth:authcode:" + code, "oauth:refresh:" + hash, "oauth:rtfam:" + id}
	pipe := client.TxPipeline()
	pipe.Set(ctx, keys[0], authCode, ttl)
	pipe.Set(ctx, keys[1], refresh, ttl)
	pipe.SAdd(ctx, keys[2], hash)
	pipe.Expire(ctx, keys[2], ttl)
	if _, err := pipe.Exec(ctx); err != nil {
		t.Fatal(err)
	}
	store := newRedisStore(client, id)
	if _, found, err := store.getAuthCode(code); err != nil || found {
		t.Fatalf("legacy code lookup: %v %v", found, err)
	}
	if _, found, err := store.consumeAuthCode(code); err != nil || found {
		t.Fatalf("legacy code consumption: %v %v", found, err)
	}
	if _, found, err := store.getRefreshFamily(token); err != nil || found {
		t.Fatalf("legacy family lookup: %v %v", found, err)
	}
	if n, err := client.Exists(ctx, keys...).Result(); err != nil || n != int64(len(keys)) {
		t.Fatalf("legacy keys should expire untouched: %d %v", n, err)
	}
}

type oauthFailureHook struct {
	failWrites atomic.Bool
	failRead   atomic.Pointer[string]
}

func (h *oauthFailureHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *oauthFailureHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h *oauthFailureHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if key := h.failRead.Load(); key != nil && cmd.Name() == "get" && strings.Contains(cmd.Args()[1].(string), *key) {
			return errors.New("synthetic Redis read error")
		}
		if h.failWrites.Load() && (cmd.Name() == "del" || cmd.Name() == "eval") {
			return errors.New("synthetic Redis error")
		}
		return next(ctx, cmd)
	}
}

func TestRedisRefreshAndRevokePropagateErrors(t *testing.T) {
	client := oauthTestRedis(t)
	hook := new(oauthFailureHook)
	client.AddHook(hook)
	cfg := &config.Config{AuthMode: config.AuthModeDemo, PublicBaseURL: "https://test.invalid/" + uuid.NewString(), Audience: "test", JWTSigningKey: "synthetic-credential-for-tests-only", OAuthDefaultClientID: "test", RefreshTokenTTL: time.Minute, AccessTokenTTL: time.Minute}
	jm, err := jwt.NewGatewayManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandlerWithRedis(cfg, jm, nil, client)
	if err := h.store.putRefreshToken("initial", refreshTokenRecord{FamilyID: "f", ClientID: "test", Subject: "user"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	app := fiber.New()
	app.Post("/token", h.Token)
	app.Post("/revoke", h.RevokeToken)
	exchange := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"initial"}}
	revoke := url.Values{"token": {"initial"}}
	for _, lookup := range []string{":ref:", ":family:"} {
		hook.failRead.Store(&lookup)
		mustDoForm(t, app, "POST", "/revoke", revoke, 500)
		mustDoForm(t, app, "POST", "/token", exchange, 500)
	}
	hook.failRead.Store(nil)
	hook.failWrites.Store(true)
	mustDoForm(t, app, "POST", "/revoke", revoke, 500)
	mustDoForm(t, app, "POST", "/token", exchange, 500)
	hook.failWrites.Store(false)
	result := mustDoForm(t, app, "POST", "/token", exchange, 200)
	next := result["refresh_token"].(string)
	mustDoForm(t, app, "POST", "/revoke", revoke, 200)
	mustDoForm(t, app, "POST", "/revoke", revoke, 200)
	exchange.Set("refresh_token", next)
	mustDoForm(t, app, "POST", "/token", exchange, 400)
}
