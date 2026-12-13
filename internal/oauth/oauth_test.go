package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/config"
	"oss-commands-gateway/internal/jwt"
)

func TestAuthorizationCodeAndRefreshFlow(t *testing.T) {
	app := newDemoOAuthTestApp(t)

	authorizeValues := url.Values{}
	authorizeValues.Set("response_type", "code")
	authorizeValues.Set("client_id", "commands-agent")
	authorizeValues.Set("redirect_uri", "http://localhost:61696/callback")
	authorizeValues.Set("scope", "profile email")
	authorizeValues.Set("state", "st-123")
	s256Verifier := "verifier-123-for-s256-test-padded-to-43chars"
	s256Sum := sha256.Sum256([]byte(s256Verifier))
	s256Challenge := base64.RawURLEncoding.EncodeToString(s256Sum[:])
	authorizeValues.Set("code_challenge", s256Challenge)
	authorizeValues.Set("code_challenge_method", "S256")
	authorizeValues.Set("response_mode", "json")
	authorizeValues.Set("demo_email", "alice@example.com")
	authorizeValues.Set("demo_name", "Alice")

	authResp := mustDoForm(t, app, "POST", "/oauth/authorize", authorizeValues, fiber.StatusOK)
	code, _ := authResp["code"].(string)
	if code == "" {
		t.Fatalf("expected authorization code in response")
	}

	tokenValues := url.Values{}
	tokenValues.Set("grant_type", "authorization_code")
	tokenValues.Set("client_id", "commands-agent")
	tokenValues.Set("code", code)
	tokenValues.Set("redirect_uri", "http://localhost:61696/callback")
	tokenValues.Set("code_verifier", s256Verifier)

	tokenResp := mustDoForm(t, app, "POST", "/oauth/token", tokenValues, fiber.StatusOK)
	accessToken, _ := tokenResp["access_token"].(string)
	refreshToken, _ := tokenResp["refresh_token"].(string)
	if accessToken == "" || refreshToken == "" {
		t.Fatalf("expected access and refresh tokens in exchange response")
	}

	refreshValues := url.Values{}
	refreshValues.Set("grant_type", "refresh_token")
	refreshValues.Set("client_id", "commands-agent")
	refreshValues.Set("refresh_token", refreshToken)
	refreshResp := mustDoForm(t, app, "POST", "/oauth/token", refreshValues, fiber.StatusOK)
	if token, _ := refreshResp["access_token"].(string); token == "" {
		t.Fatalf("expected access_token on refresh flow")
	}

	newRefreshToken, _ := refreshResp["refresh_token"].(string)
	if newRefreshToken == "" || newRefreshToken == refreshToken {
		t.Fatal("refresh must rotate to a distinct refresh token")
	}
	// The replacement works before replay revokes the token family.
	refreshValues2 := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {newRefreshToken}}
	secondRefresh := mustDoForm(t, app, "POST", "/oauth/token", refreshValues2, fiber.StatusOK)
	latestRefreshToken, _ := secondRefresh["refresh_token"].(string)
	if latestRefreshToken == "" || latestRefreshToken == newRefreshToken {
		t.Fatal("replacement refresh token did not rotate")
	}
	mustDoForm(t, app, "POST", "/oauth/token", refreshValues, fiber.StatusBadRequest)
	mustDoForm(t, app, "POST", "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {latestRefreshToken}}, fiber.StatusBadRequest)

	// Revoking an already-consumed token remains idempotent.
	revokeValues := url.Values{"client_id": {"commands-agent"}, "token": {refreshToken}}
	mustDoForm(t, app, "POST", "/oauth/token/revoke", revokeValues, fiber.StatusOK)

}

func TestAuthorizeRejectsDisallowedRedirectURI(t *testing.T) {
	app := newDemoOAuthTestApp(t)

	values := url.Values{}
	values.Set("response_type", "code")
	values.Set("client_id", "commands-agent")
	values.Set("redirect_uri", "http://not-allowed/callback")
	values.Set("response_mode", "json")
	values.Set("demo_email", "alice@example.com")

	resp := mustDoForm(t, app, "POST", "/oauth/authorize", values, fiber.StatusBadRequest)
	if resp["error"] != "redirect_uri not allowed" {
		t.Fatalf("expected redirect_uri validation error, got %v", resp["error"])
	}
}

func TestAuthorizeAllowsLoopbackRedirectWithEphemeralPort(t *testing.T) {
	app := newDemoOAuthTestApp(t)

	values := url.Values{}
	values.Set("response_type", "code")
	values.Set("client_id", "commands-agent")
	values.Set("redirect_uri", "http://localhost:49152/callback")
	values.Set("response_mode", "json")
	loopbackVerifier := "loopback-verifier-test-padded-to-meet-43chars"
	loopbackSum := sha256.Sum256([]byte(loopbackVerifier))
	loopbackChallenge := base64.RawURLEncoding.EncodeToString(loopbackSum[:])
	values.Set("code_challenge", loopbackChallenge)
	values.Set("code_challenge_method", "S256")
	values.Set("demo_email", "alice@example.com")

	resp := mustDoForm(t, app, "POST", "/oauth/authorize", values, fiber.StatusOK)
	if code, _ := resp["code"].(string); code == "" {
		t.Fatalf("expected authorization code in response")
	}
}

func TestAuthorizeRejectsLoopbackRedirectWrongPath(t *testing.T) {
	app := newDemoOAuthTestApp(t)

	values := url.Values{}
	values.Set("response_type", "code")
	values.Set("client_id", "commands-agent")
	values.Set("redirect_uri", "http://localhost:49152/not-callback")
	values.Set("response_mode", "json")
	wrongPathVerifier := "wrong-path-verifier-test-padded-to-43-chars"
	wrongPathSum := sha256.Sum256([]byte(wrongPathVerifier))
	wrongPathChallenge := base64.RawURLEncoding.EncodeToString(wrongPathSum[:])
	values.Set("code_challenge", wrongPathChallenge)
	values.Set("code_challenge_method", "S256")
	values.Set("demo_email", "alice@example.com")

	resp := mustDoForm(t, app, "POST", "/oauth/authorize", values, fiber.StatusBadRequest)
	if resp["error"] != "redirect_uri not allowed" {
		t.Fatalf("expected redirect_uri validation error, got %v", resp["error"])
	}
}

func TestAuthorizeRejectsOpenIDOnlyScope(t *testing.T) {
	app := newDemoOAuthTestApp(t)

	verifier := "openid-only-verifier-padded-to-meet-rfc7636-43"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	values := url.Values{}
	values.Set("response_type", "code")
	values.Set("client_id", "commands-agent")
	values.Set("redirect_uri", "http://localhost:61696/callback")
	values.Set("scope", "openid")
	values.Set("code_challenge", challenge)
	values.Set("code_challenge_method", "S256")
	values.Set("response_mode", "json")
	values.Set("demo_email", "alice@example.com")

	resp := mustDoForm(t, app, "POST", "/oauth/authorize", values, fiber.StatusBadRequest)
	if resp["error"] != "invalid_scope" {
		t.Fatalf("expected invalid_scope error for scope=openid, got %v", resp["error"])
	}
}

func TestAuthorizeStripsOpenIDKeepsRemainingScopes(t *testing.T) {
	app := newDemoOAuthTestApp(t)

	verifier := "mixed-scope-verifier-padded-to-meet-rfc7636-43"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	values := url.Values{}
	values.Set("response_type", "code")
	values.Set("client_id", "commands-agent")
	values.Set("redirect_uri", "http://localhost:61696/callback")
	values.Set("scope", "openid email")
	values.Set("code_challenge", challenge)
	values.Set("code_challenge_method", "S256")
	values.Set("response_mode", "json")
	values.Set("demo_email", "alice@example.com")

	resp := mustDoForm(t, app, "POST", "/oauth/authorize", values, fiber.StatusOK)
	code, _ := resp["code"].(string)
	if code == "" {
		t.Fatalf("expected authorization code for scope=openid email")
	}

	// Exchange and verify the token only has "email" scope, not the default set.
	tokenValues := url.Values{}
	tokenValues.Set("grant_type", "authorization_code")
	tokenValues.Set("client_id", "commands-agent")
	tokenValues.Set("code", code)
	tokenValues.Set("redirect_uri", "http://localhost:61696/callback")
	tokenValues.Set("code_verifier", verifier)
	tokenResp := mustDoForm(t, app, "POST", "/oauth/token", tokenValues, fiber.StatusOK)
	accessToken, _ := tokenResp["access_token"].(string)
	if accessToken == "" {
		t.Fatalf("expected access_token")
	}

	jm, err := jwt.NewManager("test-signing-secret-at-least-32-bytes-long", "http://localhost:8080", "commands-gateway-test")
	if err != nil {
		t.Fatalf("jwt init: %v", err)
	}
	claims, err := jm.ParseAccessToken(accessToken)
	if err != nil {
		t.Fatalf("parse access token: %v", err)
	}
	if claims.Scope != "email" {
		t.Fatalf("expected scope=email after filtering openid, got %q", claims.Scope)
	}
}

// TestUnknownScopeIsRejected ensures that requesting an unrecognized scope
// (including "device", which was removed because all authenticated users
// have full access without scope gates) returns an error rather than being
// silently granted.
func TestUnknownScopeIsRejected(t *testing.T) {
	app := newDemoOAuthTestApp(t)

	verifier := "unknown-scope-test-verifier-padded-to-43-chars"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	values := url.Values{}
	values.Set("response_type", "code")
	values.Set("client_id", "commands-agent")
	values.Set("redirect_uri", "http://localhost:61696/callback")
	values.Set("scope", "profile device")
	values.Set("code_challenge", challenge)
	values.Set("code_challenge_method", "S256")
	values.Set("response_mode", "json")
	values.Set("demo_email", "scope-test@example.com")

	resp := mustDoForm(t, app, "POST", "/oauth/authorize", values, fiber.StatusBadRequest)
	errMsg, _ := resp["error_description"].(string)
	if !strings.Contains(errMsg, "device") {
		t.Fatalf("expected error mentioning 'device' scope, got %q", errMsg)
	}
}

func TestDemoDeterministicUID(t *testing.T) {
	secret := "test-signing-secret-at-least-32-bytes-long"

	// Same email produces same UID
	uid1 := demoDeterministicUID("Alice@Example.com", secret)
	uid2 := demoDeterministicUID("alice@example.com", secret)
	if uid1 != uid2 {
		t.Fatalf("expected same UID for case-variant emails, got %q vs %q", uid1, uid2)
	}

	// Whitespace is trimmed
	uid3 := demoDeterministicUID("  alice@example.com  ", secret)
	if uid1 != uid3 {
		t.Fatalf("expected same UID after trimming, got %q vs %q", uid1, uid3)
	}

	// Different emails produce different UIDs
	uid4 := demoDeterministicUID("bob@example.com", secret)
	if uid1 == uid4 {
		t.Fatalf("expected different UIDs for different emails")
	}

	// Different secrets produce different UIDs
	uid5 := demoDeterministicUID("alice@example.com", "different-secret-also-thirty-two-bytes")
	if uid1 == uid5 {
		t.Fatalf("expected different UIDs for different secrets")
	}

	// Prefix is correct
	if !strings.HasPrefix(uid1, "demo-") {
		t.Fatalf("expected demo- prefix, got %q", uid1)
	}

	// Length is stable: "demo-" + 16 hex chars = 21
	if len(uid1) != 21 {
		t.Fatalf("expected UID length 21, got %d (%q)", len(uid1), uid1)
	}
}

func TestDemoEmailUIDStabilityAcrossFlows(t *testing.T) {
	app := newDemoOAuthTestApp(t)

	authorize := func(email string) string {
		values := url.Values{}
		values.Set("response_type", "code")
		values.Set("client_id", "commands-agent")
		values.Set("redirect_uri", "http://localhost:61696/callback")
		values.Set("scope", "profile email")
		demoVerifier := "test-verifier-for-demo-padded-43chars-" + strings.ReplaceAll(email, "@", "-")
		demoSum := sha256.Sum256([]byte(demoVerifier))
		demoChallenge := base64.RawURLEncoding.EncodeToString(demoSum[:])
		values.Set("code_challenge", demoChallenge)
		values.Set("code_challenge_method", "S256")
		values.Set("response_mode", "json")
		values.Set("demo_email", email)
		resp := mustDoForm(t, app, "POST", "/oauth/authorize", values, fiber.StatusOK)

		code, _ := resp["code"].(string)
		if code == "" {
			t.Fatalf("expected code for email %s", email)
		}

		tokenValues := url.Values{}
		tokenValues.Set("grant_type", "authorization_code")
		tokenValues.Set("client_id", "commands-agent")
		tokenValues.Set("code", code)
		tokenValues.Set("redirect_uri", "http://localhost:61696/callback")
		tokenValues.Set("code_verifier", demoVerifier)
		tokenResp := mustDoForm(t, app, "POST", "/oauth/token", tokenValues, fiber.StatusOK)

		accessToken, _ := tokenResp["access_token"].(string)
		if accessToken == "" {
			t.Fatalf("expected access_token for email %s", email)
		}
		return accessToken
	}

	// Two authorizations with the same email should produce tokens with the same subject
	token1 := authorize("alice@example.com")
	token2 := authorize("Alice@Example.com")

	cfg := newDemoOAuthTestApp(t) // need jwt manager to parse
	_ = cfg
	// Parse both tokens and verify subjects match
	jm, err := jwt.NewManager("test-signing-secret-at-least-32-bytes-long", "http://localhost:8080", "commands-gateway-test")
	if err != nil {
		t.Fatalf("jwt init: %v", err)
	}
	claims1, err := jm.ParseAccessToken(token1)
	if err != nil {
		t.Fatalf("parse token1: %v", err)
	}
	claims2, err := jm.ParseAccessToken(token2)
	if err != nil {
		t.Fatalf("parse token2: %v", err)
	}
	if claims1.Subject != claims2.Subject {
		t.Fatalf("expected same subject for same email, got %q vs %q", claims1.Subject, claims2.Subject)
	}
	if !strings.HasPrefix(claims1.Subject, "demo-") {
		t.Fatalf("expected demo- prefix on subject, got %q", claims1.Subject)
	}
}

func TestVerifyPKCE(t *testing.T) {
	s256Verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sum := sha256.Sum256([]byte(s256Verifier))
	s256Challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	shortVerifier := "too-short"
	longVerifier := strings.Repeat("a", 129)

	tests := []struct {
		name      string
		challenge string
		method    string
		verifier  string
		wantErr   bool
	}{
		{name: "plain rejected", challenge: "abc", method: "plain", verifier: s256Verifier, wantErr: true},
		{name: "empty method rejected", challenge: "abc", method: "", verifier: s256Verifier, wantErr: true},
		{name: "s256 ok", challenge: s256Challenge, method: "S256", verifier: s256Verifier, wantErr: false},
		{name: "verifier too short", challenge: s256Challenge, method: "S256", verifier: shortVerifier, wantErr: true},
		{name: "verifier too long", challenge: s256Challenge, method: "S256", verifier: longVerifier, wantErr: true},
		{name: "verifier invalid chars", challenge: s256Challenge, method: "S256", verifier: strings.Repeat("a", 42) + "!", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyPKCE(tc.challenge, tc.method, tc.verifier)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error but got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected nil error but got %v", err)
			}
		})
	}
}

func newDemoOAuthTestApp(t *testing.T) *fiber.App {
	t.Helper()
	return newOAuthTestAppWithMode(t, config.AuthModeDemo)
}

func newOAuthTestAppWithMode(t *testing.T, mode config.AuthMode) *fiber.App {
	t.Helper()

	cfg := &config.Config{
		PublicBaseURL:        "http://localhost:8080",
		RedirectAllowlist:    []string{"http://localhost:61696/callback", "urn:ietf:wg:oauth:2.0:oob"},
		OAuthDefaultClientID: "commands-agent",
		AuthMode:             mode,
		AuthCodeTTL:          5 * time.Minute,
		AccessTokenTTL:       1 * time.Hour,
		RefreshTokenTTL:      24 * time.Hour,
		Audience:             "commands-gateway-test",
		JWTSigningKey:        "test-signing-secret-at-least-32-bytes-long",
	}
	jm, err := jwt.NewManager(cfg.JWTSigningKey, cfg.PublicBaseURL, cfg.Audience)
	if err != nil {
		t.Fatalf("failed to initialize jwt manager: %v", err)
	}

	h := NewHandler(cfg, jm, nil)
	t.Cleanup(h.Close)

	app := fiber.New()
	app.Get("/oauth/authorize", h.Authorize)
	app.Post("/oauth/authorize", h.Authorize)
	app.Post("/oauth/token", h.Token)
	app.Post("/oauth/token/revoke", h.RevokeToken)
	app.Get("/.well-known/oauth-authorization-server", h.WellKnown)
	app.Post("/register", h.Register)
	return app
}

func mustDoForm(t *testing.T, app *fiber.App, method, path string, values url.Values, expectedStatus int) map[string]any {
	t.Helper()

	req := httptest.NewRequest(method, path, strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("app test request failed: %v", err)
	}
	defer resp.Body.Close()

	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != expectedStatus {
		t.Fatalf("unexpected status for %s %s: got %d want %d body=%v", method, path, resp.StatusCode, expectedStatus, out)
	}
	if out == nil {
		return map[string]any{}
	}
	return out
}

func TestClientCredentialsGrantInDemoMode(t *testing.T) {
	app := newDemoOAuthTestApp(t)

	values := url.Values{}
	values.Set("grant_type", "client_credentials")
	values.Set("client_id", "commands-agent")
	values.Set("scope", "profile")

	resp := mustDoForm(t, app, "POST", "/oauth/token", values, fiber.StatusOK)

	accessToken, _ := resp["access_token"].(string)
	if accessToken == "" {
		t.Fatalf("expected access_token in client_credentials response, got %v", resp)
	}
	if tt, _ := resp["token_type"].(string); tt != "Bearer" {
		t.Fatalf("expected token_type=Bearer, got %v", resp["token_type"])
	}
	// client_credentials must NOT issue a refresh token.
	if _, hasRefresh := resp["refresh_token"]; hasRefresh {
		t.Fatalf("client_credentials response must not include a refresh_token, got %v", resp)
	}

	// Issued token should parse, be bound to the client, and carry a
	// "client:" subject so downstream RequireUser can map it to a
	// stable demo owner.
	jm, err := jwt.NewManager("test-signing-secret-at-least-32-bytes-long", "http://localhost:8080", "commands-gateway-test")
	if err != nil {
		t.Fatalf("jwt init: %v", err)
	}
	claims, err := jm.ParseAccessToken(accessToken)
	if err != nil {
		t.Fatalf("parse access token: %v", err)
	}
	if !strings.HasPrefix(claims.Subject, "client:") {
		t.Fatalf("expected subject to start with 'client:', got %q", claims.Subject)
	}
}

func TestClientCredentialsGrantRejectedOutsideDemoMode(t *testing.T) {
	app := newOAuthTestAppWithMode(t, config.AuthModeOIDC)

	values := url.Values{}
	values.Set("grant_type", "client_credentials")
	values.Set("client_id", "commands-agent")

	resp := mustDoForm(t, app, "POST", "/oauth/token", values, fiber.StatusBadRequest)
	if got, _ := resp["error"].(string); got != "unsupported_grant_type" {
		t.Fatalf("expected unsupported_grant_type outside demo, got %v", resp)
	}
}

func TestWellKnownAdvertisesClientCredentialsInDemoOnly(t *testing.T) {
	demoApp := newDemoOAuthTestApp(t)
	demoResp := mustDoForm(t, demoApp, "GET", "/.well-known/oauth-authorization-server", nil, fiber.StatusOK)
	grants, _ := demoResp["grant_types_supported"].([]any)
	if !containsString(grants, "client_credentials") {
		t.Fatalf("expected demo-mode /.well-known to advertise client_credentials, got %v", grants)
	}

	oidcApp := newOAuthTestAppWithMode(t, config.AuthModeOIDC)
	oidcResp := mustDoForm(t, oidcApp, "GET", "/.well-known/oauth-authorization-server", nil, fiber.StatusOK)
	grants, _ = oidcResp["grant_types_supported"].([]any)
	if containsString(grants, "client_credentials") {
		t.Fatalf("expected non-demo /.well-known NOT to advertise client_credentials, got %v", grants)
	}
}

func containsString(items []any, want string) bool {
	for _, v := range items {
		if s, ok := v.(string); ok && s == want {
			return true
		}
	}
	return false
}

func TestClientCredentialsScopesAndDefaultClient(t *testing.T) {
	app := newDemoOAuthTestApp(t)
	jm, err := jwt.NewManager("test-signing-secret-at-least-32-bytes-long", "http://localhost:8080", "commands-gateway-test")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ client, scope, subject, wantScope string }{
		{"", "", "client:commands-agent", "profile email"},
		{"shep-daemon", "openid  email", "client:shep-daemon", "email"},
	} {
		values := url.Values{"grant_type": {"client_credentials"}, "client_id": {tc.client}, "scope": {tc.scope}}
		resp := mustDoForm(t, app, "POST", "/oauth/token", values, fiber.StatusOK)
		claims, err := jm.ParseAccessToken(resp["access_token"].(string))
		if err != nil {
			t.Fatal(err)
		}
		if claims.Subject != tc.subject || claims.Scope != tc.wantScope || resp["scope"] != tc.wantScope {
			t.Fatalf("unexpected subject/scopes: subject=%q jwt=%q response=%v", claims.Subject, claims.Scope, resp["scope"])
		}
	}
	for _, scope := range []string{"admin", "profile device", "openid"} {
		resp := mustDoForm(t, app, "POST", "/oauth/token", url.Values{"grant_type": {"client_credentials"}, "scope": {scope}}, fiber.StatusBadRequest)
		if resp["error"] != "invalid_scope" {
			t.Fatalf("unexpected error: %v", resp)
		}
	}
}

func TestDemoGrantMetadataAndProductionRejection(t *testing.T) {
	for _, mode := range []config.AuthMode{config.AuthModeDemo, config.AuthModeFirebase, config.AuthModeOIDC} {
		t.Run(string(mode), func(t *testing.T) {
			app := newOAuthTestAppWithMode(t, mode)
			for _, endpoint := range []struct{ method, path, field string }{
				{"GET", "/.well-known/oauth-authorization-server", "grant_types_supported"},
				{"POST", "/register", "grant_types"},
			} {
				resp := mustDoForm(t, app, endpoint.method, endpoint.path, nil, fiber.StatusOK)
				if containsString(resp[endpoint.field].([]any), "client_credentials") != (mode == config.AuthModeDemo) {
					t.Fatalf("incorrect grant metadata: %v", resp)
				}
			}
			if mode != config.AuthModeDemo {
				resp := mustDoForm(t, app, "POST", "/oauth/token", url.Values{"grant_type": {"client_credentials"}}, fiber.StatusBadRequest)
				if resp["error"] != "unsupported_grant_type" {
					t.Fatalf("unexpected error: %v", resp)
				}
			}
		})
	}
}

func TestAuthorizeRejectsUnknownClientID(t *testing.T) {
	app := newDemoOAuthTestApp(t)

	values := url.Values{}
	values.Set("response_type", "code")
	values.Set("client_id", "unknown-client")
	values.Set("redirect_uri", "http://localhost:61696/callback")
	values.Set("response_mode", "json")
	values.Set("demo_email", "alice@example.com")

	resp := mustDoForm(t, app, "POST", "/oauth/authorize", values, fiber.StatusBadRequest)
	if resp["error"] != "invalid_client" {
		t.Fatalf("expected invalid_client, got %v", resp["error"])
	}
}
