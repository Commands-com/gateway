package oauth

import (
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"oss-commands-gateway/internal/config"
	"oss-commands-gateway/internal/httputil"
)

func (h *Handler) Token(c fiber.Ctx) error {
	grantType := strings.TrimSpace(c.FormValue("grant_type"))
	switch grantType {
	case "authorization_code":
		return h.exchangeAuthorizationCode(c)
	case "refresh_token":
		return h.exchangeRefreshToken(c)
	case "client_credentials":
		return h.exchangeClientCredentials(c)
	default:
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "unsupported grant_type"})
	}
}

// exchangeClientCredentials issues an access token for a public client without
// a user context. This is intended for headless agents (e.g. the Shep daemon
// during local development) that need to register integration routes on their
// own behalf.
//
// Restricted to AuthModeDemo. Under any other auth mode this grant is
// unavailable and returns unsupported_grant_type, preserving production
// security semantics.
func (h *Handler) exchangeClientCredentials(c fiber.Ctx) error {
	if h.cfg.AuthMode != config.AuthModeDemo || h.cfg.DemoAuthDisabled {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "unsupported_grant_type"})
	}
	// Demo mode: any public client_id is accepted. This mirrors the "demo is
	// non-production" warning logged at startup and makes the grant usable
	// from headless agents regardless of their hardcoded client id.
	clientID := h.resolveClientID(c)
	if clientID == "" {
		clientID = h.cfg.OAuthDefaultClientID
	}
	scope, err := normalizeScope(c.FormValue("scope"))
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_scope", "error_description": err.Error()})
	}
	scopes := strings.Fields(scope)
	// Subject is synthesised from the client id so every route created via
	// this grant maps to a single "demo owner" in memory, which is what
	// RequireUser downstream expects.
	subject := "client:" + clientID
	accessToken, expiresIn, err := h.jwt.IssueAccessToken(
		subject,
		"",
		clientID,
		scopes,
		string(h.cfg.AuthMode),
		h.cfg.AccessTokenTTL,
	)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "server_error"})
	}
	return c.JSON(fiber.Map{
		"access_token": accessToken,
		"token_type":   "Bearer",
		"expires_in":   expiresIn,
		"scope":        scope,
	})
}

// resolveClientID returns the client_id from the request, defaulting to the
// configured public client ID when omitted. This mirrors the behaviour of
// /oauth/authorize and ensures client binding is never skipped.
func (h *Handler) resolveClientID(c fiber.Ctx) string {
	clientID := strings.TrimSpace(c.FormValue("client_id"))
	if clientID == "" {
		clientID = h.cfg.OAuthDefaultClientID
	}
	return clientID
}

func (h *Handler) RevokeToken(c fiber.Ctx) error {
	token := strings.TrimSpace(c.FormValue("token"))
	if token == "" {
		return c.SendStatus(fiber.StatusOK)
	}

	// Validate client ownership before revoking.
	clientID := h.resolveClientID(c)
	rec, ok, err := h.store.getRefreshFamily(token)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "server_error"})
	}
	if ok {
		if clientID != rec.ClientID {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "invalid_client"})
		}
		if err := h.store.revokeRefreshFamily(rec.FamilyID); err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "server_error"})
		}
	}
	// Per RFC 7009 §2.2, always return 200 even if the token was not found.
	return c.SendStatus(fiber.StatusOK)
}

func (h *Handler) exchangeAuthorizationCode(c fiber.Ctx) error {
	code := strings.TrimSpace(c.FormValue("code"))
	if code == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "code is required"})
	}

	// Step 1: Non-destructive peek to validate client binding, redirect URI,
	// and PKCE BEFORE consuming the code. This prevents a request with wrong
	// credentials from destroying a valid authorization code (DoS).
	rec, ok, err := h.store.getAuthCode(code)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "server_error"})
	}
	if !ok {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_grant"})
	}

	// Require client_id and enforce strict match against the stored value.
	clientID := h.resolveClientID(c)
	if clientID != rec.ClientID {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "invalid_client"})
	}
	// RFC 6749 §4.1.3: if redirect_uri was included in the authorization
	// request, it MUST be present and identical in the token request.
	redirectURI := strings.TrimSpace(c.FormValue("redirect_uri"))
	if redirectURI == "" || redirectURI != rec.RedirectURI {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_grant"})
	}
	if err := verifyPKCE(rec.CodeChallenge, rec.CodeChallengeMethod, strings.TrimSpace(c.FormValue("code_verifier"))); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_grant", "error_description": err.Error()})
	}

	// Step 2: All validations passed — atomically consume the code.
	// If another request already consumed it between peek and now, treat
	// as invalid_grant.
	rec, ok, err = h.store.consumeAuthCode(code)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "server_error"})
	}
	if !ok {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_grant"})
	}

	scopes := strings.Fields(strings.TrimSpace(rec.Scope))
	accessToken, expiresIn, err := h.jwt.IssueAccessToken(rec.Subject, rec.Email, rec.DisplayName, scopes, string(h.cfg.AuthMode), h.cfg.AccessTokenTTL)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "server_error"})
	}
	refreshToken, err := httputil.RandomToken(40)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "server_error"})
	}
	familyID := "fam_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if err := h.store.putRefreshToken(refreshToken, refreshTokenRecord{
		ClientID:    rec.ClientID,
		Subject:     rec.Subject,
		Email:       rec.Email,
		DisplayName: rec.DisplayName,
		Scope:       rec.Scope,
		FamilyID:    familyID,
	}, h.cfg.RefreshTokenTTL); err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "server_error", "error_description": "failed to persist refresh token"})
	}

	return c.JSON(fiber.Map{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    expiresIn,
		"scope":         rec.Scope,
		"refresh_token": refreshToken,
	})
}

func (h *Handler) exchangeRefreshToken(c fiber.Ctx) error {
	raw := strings.TrimSpace(c.FormValue("refresh_token"))
	if raw == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "refresh_token is required"})
	}

	// Resolve the client before making a destructive change. A consumed token
	// still identifies the family, but only the atomic rotation can authorize it.
	rec, ok, err := h.store.getRefreshFamily(raw)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "server_error"})
	}
	if !ok {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_grant"})
	}
	if rec.ClientID != h.resolveClientID(c) {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "invalid_client"})
	}
	newRefreshToken, err := httputil.RandomToken(40)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "server_error"})
	}
	// Prepare the entire response before consuming the client's only credential.
	scopes := strings.Fields(rec.Scope)
	accessToken, expiresIn, err := h.jwt.IssueAccessToken(rec.Subject, rec.Email, rec.DisplayName, scopes, string(h.cfg.AuthMode), h.cfg.AccessTokenTTL)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "server_error"})
	}
	rotated, err := h.store.rotateRefreshToken(raw, newRefreshToken, rec, h.cfg.RefreshTokenTTL)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "server_error"})
	}
	if !rotated {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid_grant"})
	}

	return c.JSON(fiber.Map{
		"access_token":  accessToken,
		"token_type":    "Bearer",
		"expires_in":    expiresIn,
		"scope":         rec.Scope,
		"refresh_token": newRefreshToken,
	})
}
