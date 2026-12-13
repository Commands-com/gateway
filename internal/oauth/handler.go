package oauth

import (
	"slices"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
	"oss-commands-gateway/internal/idtoken"
	"oss-commands-gateway/internal/jwt"
)

type Handler struct {
	cfg      *config.Config
	jwt      *jwt.Manager
	idVerify idtoken.Verifier
	store    OAuthStore
}

type authorizeRequest struct {
	ResponseType        string
	ClientID            string
	RedirectURI         string
	Scope               string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	ResponseMode        string
}

// NewHandler creates an OAuth handler with an in-memory store (single-node).
func NewHandler(cfg *config.Config, jm *jwt.Manager, verifier idtoken.Verifier) *Handler {
	return &Handler{
		cfg:      cfg,
		jwt:      jm,
		idVerify: verifier,
		store:    newMemoryStore(),
	}
}

// NewHandlerWithRedis creates an OAuth handler backed by Redis so that
// authorization codes and refresh tokens are shared across gateway instances.
func NewHandlerWithRedis(cfg *config.Config, jm *jwt.Manager, verifier idtoken.Verifier, redisClient *redis.Client) *Handler {
	return &Handler{
		cfg:      cfg,
		jwt:      jm,
		idVerify: verifier,
		store:    newRedisStore(redisClient, jwt.AuthDomain(cfg)),
	}
}

// supportedGrantTypes keeps registration and discovery consistent with the token endpoint.
func (h *Handler) supportedGrantTypes() []string {
	grants := []string{"authorization_code", "refresh_token"}
	if h.cfg.AuthMode == config.AuthModeDemo && !h.cfg.DemoAuthDisabled {
		grants = append(grants, "client_credentials")
	}
	return grants
}

func (h *Handler) Register(c fiber.Ctx) error {
	redirectURIs := append([]string(nil), h.cfg.OAuthRedirectURIs...)
	if len(redirectURIs) == 0 {
		redirectURIs = append([]string(nil), h.cfg.RedirectAllowlist...)
	}
	if len(redirectURIs) == 0 {
		redirectURIs = []string{"urn:ietf:wg:oauth:2.0:oob"}
	}
	if !slices.Contains(redirectURIs, "urn:ietf:wg:oauth:2.0:oob") {
		redirectURIs = append(redirectURIs, "urn:ietf:wg:oauth:2.0:oob")
	}

	return c.JSON(fiber.Map{
		"client_id":                  h.cfg.OAuthDefaultClientID,
		"token_endpoint_auth_method": "none",
		"redirect_uris":              redirectURIs,
		"grant_types":                h.supportedGrantTypes(),
		"response_types":             []string{"code"},
		"client_name":                h.cfg.OAuthClientName,
	})
}

func (h *Handler) WellKnown(c fiber.Ctx) error {
	issuer := strings.TrimRight(h.cfg.PublicBaseURL, "/")
	return c.JSON(fiber.Map{
		"issuer":                                issuer,
		"authorization_endpoint":                issuer + "/oauth/authorize",
		"token_endpoint":                        issuer + "/oauth/token",
		"jwks_uri":                              issuer + "/.well-known/jwks.json",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 h.supportedGrantTypes(),
		"token_endpoint_auth_methods_supported": []string{"none"},
		"code_challenge_methods_supported":      []string{"S256"},
		"scopes_supported":                      []string{"profile", "email"},
	})
}

func (h *Handler) JWKS(c fiber.Ctx) error {
	return c.JSON(h.jwt.JWKS())
}

// Close stops background goroutines (e.g. the memory store sweeper).
// Safe to call multiple times.
func (h *Handler) Close() {
	if h.store != nil {
		h.store.close()
	}
}
