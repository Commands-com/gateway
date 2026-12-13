package auth

import (
	"slices"
	"strings"

	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/httputil"
	"oss-commands-gateway/internal/idtoken"
	"oss-commands-gateway/internal/jwt"
)

type Principal struct {
	UID         string   `json:"uid"`
	Email       string   `json:"email,omitempty"`
	DisplayName string   `json:"display_name,omitempty"`
	Scopes      []string `json:"scopes,omitempty"`
}

const principalCtxKey = "principal"

func PrincipalFromContext(c fiber.Ctx) *Principal {
	v := c.Locals(principalCtxKey)
	if v == nil {
		return nil
	}
	p, _ := v.(*Principal)
	return p
}

func (p *Principal) HasScope(scope string) bool {
	if p == nil {
		return false
	}
	scope = strings.TrimSpace(scope)
	if scope == "" {
		return false
	}
	return slices.Contains(p.Scopes, scope)
}

func RequireUser(jm *jwt.Manager, verifiers ...idtoken.Verifier) fiber.Handler {
	return func(c fiber.Ctx) error {
		token := httputil.BearerToken(c.Get("Authorization"))
		if token == "" {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "missing bearer token"})
		}

		// Try gateway JWT first.
		claims, err := jm.ParseAccessToken(token)
		if err == nil {
			subject := strings.TrimSpace(claims.Subject)
			if subject != "" {
				principal := &Principal{
					UID:         subject,
					Email:       strings.TrimSpace(claims.Email),
					DisplayName: strings.TrimSpace(claims.Name),
					Scopes:      normalizeScopes(strings.Fields(strings.TrimSpace(claims.Scope))),
				}
				c.Locals(principalCtxKey, principal)
				c.Locals("claims", claims)
				return c.Next()
			}
		}

		// Fallback: try identity token verifier (Firebase / OIDC).
		for _, v := range verifiers {
			if v == nil {
				continue
			}
			identity, err := v.Verify(c.Context(), token)
			if err == nil && strings.TrimSpace(identity.UID) != "" {
				principal := &Principal{
					UID:         strings.TrimSpace(identity.UID),
					Email:       strings.TrimSpace(identity.Email),
					DisplayName: strings.TrimSpace(identity.DisplayName),
				}
				c.Locals(principalCtxKey, principal)
				return c.Next()
			}
		}

		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "invalid access token"})
	}
}

// OptionalUser parses the JWT if present but does not reject unauthenticated
// requests. Downstream handlers can check auth.PrincipalFromContext to decide
// whether to return detailed or minimal responses.
func OptionalUser(jm *jwt.Manager, verifiers ...idtoken.Verifier) fiber.Handler {
	return func(c fiber.Ctx) error {
		token := httputil.BearerToken(c.Get("Authorization"))
		if token == "" {
			return c.Next()
		}

		// Try gateway JWT first.
		claims, err := jm.ParseAccessToken(token)
		if err == nil {
			subject := strings.TrimSpace(claims.Subject)
			if subject != "" {
				principal := &Principal{
					UID:         subject,
					Email:       strings.TrimSpace(claims.Email),
					DisplayName: strings.TrimSpace(claims.Name),
					Scopes:      normalizeScopes(strings.Fields(strings.TrimSpace(claims.Scope))),
				}
				c.Locals(principalCtxKey, principal)
				c.Locals("claims", claims)
				return c.Next()
			}
		}

		// Fallback: try identity token verifier (Firebase / OIDC).
		for _, v := range verifiers {
			if v == nil {
				continue
			}
			identity, err := v.Verify(c.Context(), token)
			if err == nil && strings.TrimSpace(identity.UID) != "" {
				principal := &Principal{
					UID:         strings.TrimSpace(identity.UID),
					Email:       strings.TrimSpace(identity.Email),
					DisplayName: strings.TrimSpace(identity.DisplayName),
				}
				c.Locals(principalCtxKey, principal)
				return c.Next()
			}
		}

		return c.Next()
	}
}

func RequireScopes(required ...string) fiber.Handler {
	normalizedRequired := normalizeScopes(required)
	return func(c fiber.Ctx) error {
		if len(normalizedRequired) == 0 {
			return c.Next()
		}
		principal := PrincipalFromContext(c)
		if principal == nil {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
		}
		missing := make([]string, 0)
		for _, scope := range normalizedRequired {
			if !principal.HasScope(scope) {
				missing = append(missing, scope)
			}
		}
		if len(missing) > 0 {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{
				"error":           "insufficient_scope",
				"required_scopes": normalizedRequired,
				"missing_scopes":  missing,
			})
		}
		return c.Next()
	}
}

func normalizeScopes(scopes []string) []string {
	clean := make([]string, 0, len(scopes))
	seen := make(map[string]struct{}, len(scopes))
	for _, scope := range scopes {
		normalized := strings.TrimSpace(scope)
		if normalized == "" {
			continue
		}
		if _, exists := seen[normalized]; exists {
			continue
		}
		seen[normalized] = struct{}{}
		clean = append(clean, normalized)
	}
	return clean
}
