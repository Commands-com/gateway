package jwt

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"

	"oss-commands-gateway/internal/config"
)

type Claims struct {
	Email    string `json:"email,omitempty"`
	Name     string `json:"name,omitempty"`
	Scope    string `json:"scope,omitempty"`
	AuthMode string `json:"auth_mode,omitempty"`
	Provider string `json:"auth_provider,omitempty"`
	jwtv5.RegisteredClaims
}

type Manager struct {
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	issuer     string
	audience   string
	kid        string
	authMode   string
	provider   string
}

// AuthDomain separates grants across gateway and upstream identity changes.
// No credentials are included. Rotating a signing key alone need not sign out
// clients that still hold valid refresh tokens from the same identity provider.
func AuthDomain(cfg *config.Config) string {
	parts := []string{string(cfg.AuthMode), cfg.PublicBaseURL, cfg.Audience, cfg.OAuthDefaultClientID}
	switch cfg.AuthMode {
	case config.AuthModeOIDC:
		parts = append(parts, cfg.OIDCIssuerURL, cfg.OIDCClientID)
	case config.AuthModeFirebase:
		parts = append(parts, cfg.FirebaseProjectID)
	}
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// NewGatewayManager enforces the configured authentication source in addition
// to issuer, audience, signature and time checks. Legacy production JWTs have
// no provider provenance and must be replaced by a fresh login.
func NewGatewayManager(cfg *config.Config) (*Manager, error) {
	m, err := NewManager(cfg.JWTSigningKey, cfg.PublicBaseURL, cfg.Audience)
	if err != nil {
		return nil, err
	}
	m.authMode = string(cfg.AuthMode)
	if cfg.AuthMode != config.AuthModeDemo {
		m.provider = AuthDomain(cfg)
	}
	return m, nil
}

func NewManager(signingSecret, issuer, audience string) (*Manager, error) {
	secret := strings.TrimSpace(signingSecret)
	if secret == "" {
		return nil, fmt.Errorf("signing secret cannot be empty")
	}
	// Derive Ed25519 seed using HKDF (RFC 5869) for proper key stretching.
	// STABILITY: changing the salt, info, or algorithm below will invalidate
	// every previously-issued JWT. See TestKeyDerivationStability.
	// HKDF-Extract: PRK = HMAC-SHA256(salt, secret)
	extractor := hmac.New(sha256.New, []byte("oss-commands-gateway"))
	extractor.Write([]byte(secret))
	prk := extractor.Sum(nil)
	// HKDF-Expand: seed = HMAC-SHA256(PRK, info || 0x01)
	expander := hmac.New(sha256.New, prk)
	expander.Write([]byte("ed25519-signing-key-v1"))
	expander.Write([]byte{0x01})
	seed := expander.Sum(nil)
	privateKey := ed25519.NewKeyFromSeed(seed)
	publicKey := privateKey.Public().(ed25519.PublicKey)
	kidHash := sha256.Sum256(publicKey)
	kid := base64.RawURLEncoding.EncodeToString(kidHash[:8])
	return &Manager{
		privateKey: privateKey,
		publicKey:  publicKey,
		issuer:     issuer,
		audience:   audience,
		kid:        kid,
	}, nil
}

func (m *Manager) IssueAccessToken(subject, email, name string, scopes []string, authMode string, ttl time.Duration) (string, int64, error) {
	now := time.Now().UTC()
	expiresAt := now.Add(ttl)
	claims := &Claims{
		Email:    strings.TrimSpace(email),
		Name:     strings.TrimSpace(name),
		Scope:    strings.Join(scopes, " "),
		AuthMode: authMode,
		Provider: m.provider,
		RegisteredClaims: jwtv5.RegisteredClaims{
			Subject:   subject,
			Issuer:    m.issuer,
			Audience:  []string{m.audience},
			IssuedAt:  jwtv5.NewNumericDate(now),
			NotBefore: jwtv5.NewNumericDate(now),
			ExpiresAt: jwtv5.NewNumericDate(expiresAt),
		},
	}
	tok := jwtv5.NewWithClaims(jwtv5.SigningMethodEdDSA, claims)
	tok.Header["kid"] = m.kid
	raw, err := tok.SignedString(m.privateKey)
	if err != nil {
		return "", 0, err
	}
	return raw, int64(ttl.Seconds()), nil
}

func (m *Manager) ParseAccessToken(raw string) (*Claims, error) {
	claims := &Claims{}
	_, err := jwtv5.ParseWithClaims(raw, claims, func(token *jwtv5.Token) (interface{}, error) {
		if token.Method.Alg() != jwtv5.SigningMethodEdDSA.Alg() {
			return nil, fmt.Errorf("unexpected signing method: %s", token.Method.Alg())
		}
		return m.publicKey, nil
	},
		jwtv5.WithAudience(m.audience),
		jwtv5.WithIssuer(m.issuer),
	)
	if err != nil {
		return nil, err
	}
	if m.authMode != "" && (claims.AuthMode != m.authMode || claims.Provider != m.provider) {
		return nil, fmt.Errorf("authentication provider changed")
	}
	return claims, nil
}

func (m *Manager) JWKS() map[string]any {
	return map[string]any{
		"keys": []map[string]any{
			{
				"kty": "OKP",
				"crv": "Ed25519",
				"x":   base64.RawURLEncoding.EncodeToString(m.publicKey),
				"use": "sig",
				"alg": "EdDSA",
				"kid": m.kid,
			},
		},
	}
}
