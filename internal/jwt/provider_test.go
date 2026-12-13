package jwt

import (
	"testing"
	"time"

	"oss-commands-gateway/internal/config"
)

func TestGatewayRejectsUnboundAndForeignProviderTokens(t *testing.T) {
	cfg := config.Config{AuthMode: config.AuthModeFirebase, PublicBaseURL: "https://issuer.invalid", Audience: "gateway", JWTSigningKey: "synthetic-credential-for-tests-only", FirebaseProjectID: "first"}
	production, err := NewGatewayManager(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg.FirebaseProjectID = "second"
	differentProject, err := NewGatewayManager(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := NewManager(cfg.JWTSigningKey, cfg.PublicBaseURL, cfg.Audience)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		issuer   *Manager
		mode     string
		accepted bool
	}{
		{production, "firebase", true},
		{differentProject, "firebase", false},
		{legacy, "firebase", false},
		{legacy, "demo", false},
	} {
		raw, _, err := test.issuer.IssueAccessToken("user", "", "", nil, test.mode, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := production.ParseAccessToken(raw); (err == nil) != test.accepted {
			t.Fatalf("issuer provider=%q mode=%q, got %v, want accepted=%v", test.issuer.provider, test.mode, err, test.accepted)
		}
	}
}
