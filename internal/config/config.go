package config

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type AuthMode string

type StateBackend string

const (
	AuthModeDemo     AuthMode = "demo"
	AuthModeFirebase AuthMode = "firebase"
	AuthModeOIDC     AuthMode = "oidc"

	StateBackendMemory StateBackend = "memory"
	StateBackendRedis  StateBackend = "redis"

	// DefaultAttachmentHintFreeBytes is the default ATTACHMENT_HINT_FREE_BYTES:
	// request bodies above this size are treated as attachment traffic for
	// byte/rate limiting regardless of the client's `message_kind` hint.
	DefaultAttachmentHintFreeBytes = 16 * 1024

	// DefaultSessionFramesPerSecond is the default SESSION_FRAMES_PER_SECOND:
	// the per-session ceiling on POST /sessions/:id/messages of ANY kind or
	// size. 0 disables the limiter.
	DefaultSessionFramesPerSecond = 20

	// DefaultSSECatchupIntervalSeconds is the default SSE_CATCHUP_INTERVAL_SECONDS:
	// how often GET /sessions/:id/events re-reads the durable event log for
	// events its bus subscription missed (also the heartbeat interval).
	DefaultSSECatchupIntervalSeconds = 15

	// DefaultSessionCancelGraceSeconds is the default SESSION_CANCEL_GRACE_SECONDS:
	// how long a cancelled session's record and events are kept after the
	// terminal `session.cancelled` frame so open SSE streams can observe it.
	// Must exceed the SSE catch-up interval (review hardening round 3): a
	// stream whose bus subscription missed the terminal frame only sees it
	// on its next catch-up pass, so the default leaves a full extra interval
	// of margin.
	DefaultSessionCancelGraceSeconds = DefaultSSECatchupIntervalSeconds + 15

	// DefaultRetainedGuardTTLSeconds is the default RETAINED_GUARD_TTL_SECONDS:
	// how long a poisoned (session, seq) marker and a retained idempotency key
	// live after a message whose usage charge may stand but whose relay did
	// not complete (review hardening round 4, P1 #4). It must outlive the
	// session record (24h idle age) so the same seq cannot later be re-admitted
	// and charged again once a short idempotency window has expired. Validated
	// >= IDEMPOTENCY_TTL_SECONDS.
	DefaultRetainedGuardTTLSeconds = 24 * 60 * 60

	// MinimumIdempotencyTTLSeconds keeps the request guard and its usage
	// outcome tokens alive for the entire longest message relay attempt. A
	// cross-node send can spend up to five seconds establishing its ACK
	// subscription, two seconds publishing, and 32 seconds waiting for the
	// owning node, in addition to the bounded state and usage operations that
	// precede the relay. Letting the guard expire while that first request is
	// still resolving permits an immediate duplicate charge and delivery.
	MinimumIdempotencyTTLSeconds = 5 * 60

	// DefaultCancelConfirmCapExtraSeconds is the default
	// SESSION_CANCEL_CONFIRM_CAP_SECONDS: the extra margin added to 2×grace to
	// form the hard cap on how long SSE streams stay open/admittable for a
	// cancelled session while waiting for the device's `session.cancelled`
	// confirmation (review hardening round 4, P1 #5). A confirmation that
	// arrives after the initial grace is still delivered to a reconnecting
	// stream, up to this cap.
	DefaultCancelConfirmCapExtraSeconds = 30

	// MinimumTransportTokenTTL keeps the half-life renewal far enough ahead of
	// expiry to wait behind one maximum bounded gateway write/fence operation.
	// Rejected encrypted frames consume the device's sequence, so allowing a
	// routinely late renewal would turn healthy load into session teardown.
	MinimumTransportTokenTTL = 3 * time.Minute
)

type Config struct {
	BindAddress          string
	Port                 string
	PublicBaseURL        string
	PublicIngressBaseURL string
	AllowOrigins         []string
	RedirectAllowlist    []string
	FrontendURL          string
	NodeID               string

	RedisURL      string
	RedisPassword string

	AWSRegion                  string
	GatewayUsageTableName      string
	UserSubscriptionsTableName string
	DynamoDBUpdateInterval     int
	SuperAdminUIDs             []string
	EnforceUsageEntitlements   bool
	FreeDailyMessageLimit      int64
	// Spec 57 follow-up 2 (review hardening round 2): payload metering for
	// POST /sessions/:id/messages.
	//
	// AttachmentDailyByteLimit caps the TOTAL encrypted session.message
	// payload bytes per day (request-body bytes as observed by the gateway),
	// charged to the billed device owner exactly like the per-message count.
	// Despite its name it is not restricted to attachment-labeled frames: the
	// body of EVERY frame counts, regardless of size or `message_kind` hint,
	// so a client cannot stream an attachment as many small `prompt` chunks
	// and stay under the cap. Honest prompts are small, so they barely dent
	// a budget sized for attachments. 0 disables the cap.
	//
	// AttachmentFramesPerSecond is the stricter per-session limiter for
	// attachment-class frames (explicit `attachment` hint, or any body above
	// AttachmentHintFreeBytes). SessionFramesPerSecond is the general
	// per-session limiter that applies to ALL frames, so small mislabeled
	// chunks are bounded too. Both are applied IN ADDITION to the per-message
	// count and default to 0 (disabled) in a zero Config; Load() defaults
	// SessionFramesPerSecond to DefaultSessionFramesPerSecond.
	AttachmentDailyByteLimit  int64
	AttachmentFramesPerSecond int
	SessionFramesPerSecond    int
	// AttachmentHintFreeBytes is the largest request body that may rely on
	// its `message_kind` hint. Anything larger is metered and rate limited
	// as an attachment regardless of hint, so mislabeling ciphertext as
	// `prompt` cannot bypass the byte cap or the per-second limiter.
	// Default 16 KiB; 0 treats every frame as attachment-class.
	AttachmentHintFreeBytes int64

	JWTSigningKey    string
	AccessTokenTTL   time.Duration
	AuthCodeTTL      time.Duration
	RefreshTokenTTL  time.Duration
	DemoTokenTTL     time.Duration
	Audience         string
	StateBackend     StateBackend
	AuthMode         AuthMode
	DemoAuthDisabled bool

	OAuthDefaultClientID string
	OAuthClientName      string
	OAuthRedirectURIs    []string

	ProxyHeader     string
	TrustedProxyIPs []string

	IngressRateWindowSeconds    int
	IngressGlobalLimitPerWindow int
	IngressIPLimitPerWindow     int
	IngressRouteLimitPerWindow  int
	IdempotencyTTLSeconds       int

	// RetainedGuardTTLSeconds is the durability of a poisoned (session, seq)
	// marker + retained idempotency key when a usage charge may stand but the
	// relay did not complete (review hardening round 4, P1 #4). Validated
	// >= IdempotencyTTLSeconds.
	RetainedGuardTTLSeconds int

	// CancelConfirmCapExtraSeconds is the extra margin (added to 2×grace) of
	// the hard cap on how long SSE streams remain open/admittable for a
	// cancelled session awaiting the device's `session.cancelled` confirmation
	// (review hardening round 4, P1 #5).
	CancelConfirmCapExtraSeconds int

	// SessionCancelGrace / SSECatchupInterval (Spec 57 follow-up 4, review
	// hardening round 3). The grace MUST be longer than the catch-up
	// interval, otherwise a session-events stream whose bus delivery of
	// `session.cancelled` was lost would find the record and events deleted
	// before its next catch-up pass and never observe the terminal frame.
	// Zero values (tests) fall back to the package defaults in the gateway.
	SessionCancelGrace time.Duration
	SSECatchupInterval time.Duration

	RequireEncryptedFrames bool
	TransportTokenSecret   string
	TransportTokenTTL      time.Duration

	FirebaseProjectID       string
	FirebaseCredentialsPath string
	FirebaseCredentialsJSON string
	FirebaseAPIKey          string

	OIDCIssuerURL string
	OIDCClientID  string

	GatewayShareGrantsTableName       string
	GatewayIntegrationRoutesTableName string
}

func Load() (*Config, error) {
	// Auto-load a local .env file if present, in the spirit of node.js
	// dotenv. The path is overridable via DOTENV_PATH so tests and
	// non-default deployments can opt out or point elsewhere; an empty
	// value disables loading entirely. Existing process env vars take
	// precedence (see LoadDotEnv).
	dotenvPath := strings.TrimSpace(os.Getenv("DOTENV_PATH"))
	if dotenvPath == "" {
		// Sentinel: an unset DOTENV_PATH means "use the default .env in
		// the current working directory". Set DOTENV_PATH=- to disable.
		dotenvPath = ".env"
	}
	if dotenvPath != "-" {
		if err := LoadDotEnv(dotenvPath); err != nil {
			return nil, fmt.Errorf("dotenv: %w", err)
		}
	}

	defaultRedirects := []string{
		"http://localhost:61696/callback",
		"http://localhost:3000/callback",
		"urn:ietf:wg:oauth:2.0:oob",
	}

	cfg := &Config{
		BindAddress:          envOrDefault("BIND_ADDRESS", "127.0.0.1"),
		Port:                 envOrDefault("PORT", "8080"),
		PublicBaseURL:        strings.TrimSpace(os.Getenv("PUBLIC_BASE_URL")),
		PublicIngressBaseURL: strings.TrimSpace(os.Getenv("PUBLIC_INGRESS_BASE_URL")),
		AllowOrigins:         csvOrDefault("ALLOW_ORIGINS", []string{"*"}),
		RedirectAllowlist:    csvOrDefault("REDIRECT_ALLOWLIST", defaultRedirects),
		FrontendURL:          envOrDefault("FRONTEND_URL", "https://example.com"),
		NodeID:               envOrDefault("NODE_ID", ""),

		RedisURL:      strings.TrimSpace(os.Getenv("REDIS_URL")),
		RedisPassword: strings.TrimSpace(os.Getenv("REDIS_PASSWORD")),

		AWSRegion:                  strings.TrimSpace(os.Getenv("AWS_REGION")),
		GatewayUsageTableName:      strings.TrimSpace(os.Getenv("GATEWAY_USAGE_TABLE_NAME")),
		UserSubscriptionsTableName: strings.TrimSpace(os.Getenv("USER_SUBSCRIPTIONS_TABLE_NAME")),
		DynamoDBUpdateInterval:     intFromEnv("DYNAMODB_UPDATE_INTERVAL", 1000, 1, 1000000),
		SuperAdminUIDs:             csvOrDefault("SUPER_ADMIN_UIDS", nil),
		EnforceUsageEntitlements:   envBool("ENFORCE_USAGE_ENTITLEMENTS", false),
		FreeDailyMessageLimit:      int64(intFromEnv("FREE_DAILY_MESSAGE_LIMIT", 50, 0, 1000000)),
		AttachmentDailyByteLimit:   int64(intFromEnv("ATTACHMENT_DAILY_BYTE_LIMIT", 0, 0, 1<<40)),
		AttachmentFramesPerSecond:  intFromEnv("ATTACHMENT_FRAMES_PER_SECOND", 0, 0, 100000),
		SessionFramesPerSecond:     intFromEnv("SESSION_FRAMES_PER_SECOND", DefaultSessionFramesPerSecond, 0, 100000),
		AttachmentHintFreeBytes:    int64(intFromEnv("ATTACHMENT_HINT_FREE_BYTES", DefaultAttachmentHintFreeBytes, 0, 1<<30)),

		JWTSigningKey:   strings.TrimSpace(os.Getenv("JWT_SIGNING_KEY")),
		AccessTokenTTL:  durationFromSeconds("ACCESS_TOKEN_TTL_SECONDS", 3600),
		AuthCodeTTL:     durationFromSeconds("AUTH_CODE_TTL_SECONDS", 300),
		RefreshTokenTTL: durationFromSeconds("REFRESH_TOKEN_TTL_SECONDS", 2592000),
		DemoTokenTTL:    durationFromSeconds("DEMO_TOKEN_TTL_SECONDS", 3600),
		Audience:        envOrDefault("JWT_AUDIENCE", "commands-gateway"),
		StateBackend:    StateBackend(strings.ToLower(envOrDefault("STATE_BACKEND", string(StateBackendMemory)))),

		AuthMode:         AuthMode(strings.ToLower(envOrDefault("AUTH_MODE", ""))),
		DemoAuthDisabled: envBool("DEMO_AUTH_DISABLED", false),

		OAuthDefaultClientID: envOrDefault("OAUTH_DEFAULT_CLIENT_ID", "commands-agent"),
		OAuthClientName:      envOrDefault("OAUTH_CLIENT_NAME", "Commands.com Gateway"),
		OAuthRedirectURIs:    csvOrDefault("OAUTH_REDIRECT_URIS", nil),

		ProxyHeader:     strings.TrimSpace(os.Getenv("PROXY_HEADER")),
		TrustedProxyIPs: csvOrDefault("TRUSTED_PROXY_IPS", nil),

		IngressRateWindowSeconds:     intFromEnv("INGRESS_RATE_WINDOW_SECONDS", 60, 1, 3600),
		IngressGlobalLimitPerWindow:  intFromEnv("INGRESS_GLOBAL_LIMIT_PER_WINDOW", 3000, 1, 1000000),
		IngressIPLimitPerWindow:      intFromEnv("INGRESS_IP_LIMIT_PER_WINDOW", 600, 1, 100000),
		IngressRouteLimitPerWindow:   intFromEnv("INGRESS_ROUTE_LIMIT_PER_WINDOW", 300, 1, 100000),
		IdempotencyTTLSeconds:        intFromEnv("IDEMPOTENCY_TTL_SECONDS", MinimumIdempotencyTTLSeconds, MinimumIdempotencyTTLSeconds, 86400),
		RetainedGuardTTLSeconds:      intFromEnv("RETAINED_GUARD_TTL_SECONDS", DefaultRetainedGuardTTLSeconds, 30, 30*86400),
		CancelConfirmCapExtraSeconds: intFromEnv("SESSION_CANCEL_CONFIRM_CAP_SECONDS", DefaultCancelConfirmCapExtraSeconds, 1, 86400),
		SessionCancelGrace:           durationFromSeconds("SESSION_CANCEL_GRACE_SECONDS", DefaultSessionCancelGraceSeconds),
		SSECatchupInterval:           durationFromSeconds("SSE_CATCHUP_INTERVAL_SECONDS", DefaultSSECatchupIntervalSeconds),

		RequireEncryptedFrames: envBool("REQUIRE_ENCRYPTED_FRAMES", true),
		TransportTokenSecret:   strings.TrimSpace(os.Getenv("TRANSPORT_TOKEN_SECRET")),
		TransportTokenTTL:      durationFromSeconds("TRANSPORT_TOKEN_TTL_SECONDS", 3600),

		FirebaseProjectID:       envOrDefault("FIREBASE_PROJECT_ID", ""),
		FirebaseCredentialsPath: strings.TrimSpace(os.Getenv("FIREBASE_CREDENTIALS_PATH")),
		FirebaseCredentialsJSON: strings.TrimSpace(os.Getenv("FIREBASE_CREDENTIALS_JSON")),
		FirebaseAPIKey:          strings.TrimSpace(os.Getenv("FIREBASE_API_KEY")),

		OIDCIssuerURL: strings.TrimSpace(os.Getenv("OIDC_ISSUER_URL")),
		OIDCClientID:  strings.TrimSpace(os.Getenv("OIDC_CLIENT_ID")),

		GatewayShareGrantsTableName:       strings.TrimSpace(os.Getenv("GATEWAY_SHARE_GRANTS_TABLE_NAME")),
		GatewayIntegrationRoutesTableName: strings.TrimSpace(os.Getenv("GATEWAY_INTEGRATION_ROUTES_TABLE_NAME")),
	}

	if cfg.TransportTokenSecret == "" {
		// Derive a separate secret from JWTSigningKey so transport tokens and
		// JWTs use independent key material even when only one env var is set.
		mac := hmac.New(sha256.New, []byte(cfg.JWTSigningKey))
		mac.Write([]byte("transport-token-secret"))
		cfg.TransportTokenSecret = hex.EncodeToString(mac.Sum(nil))
	}

	railwayDomain := strings.TrimSpace(os.Getenv("RAILWAY_PUBLIC_DOMAIN"))
	// Public Railway ingress terminates connections at an edge proxy. The
	// immediate peer alone cannot identify an OAuth or webhook client.
	if railwayDomain != "" && (!strings.EqualFold(cfg.ProxyHeader, "X-Real-IP") || len(cfg.TrustedProxyIPs) == 0) {
		return nil, fmt.Errorf("Railway public ingress requires PROXY_HEADER=X-Real-IP and TRUSTED_PROXY_IPS set to the verified upstream proxy addresses")
	}
	if cfg.PublicBaseURL == "" {
		if railwayDomain != "" {
			cfg.PublicBaseURL = "https://" + railwayDomain
		} else {
			cfg.PublicBaseURL = "http://localhost:" + cfg.Port
		}
	}
	cfg.PublicBaseURL = strings.TrimRight(cfg.PublicBaseURL, "/")

	// Always allow the built-in console as an OAuth redirect target.
	consoleURI := cfg.PublicBaseURL + "/console"
	hasConsole := false
	for _, u := range cfg.RedirectAllowlist {
		if strings.TrimSpace(u) == consoleURI {
			hasConsole = true
			break
		}
	}
	if !hasConsole {
		cfg.RedirectAllowlist = append(cfg.RedirectAllowlist, consoleURI)
	}

	// Derive OAuthRedirectURIs AFTER /console has been appended to RedirectAllowlist
	// so the two lists stay consistent.
	if len(cfg.OAuthRedirectURIs) == 0 {
		cfg.OAuthRedirectURIs = append([]string(nil), cfg.RedirectAllowlist...)
	}

	// Always include the console URI in OAuthRedirectURIs so that /register
	// metadata stays consistent with the RedirectAllowlist runtime behaviour,
	// even when OAUTH_REDIRECT_URIS was explicitly provided.
	hasConsoleInOAuth := false
	for _, u := range cfg.OAuthRedirectURIs {
		if strings.TrimSpace(u) == consoleURI {
			hasConsoleInOAuth = true
			break
		}
	}
	if !hasConsoleInOAuth {
		cfg.OAuthRedirectURIs = append(cfg.OAuthRedirectURIs, consoleURI)
	}

	if strings.TrimSpace(cfg.NodeID) == "" {
		host, _ := os.Hostname()
		host = strings.TrimSpace(host)
		if host == "" {
			host = "node"
		}
		// Auto-generated NodeIDs may contain colons (e.g. from IPv6
		// hostnames). Sanitize them since colons are used as delimiters
		// in Redis agent ownership records (nodeID:connID).
		cfg.NodeID = strings.ReplaceAll(
			fmt.Sprintf("%s-%d", host, os.Getpid()), ":", "-",
		)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// IngressBaseURL is the public webhook origin used for new and rotated URLs.
func (c *Config) IngressBaseURL() string {
	if c.PublicIngressBaseURL != "" {
		return c.PublicIngressBaseURL
	}
	return c.PublicBaseURL
}

// IngressHostname returns an empty string for single-origin installations.
func (c *Config) IngressHostname() (string, error) {
	if c.PublicIngressBaseURL == "" {
		return "", nil
	}
	u, err := url.Parse(c.PublicIngressBaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || strings.Contains(c.PublicIngressBaseURL, "#") {
		return "", fmt.Errorf("PUBLIC_INGRESS_BASE_URL must be an HTTPS origin with no credentials, path, query or fragment")
	}
	base, err := url.Parse(c.PublicBaseURL)
	host := strings.TrimSuffix(u.Hostname(), ".")
	if err != nil || host == "" || strings.EqualFold(host, strings.TrimSuffix(base.Hostname(), ".")) {
		return "", fmt.Errorf("PUBLIC_INGRESS_BASE_URL requires a separate hostname from PUBLIC_BASE_URL")
	}
	return host, nil
}

func (c *Config) Validate() error {
	if _, err := c.IngressHostname(); err != nil {
		return err
	}
	if c.JWTSigningKey == "" {
		return fmt.Errorf("JWT_SIGNING_KEY is required")
	}
	if len([]byte(c.JWTSigningKey)) < 32 {
		return fmt.Errorf("JWT_SIGNING_KEY must be at least 32 bytes")
	}
	if strings.TrimSpace(c.NodeID) == "" {
		return fmt.Errorf("NODE_ID must not be empty")
	}
	if strings.Contains(c.NodeID, ":") {
		return fmt.Errorf("NODE_ID must not contain ':' (got %q)", c.NodeID)
	}

	if c.StateBackend == "" {
		c.StateBackend = StateBackendMemory
	}
	if c.StateBackend != StateBackendMemory && c.StateBackend != StateBackendRedis {
		return fmt.Errorf("unsupported STATE_BACKEND=%q (supported: \"memory\", \"redis\")", c.StateBackend)
	}
	if c.StateBackend == StateBackendRedis && c.RedisURL == "" {
		return fmt.Errorf("REDIS_URL is required when STATE_BACKEND=redis")
	}
	// Durable usage snapshots require Redis even when the general state backend
	// is memory. Redis is the write-ahead journal for corrective refunds; a
	// memory+Dynamo-only process can crash after a sampled charge and a definite
	// relay failure but before its refund reaches Dynamo, with no durable fact
	// from which to recover. Fail startup instead of silently permitting that
	// non-recoverable billing mode.
	if strings.TrimSpace(c.GatewayUsageTableName) != "" && strings.TrimSpace(c.RedisURL) == "" {
		return fmt.Errorf("REDIS_URL is required when GATEWAY_USAGE_TABLE_NAME is configured (durable refund journal)")
	}
	if c.BindAddress == "" {
		c.BindAddress = "127.0.0.1"
	}
	if net.ParseIP(c.BindAddress) == nil {
		return fmt.Errorf("BIND_ADDRESS must be an IPv4 or IPv6 address")
	}
	if (c.ProxyHeader == "") != (len(c.TrustedProxyIPs) == 0) {
		return fmt.Errorf("set PROXY_HEADER and TRUSTED_PROXY_IPS together behind a proxy, or leave both empty for direct connections")
	}
	for i, trusted := range c.TrustedProxyIPs {
		// Fiber compares individual proxy addresses as strings.
		if ip := net.ParseIP(trusted); ip != nil {
			c.TrustedProxyIPs[i] = ip.String()
		} else if _, network, err := net.ParseCIDR(trusted); err == nil {
			c.TrustedProxyIPs[i] = network.String()
		} else {
			return fmt.Errorf("TRUSTED_PROXY_IPS requires a comma-separated list of IP addresses or CIDRs")
		}
	}
	if c.IngressRateWindowSeconds <= 0 {
		return fmt.Errorf("INGRESS_RATE_WINDOW_SECONDS must be > 0")
	}
	if c.IngressGlobalLimitPerWindow <= 0 || c.IngressIPLimitPerWindow <= 0 || c.IngressRouteLimitPerWindow <= 0 {
		return fmt.Errorf("ingress rate limits must be > 0")
	}
	if c.IdempotencyTTLSeconds < MinimumIdempotencyTTLSeconds {
		return fmt.Errorf("IDEMPOTENCY_TTL_SECONDS must be >= %d", MinimumIdempotencyTTLSeconds)
	}
	if c.RetainedGuardTTLSeconds == 0 {
		c.RetainedGuardTTLSeconds = DefaultRetainedGuardTTLSeconds
	}
	if c.RetainedGuardTTLSeconds < c.IdempotencyTTLSeconds {
		return fmt.Errorf("RETAINED_GUARD_TTL_SECONDS (%d) must be >= IDEMPOTENCY_TTL_SECONDS (%d)", c.RetainedGuardTTLSeconds, c.IdempotencyTTLSeconds)
	}
	if c.CancelConfirmCapExtraSeconds == 0 {
		c.CancelConfirmCapExtraSeconds = DefaultCancelConfirmCapExtraSeconds
	}
	if c.CancelConfirmCapExtraSeconds < 0 {
		return fmt.Errorf("SESSION_CANCEL_CONFIRM_CAP_SECONDS must be >= 0")
	}
	// Zero means "unset" (hand-built configs): fill the defaults, then check
	// the invariant the SSE catch-up path relies on.
	if c.SSECatchupInterval == 0 {
		c.SSECatchupInterval = DefaultSSECatchupIntervalSeconds * time.Second
	}
	if c.SessionCancelGrace == 0 {
		c.SessionCancelGrace = DefaultSessionCancelGraceSeconds * time.Second
	}
	if c.SSECatchupInterval < 0 {
		return fmt.Errorf("SSE_CATCHUP_INTERVAL_SECONDS must be > 0")
	}
	if c.SessionCancelGrace <= c.SSECatchupInterval {
		return fmt.Errorf("SESSION_CANCEL_GRACE_SECONDS (%s) must be greater than SSE_CATCHUP_INTERVAL_SECONDS (%s)", c.SessionCancelGrace, c.SSECatchupInterval)
	}
	if c.TransportTokenTTL < MinimumTransportTokenTTL {
		return fmt.Errorf("TRANSPORT_TOKEN_TTL_SECONDS must be >= %d", int(MinimumTransportTokenTTL/time.Second))
	}
	if c.DynamoDBUpdateInterval <= 0 {
		return fmt.Errorf("DYNAMODB_UPDATE_INTERVAL must be > 0")
	}
	if c.FreeDailyMessageLimit < 0 {
		return fmt.Errorf("FREE_DAILY_MESSAGE_LIMIT must be >= 0")
	}
	if c.AttachmentDailyByteLimit < 0 {
		return fmt.Errorf("ATTACHMENT_DAILY_BYTE_LIMIT must be >= 0")
	}
	if c.AttachmentFramesPerSecond < 0 {
		return fmt.Errorf("ATTACHMENT_FRAMES_PER_SECOND must be >= 0")
	}
	if c.SessionFramesPerSecond < 0 {
		return fmt.Errorf("SESSION_FRAMES_PER_SECOND must be >= 0")
	}
	if c.AttachmentHintFreeBytes < 0 {
		return fmt.Errorf("ATTACHMENT_HINT_FREE_BYTES must be >= 0")
	}

	c.OAuthDefaultClientID = strings.TrimSpace(c.OAuthDefaultClientID)
	if c.OAuthDefaultClientID == "" {
		return fmt.Errorf("OAUTH_DEFAULT_CLIENT_ID is required")
	}
	c.OAuthClientName = strings.TrimSpace(c.OAuthClientName)
	if c.OAuthClientName == "" {
		return fmt.Errorf("OAUTH_CLIENT_NAME is required")
	}
	if len(c.OAuthRedirectURIs) == 0 {
		return fmt.Errorf("at least one OAuth redirect URI is required")
	}

	if c.AuthMode == "" {
		return fmt.Errorf("AUTH_MODE is required (supported: \"demo\", \"firebase\", \"oidc\")")
	}
	switch c.AuthMode {
	case AuthModeDemo:
		if c.DemoAuthDisabled {
			return fmt.Errorf("AUTH_MODE=demo but DEMO_AUTH_DISABLED=true")
		}
	case AuthModeFirebase:
		if c.FirebaseProjectID == "" {
			return fmt.Errorf("FIREBASE_PROJECT_ID is required when AUTH_MODE=firebase")
		}
	case AuthModeOIDC:
		if c.OIDCIssuerURL == "" || c.OIDCClientID == "" {
			return fmt.Errorf("OIDC_ISSUER_URL and OIDC_CLIENT_ID are required when AUTH_MODE=oidc")
		}
	default:
		return fmt.Errorf("unsupported AUTH_MODE=%q", c.AuthMode)
	}

	return nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(v)
	if err != nil {
		slog.Warn("env parse error: ignoring invalid boolean value, using default", "key", key, "value", v, "default", fallback, "err", err)
		return fallback
	}
	return parsed
}

func durationFromSeconds(key string, fallbackSeconds int) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return time.Duration(fallbackSeconds) * time.Second
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		slog.Warn("env parse error: ignoring invalid integer value, using default", "key", key, "value", v, "default", fallbackSeconds, "err", err)
		return time.Duration(fallbackSeconds) * time.Second
	}
	if n <= 0 {
		slog.Warn("env parse error: value must be positive, using default", "key", key, "value", n, "default", fallbackSeconds)
		return time.Duration(fallbackSeconds) * time.Second
	}
	return time.Duration(n) * time.Second
}

func intFromEnv(key string, fallback, min, max int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		slog.Warn("env parse error: ignoring invalid integer value, using default", "key", key, "value", v, "default", fallback, "err", err)
		return fallback
	}
	if n < min {
		slog.Warn("env value below minimum, clamping", "key", key, "value", n, "min", min)
		return min
	}
	if n > max {
		slog.Warn("env value above maximum, clamping", "key", key, "value", n, "max", max)
		return max
	}
	return n
}

func csvOrDefault(key string, fallback []string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return append([]string(nil), fallback...)
	}
	parts := strings.Split(raw, ",")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			clean = append(clean, v)
		}
	}
	if len(clean) == 0 {
		return append([]string(nil), fallback...)
	}
	return clean
}
