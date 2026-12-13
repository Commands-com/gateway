package app

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	awscfg "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/cors"
	"github.com/gofiber/fiber/v3/middleware/recover"
	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/auth"
	"oss-commands-gateway/internal/config"
	"oss-commands-gateway/internal/console"
	"oss-commands-gateway/internal/gateway"
	"oss-commands-gateway/internal/health"
	"oss-commands-gateway/internal/idtoken"
	"oss-commands-gateway/internal/jwt"
	"oss-commands-gateway/internal/oauth"
)

func New(cfg *config.Config) (*fiber.App, error) {
	return NewWithGatewayOptions(cfg, gateway.HandlerOptions{
		NodeID: cfg.NodeID,
	})
}

func newContextBoundGatewayRedisClient(base *redis.Client) *redis.Client {
	if base == nil {
		return nil
	}
	opts := *base.Options()
	// go-redis normalizes an explicitly disabled retry count (-1) to zero on
	// the live client. Passing that zero through NewClient would silently
	// restore default retries, which is unsafe for ambiguity-sensitive gateway
	// mutations.
	if opts.MaxRetries == 0 {
		opts.MaxRetries = -1
	}
	opts.ContextTimeoutEnabled = true
	return redis.NewClient(&opts)
}

func NewWithGatewayOptions(cfg *config.Config, gatewayOpts gateway.HandlerOptions) (*fiber.App, error) {
	ingressHost, err := cfg.IngressHostname()
	if err != nil {
		return nil, err
	}
	jwtManager, err := jwt.NewGatewayManager(cfg)
	if err != nil {
		return nil, fmt.Errorf("jwt init: %w", err)
	}

	var verifier idtoken.Verifier
	switch cfg.AuthMode {
	case config.AuthModeDemo:
		verifier = nil
	case config.AuthModeFirebase:
		v, err := idtoken.NewFirebaseVerifier(context.Background(), cfg.FirebaseProjectID, cfg.FirebaseCredentialsPath, cfg.FirebaseCredentialsJSON)
		if err != nil {
			return nil, fmt.Errorf("firebase verifier init: %w", err)
		}
		verifier = v
	case config.AuthModeOIDC:
		v, err := idtoken.NewOIDCVerifier(context.Background(), cfg.OIDCIssuerURL, cfg.OIDCClientID)
		if err != nil {
			return nil, fmt.Errorf("oidc verifier init: %w", err)
		}
		verifier = v
	default:
		return nil, fmt.Errorf("unsupported auth mode: %s", cfg.AuthMode)
	}

	// OAuth handler creation is deferred until after Redis setup so we can
	// wire the shared Redis-backed OAuth store when a client is available.
	var oauthHandler *oauth.Handler

	createdRedisClient := false
	if gatewayOpts.RedisClient != nil && !gatewayOpts.RedisClient.Options().ContextTimeoutEnabled {
		// Do not mutate or close the caller's client. The app owns this derived
		// client and uses it for every bounded gateway subsystem.
		gatewayOpts.RedisClient = newContextBoundGatewayRedisClient(gatewayOpts.RedisClient)
		createdRedisClient = true
	}
	if gatewayOpts.RedisClient == nil && strings.TrimSpace(cfg.RedisURL) != "" {
		redisOptions, err := redis.ParseURL(cfg.RedisURL)
		if err != nil {
			return nil, fmt.Errorf("redis init: parse REDIS_URL: %w", err)
		}
		if strings.TrimSpace(redisOptions.Password) == "" && strings.TrimSpace(cfg.RedisPassword) != "" {
			redisOptions.Password = strings.TrimSpace(cfg.RedisPassword)
		}
		// Gateway operations use explicit deadlines for admission, fencing, and
		// shutdown. go-redis otherwise replaces command contexts with a
		// background context, so a REDIS_URL with disabled socket timeouts could
		// wedge those bounded paths indefinitely.
		redisOptions.ContextTimeoutEnabled = true
		gatewayOpts.RedisClient = redis.NewClient(redisOptions)
		createdRedisClient = true
	}
	// Usage corrections need a shared refund journal even if the session
	// store is in memory. A configured but unreachable URL cannot provide it.
	needsJournal := strings.TrimSpace(cfg.GatewayUsageTableName) != ""
	if needsJournal && gatewayOpts.RedisClient == nil {
		return nil, fmt.Errorf("redis init: durable usage requires a Redis refund journal")
	}
	// A configured Redis is also authoritative for OAuth and the message bus.
	// Falling back here would permanently split shared state until a restart.
	if gatewayOpts.RedisClient != nil {
		pingCtx, pingCancel := context.WithTimeout(context.Background(), 2*time.Second)
		pingErr := gatewayOpts.RedisClient.Ping(pingCtx).Err()
		pingCancel()
		if pingErr != nil {
			if createdRedisClient {
				_ = gatewayOpts.RedisClient.Close()
			}
			return nil, fmt.Errorf("redis init: ping failed for required Redis backend: %w", pingErr)
		}
		slog.Info("redis enabled for gateway usage/entitlements")
	}

	needsDynamo := needsJournal ||
		strings.TrimSpace(cfg.UserSubscriptionsTableName) != "" ||
		strings.TrimSpace(cfg.GatewayShareGrantsTableName) != "" ||
		strings.TrimSpace(cfg.GatewayIntegrationRoutesTableName) != ""
	if gatewayOpts.DynamoClient == nil && needsDynamo {
		loadOpts := make([]func(*awscfg.LoadOptions) error, 0, 1)
		if region := strings.TrimSpace(cfg.AWSRegion); region != "" {
			loadOpts = append(loadOpts, awscfg.WithRegion(region))
		}
		awsCfg, err := awscfg.LoadDefaultConfig(context.Background(), loadOpts...)
		if err != nil {
			if createdRedisClient {
				_ = gatewayOpts.RedisClient.Close()
			}
			return nil, fmt.Errorf("dynamodb init: %w", err)
		}
		gatewayOpts.DynamoClient = dynamodb.NewFromConfig(awsCfg)
		slog.Info("dynamodb enabled for configured tables")
	}

	// Wire up Redis StateStore when configured. A caller-supplied Store remains
	// caller-owned and may be shared by more than one app instance.
	createdStateStore := false
	if cfg.StateBackend == config.StateBackendRedis && gatewayOpts.Store == nil {
		if gatewayOpts.RedisClient == nil {
			return nil, fmt.Errorf("redis init: STATE_BACKEND=redis but no Redis client available")
		}
		gatewayOpts.Store = gateway.NewRedisStateStore(gatewayOpts.RedisClient)
		createdStateStore = true
		slog.Info("state store: redis")
	}

	// Wire up Redis MessageBus when a Redis client is available and no bus
	// was explicitly provided.
	createdMessageBus := false
	if gatewayOpts.Bus == nil && gatewayOpts.RedisClient != nil {
		gatewayOpts.Bus = gateway.NewRedisMessageBus(gatewayOpts.RedisClient)
		createdMessageBus = true
		slog.Info("message bus: redis pub/sub")
	}

	// Create OAuth handler: use Redis-backed store when available so that
	// authorization codes and refresh tokens are shared across instances.
	if gatewayOpts.RedisClient != nil {
		oauthHandler = oauth.NewHandlerWithRedis(cfg, jwtManager, verifier, gatewayOpts.RedisClient)
		slog.Info("oauth store: redis")
	} else {
		oauthHandler = oauth.NewHandler(cfg, jwtManager, verifier)
		slog.Info("oauth store: memory (single-node only)")
	}

	if strings.TrimSpace(gatewayOpts.NodeID) == "" {
		gatewayOpts.NodeID = cfg.NodeID
	}
	gatewayHandler := gateway.NewHandlerWithOptions(cfg, gatewayOpts)
	closeResources := func() {
		gatewayHandler.Close()
		oauthHandler.Close()
		if rBus, ok := gatewayOpts.Bus.(*gateway.RedisMessageBus); createdMessageBus && ok {
			rBus.Close()
		}
		// RedisStateStore owns a dedicated no-retry client and bounded fence
		// cleanup workers. Close those before the externally shared base Redis
		// client so shutdown neither leaks workers nor races a closed transport.
		if closer, ok := gatewayOpts.Store.(interface{ Close() error }); createdStateStore && ok {
			if err := closer.Close(); err != nil {
				slog.Warn("state store shutdown failed", "err", err)
			}
		}
		if createdRedisClient && gatewayOpts.RedisClient != nil {
			if err := gatewayOpts.RedisClient.Close(); err != nil {
				slog.Warn("redis shutdown failed", "err", err)
			}
		}
	}
	if err := gatewayHandler.HydrationError(); err != nil {
		closeResources()
		return nil, fmt.Errorf("restore gateway state: %w", err)
	}
	healthHandler := health.NewHandlerWithRedis(cfg, gatewayOpts.RedisClient)
	ingressLimiter := gateway.NewIngressRateLimiter(
		cfg.IngressGlobalLimitPerWindow,
		cfg.IngressIPLimitPerWindow,
		cfg.IngressRouteLimitPerWindow,
		time.Duration(cfg.IngressRateWindowSeconds)*time.Second,
	)

	app := fiber.New(fiber.Config{
		Immutable:          true,
		ProxyHeader:        cfg.ProxyHeader,
		TrustProxy:         cfg.ProxyHeader != "" && len(cfg.TrustedProxyIPs) > 0,
		TrustProxyConfig:   fiber.TrustProxyConfig{Proxies: cfg.TrustedProxyIPs},
		EnableIPValidation: true,
		// Set BodyLimit to accommodate the maximum supported integration
		// payload size (10 MB). Without this, Fiber's lower default limit
		// would reject requests before per-route limits are evaluated.
		BodyLimit: 10 * 1024 * 1024, // 10 MB
		ErrorHandler: func(c fiber.Ctx, err error) error {
			code := fiber.StatusInternalServerError
			if fe, ok := err.(*fiber.Error); ok {
				code = fe.Code
			}
			msg := err.Error()
			if code >= 500 {
				// Do not leak internal details to the client for server errors.
				slog.Error("internal error", "status", code, "err", err, "path", c.Path())
				msg = "internal_server_error"
			}
			return c.Status(code).JSON(fiber.Map{"error": msg, "code": code})
		},
	})
	requestBarrier := installHTTPConnectionBarrier(app.Server())

	app.Use(recover.New())
	app.Use("/integrations", gateway.PublicIngressSecurityHeaders)
	if ingressHost != "" {
		app.Use(func(c fiber.Ctx) error {
			// Keep OAuth and the console off the dedicated webhook origin.
			// Use the actual HTTP Host, independent of forwarded host headers.
			host := string(c.Request().Header.Host())
			if name, _, err := net.SplitHostPort(host); err == nil {
				host = name
			}
			onIngress := strings.EqualFold(strings.TrimSuffix(strings.Trim(host, "[]"), "."), ingressHost)
			if shouldBypassGlobalCORS(c) {
				// Existing webhook clients and Web Chat widgets retain their
				// original URLs. Keep browser navigations and subresources off
				// the API host. The response policy applies on both hosts even
				// when a client omits Fetch Metadata.
				mode, dest := c.Get("Sec-Fetch-Mode"), c.Get("Sec-Fetch-Dest")
				webChat := mode == "cors" && c.Get("Origin") != "" && (dest == "empty" || dest == "")
				if !onIngress && (mode != "" || dest != "") && !webChat {
					return c.SendStatus(fiber.StatusNotFound)
				}
			} else if onIngress && c.Path() != "/readyz" && c.Path() != "/healthz" {
				return c.SendStatus(fiber.StatusNotFound)
			}
			return c.Next()
		})
	}

	allowCredentials := true
	for _, origin := range cfg.AllowOrigins {
		if strings.TrimSpace(origin) == "*" {
			allowCredentials = false
			break
		}
	}

	app.Use(cors.New(cors.Config{
		// Public integration ingress owns its own dynamic CORS behavior so
		// browser-facing interface routes can work without being constrained
		// by the gateway's global ALLOW_ORIGINS list.
		Next:             shouldBypassGlobalCORS,
		AllowOrigins:     cfg.AllowOrigins,
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Accept", "Authorization", "Cache-Control", "Last-Event-ID", "X-Idempotency-Key"},
		AllowCredentials: allowCredentials,
	}))

	app.Get("/", func(c fiber.Ctx) error {
		return c.JSON(fiber.Map{
			"name":          "OSS Commands Gateway",
			"auth_mode":     cfg.AuthMode,
			"state_backend": cfg.StateBackend,
			"endpoints": fiber.Map{
				"console":            "/console",
				"healthz":            "/healthz",
				"readyz":             "/readyz",
				"oauth":              "/oauth",
				"gateway":            "/gateway/v1",
				"webhook_ingress":    "/integrations/:route_id/:route_token",
				"integration_routes": "/gateway/v1/integrations/routes",
			},
		})
	})

	app.Get("/health", healthHandler.Liveness)
	app.Get("/healthz", healthHandler.Liveness)
	app.Get("/readyz", healthHandler.Readiness)

	app.Get("/console", console.Handler)

	// Serve OAuth Authorization Server Metadata (RFC 8414) only.
	// The server does not implement OpenID Connect (no id_token is issued),
	// so the OIDC discovery endpoint is intentionally not registered.
	app.Get("/.well-known/oauth-authorization-server", oauthHandler.WellKnown)
	app.Get("/.well-known/jwks.json", oauthHandler.JWKS)
	app.Post("/register", oauthHandler.Register)

	oauthLimiter := gateway.NewOAuthRateLimiter(
		30,
		time.Duration(cfg.IngressRateWindowSeconds)*time.Second,
	)

	oauthGroup := app.Group("/oauth")
	oauthGroup.Get("/.well-known/jwks.json", oauthHandler.JWKS)
	oauthGroup.Get("/authorize", oauthLimiter.Middleware(), oauthHandler.Authorize)
	oauthGroup.Post("/authorize", oauthLimiter.Middleware(), oauthHandler.Authorize)
	oauthGroup.Post("/token", oauthLimiter.Middleware(), oauthHandler.Token)
	oauthGroup.Post("/token/revoke", oauthLimiter.Middleware(), oauthHandler.RevokeToken)

	gatewayGroup := app.Group("/gateway/v1")
	gatewayGroup.Get("/health", auth.OptionalUser(jwtManager, verifier), gatewayHandler.Health)
	gatewayGroup.Use(auth.RequireUser(jwtManager, verifier))

	// All routes below are protected by RequireUser (applied above).
	// No per-route scope gates — every authenticated user has full access
	// to device, session, share, and integration endpoints.
	gatewayGroup.Put("/devices/:device_id/identity-key", gatewayHandler.PutDeviceIdentityKey)
	gatewayGroup.Get("/devices", gatewayHandler.ListDevices)
	gatewayGroup.Get("/devices/events", gatewayHandler.GetDeviceEvents)
	gatewayGroup.Get("/usage", gatewayHandler.GetUsage)
	gatewayGroup.Get("/devices/:device_id/identity-key", gatewayHandler.GetDeviceIdentityKey)

	gatewayGroup.Post("/shares/invites", gatewayHandler.CreateShareInvite)
	gatewayGroup.Post("/shares/invites/accept", gatewayHandler.AcceptShareInvite)
	gatewayGroup.Get("/shares/devices/:device_id/grants", gatewayHandler.ListShareGrants)
	gatewayGroup.Post("/shares/grants/:grant_id/revoke", gatewayHandler.RevokeShareGrant)
	gatewayGroup.Post("/shares/grants/:grant_id/leave", gatewayHandler.LeaveShareGrant)

	gatewayGroup.Post("/sessions/:session_id/handshake/client-init", gatewayHandler.PostHandshakeClientInit)
	gatewayGroup.Get("/sessions/:session_id/handshake/:handshake_id", gatewayHandler.GetHandshake)
	gatewayGroup.Post("/sessions/:session_id/handshake/agent-ack", gatewayHandler.PostHandshakeAgentAck)
	gatewayGroup.Post("/sessions/:session_id/messages", gatewayHandler.PostSessionMessage)
	gatewayGroup.Post("/sessions/:session_id/cancel", gatewayHandler.PostSessionCancel)
	gatewayGroup.Get("/sessions/:session_id/events", gatewayHandler.GetSessionEvents)

	gatewayGroup.Use("/agent/connect", gatewayHandler.RequireAgentWebSocketUpgrade)
	gatewayGroup.Get("/agent/connect", gatewayHandler.AgentConnectWebSocket())

	gatewayGroup.Post("/integrations/routes", gatewayHandler.CreateIntegrationRoute)
	gatewayGroup.Put("/integrations/routes/:route_id", gatewayHandler.UpdateIntegrationRoute)
	gatewayGroup.Delete("/integrations/routes/:route_id", gatewayHandler.DeleteIntegrationRoute)
	gatewayGroup.Get("/integrations/routes", gatewayHandler.ListIntegrationRoutes)
	gatewayGroup.Post("/integrations/routes/:route_id/rotate-token", gatewayHandler.RotateIntegrationRouteToken)

	gatewayGroup.Use("/integrations/tunnel/connect", gatewayHandler.RequireIntegrationTunnelUpgrade)
	gatewayGroup.Get("/integrations/tunnel/connect", gatewayHandler.IntegrationTunnelWebSocket())

	app.All(
		"/integrations/:route_id/:route_token",
		ingressLimiter.IPMiddleware(),
		ingressLimiter.RouteMiddleware(),
		ingressLimiter.GlobalMiddleware(),
		gatewayHandler.HandlePublicIngress,
	)

	// Signal and drain the gateway before Fiber waits for active requests. SSE
	// callbacks are active requests themselves; waiting until OnPostShutdown
	// would deadlock because those callbacks use the gateway lifecycle signal to
	// exit. Resource ownership stays in OnPostShutdown so the store and buses
	// remain available until every gateway callback has joined.
	app.Hooks().OnPreShutdown(func() error {
		gatewayHandler.BeginShutdown()
		return nil
	})

	// Close owned resources only after Fiber has drained all request callbacks.
	// fasthttp returns from a bounded shutdown without interrupting ordinary
	// sockets when its context expires. Force-close and join those callbacks
	// first so an incomplete header cannot enter a handler, and an active handler
	// cannot continue against a closed store, usage service, or message bus.
	app.Hooks().OnPostShutdown(func(_ error) error {
		requestBarrier.forceCloseAndWait()
		closeResources()
		return nil
	})

	slog.Info("gateway startup", "auth_mode", cfg.AuthMode, "state_backend", cfg.StateBackend, "public_base_url", cfg.PublicBaseURL, "node_id", cfg.NodeID)
	if cfg.AuthMode == config.AuthModeDemo {
		slog.Warn("AUTH_MODE=demo is non-production")
	}

	return app, nil
}

func shouldBypassGlobalCORS(c fiber.Ctx) bool {
	const prefix = "/integrations/"
	path := c.Path()
	return len(path) >= len(prefix) && strings.EqualFold(path[:len(prefix)], prefix)
}
