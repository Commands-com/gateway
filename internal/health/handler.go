package health

import (
	"context"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
)

// HealthChecker is an optional interface that dependencies can implement
// to participate in readiness checks.
type HealthChecker interface {
	Ping(ctx context.Context) error
}

type Handler struct {
	cfg         *config.Config
	redisClient *redis.Client
}

func NewHandler(cfg *config.Config) *Handler {
	return &Handler{cfg: cfg}
}

// NewHandlerWithRedis creates a Handler that validates Redis connectivity
// when Redis is configured for state, OAuth, the message bus or usage.
func NewHandlerWithRedis(cfg *config.Config, redisClient *redis.Client) *Handler {
	return &Handler{cfg: cfg, redisClient: redisClient}
}

func (h *Handler) Liveness(c fiber.Ctx) error {
	return c.JSON(fiber.Map{
		"status":        "ok",
		"service":       "oss-commands-gateway",
		"timestamp":     time.Now().UTC().Format(time.RFC3339),
		"auth_mode":     h.cfg.AuthMode,
		"state_backend": h.cfg.StateBackend,
	})
}

func (h *Handler) Readiness(c fiber.Ctx) error {
	checks := fiber.Map{}

	redisRequired := h.redisClient != nil || h.cfg.StateBackend == config.StateBackendRedis ||
		h.cfg.RedisURL != "" || h.cfg.GatewayUsageTableName != ""
	if redisRequired && h.redisClient != nil {
		ctx, cancel := context.WithTimeout(c.Context(), 2*time.Second)
		defer cancel()
		if err := h.redisClient.Ping(ctx).Err(); err != nil {
			checks["redis"] = "unavailable"
			return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
				"status":        "not_ready",
				"state_backend": h.cfg.StateBackend,
				"checks":        checks,
				"timestamp":     time.Now().UTC().Format(time.RFC3339),
			})
		}
		checks["redis"] = "ok"
	} else if redisRequired {
		checks["redis"] = "not_configured"
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"status":        "not_ready",
			"state_backend": h.cfg.StateBackend,
			"checks":        checks,
			"timestamp":     time.Now().UTC().Format(time.RFC3339),
		})
	}

	return c.JSON(fiber.Map{
		"status":        "ready",
		"state_backend": h.cfg.StateBackend,
		"checks":        checks,
		"timestamp":     time.Now().UTC().Format(time.RFC3339),
	})
}
