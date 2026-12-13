package gateway

import (
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/auth"
)

func (h *Handler) GetUsage(c fiber.Ctx) error {
	principal := auth.PrincipalFromContext(c)
	if principal == nil || strings.TrimSpace(principal.UID) == "" {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}

	ownerUID := strings.TrimSpace(principal.UID)
	now := time.Now().UTC()

	usage := usageSnapshot{Day: usageDay(now)}
	entitlement := gatewayEntitlement{
		Tier:               "FREE",
		SubscriptionStatus: "unknown",
		DailyMessageLimit:  h.cfg.FreeDailyMessageLimit,
		Source:             "default",
	}
	var attachmentBytesToday int64
	if h.usage != nil {
		usage = h.usage.readCurrentMessageUsage(c.Context(), ownerUID)
		entitlement = h.usage.resolveGatewayEntitlement(c.Context(), ownerUID)
		attachmentBytesToday = h.usage.readCurrentAttachmentBytes(c.Context(), ownerUID)
	}
	if usage.Day == "" {
		usage.Day = usageDay(now)
	}

	devices, err := h.store.ListDevicesByOwner(c.Context(), ownerUID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read devices"})
	}

	devicesActive := 0
	nowUnix := now.Unix()
	for _, dev := range devices {
		if !dev.Connected {
			continue
		}
		if dev.PresenceExpiresAt > 0 && nowUnix > dev.PresenceExpiresAt {
			continue
		}
		devicesActive++
	}

	return c.JSON(fiber.Map{
		"period":              "today",
		"day":                 usage.Day,
		"messagesToday":       usage.MessagesToday,
		"messagesUsed":        usage.MessagesToday,
		"totalMessages":       usage.TotalMessages,
		"devicesActive":       devicesActive,
		"totalDevices":        len(devices),
		"updated_at":          usage.UpdatedAt,
		"tier":                entitlement.Tier,
		"subscription":        entitlement.SubscriptionStatus,
		"daily_limit":         entitlement.DailyMessageLimit,
		"is_super_admin":      entitlement.IsSuperAdmin,
		"entitlement_source":  entitlement.Source,
		"enforcement_enabled": h.cfg.EnforceUsageEntitlements,
		// Spec 57 follow-up 2: daily payload byte metering — the request-body
		// bytes of every session.message, not only attachment-labeled frames
		// (attachment_daily_byte_limit is 0 when disabled).
		"attachment_bytes_today":      attachmentBytesToday,
		"attachment_daily_byte_limit": h.cfg.AttachmentDailyByteLimit,
	})
}
