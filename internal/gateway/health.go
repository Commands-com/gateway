package gateway

import (
	"strings"

	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/auth"
)

// isSuperAdminUID checks whether the given UID is in the configured
// super-admin list.
func (h *Handler) isSuperAdminUID(uid string) bool {
	uid = strings.TrimSpace(uid)
	if uid == "" || h.cfg == nil {
		return false
	}
	for _, superUID := range h.cfg.SuperAdminUIDs {
		if strings.TrimSpace(superUID) == uid {
			return true
		}
	}
	return false
}

// Health exposes only the caller's counters to regular users. Node and
// gateway-wide metrics are reserved for super-admins.
func (h *Handler) Health(c fiber.Ctx) error {
	principal := auth.PrincipalFromContext(c)
	if principal == nil || strings.TrimSpace(principal.UID) == "" {
		// Unauthenticated: return minimal response only
		return c.JSON(fiber.Map{
			"status": "ok",
		})
	}

	uid := principal.UID
	if !h.isSuperAdminUID(uid) {
		ctx := c.Context()
		// Follow owner and device indexes instead of scanning every tenant's
		// sessions and grants on each dashboard refresh.
		devices, _ := h.store.ListDevicesByOwner(ctx, uid)
		routes, _ := h.store.ListIntegrationRoutesByOwner(ctx, uid)
		var grants, sessions int
		for _, dev := range devices {
			deviceGrants, _ := h.store.ListShareGrantsByDevice(ctx, dev.DeviceID)
			for _, g := range deviceGrants {
				if g != nil && g.OwnerUID == uid {
					grants++
				}
			}
			deviceSessions, _ := h.store.ListSessionsByDevice(ctx, dev.DeviceID)
			for _, s := range deviceSessions {
				if s != nil && s.OwnerUID == uid {
					sessions++
				}
			}
		}
		return c.JSON(fiber.Map{
			"status": "ok", "state_backend": h.cfg.StateBackend,
			"devices": len(devices), "routes": len(routes),
			"grants": grants, "sessions": sessions,
		})
	}

	// Super-admin: return full global stats.
	devices, _ := h.store.CountDevices(c.Context())
	grants, _ := h.store.CountShareGrants(c.Context())
	sessions, _ := h.store.CountSessions(c.Context())
	routes, _ := h.store.CountIntegrationRoutes(c.Context())
	eventBacklogs, _ := h.store.CountSessionEventBacklogs(c.Context())

	h.mu.RLock()
	agents := len(h.agents)
	tunnels := len(h.tunnelConns)
	inflight := len(h.inflightRequests)
	h.mu.RUnlock()

	return c.JSON(fiber.Map{
		"status":         "ok",
		"state_backend":  h.cfg.StateBackend,
		"devices":        devices,
		"grants":         grants,
		"sessions":       sessions,
		"agents":         agents,
		"routes":         routes,
		"tunnels":        tunnels,
		"inflight":       inflight,
		"event_backlogs": eventBacklogs,
	})
}
