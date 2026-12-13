package gateway

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"oss-commands-gateway/internal/auth"
	"oss-commands-gateway/internal/httputil"
)

func (h *Handler) CreateShareInvite(c fiber.Ctx) error {
	principal := auth.PrincipalFromContext(c)
	if principal == nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}

	var req createShareInviteRequest
	if err := c.Bind().Body(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid json body"})
	}
	deviceID, err := validateID(req.DeviceID, "deviceId")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}
	granteeEmail := canonicalEmail(req.Email)
	if granteeEmail == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid email"})
	}
	if canonicalEmail(principal.Email) == granteeEmail {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "cannot invite yourself"})
	}

	inviteTTL := req.InviteTokenTtlSeconds
	if inviteTTL <= 0 {
		inviteTTL = defaultInviteTTLSeconds
	}
	if inviteTTL > maxInviteTTLSeconds {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "inviteTokenTtlSeconds exceeds maximum"})
	}
	if !validShareGrantCJSONInteger(req.GrantExpiresAt) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "grantExpiresAt is outside the supported range"})
	}

	now := time.Now().UTC().Unix()
	inviteExpiresAt := now + inviteTTL
	rec, found, err := h.store.GetDevice(c.Context(), deviceID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read device"})
	}
	if !found {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "device not found"})
	}
	if rec.OwnerUID != principal.UID {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "you do not own this device"})
	}

	token, err := httputil.RandomToken(32)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to generate invite token"})
	}
	tokenHash := hashToken(token)
	grantID := "gr_" + strings.ReplaceAll(uuid.NewString(), "-", "")

	grant := &shareGrant{
		GrantID:              grantID,
		DeviceID:             deviceID,
		OwnerUID:             principal.UID,
		OwnerEmail:           canonicalEmail(principal.Email),
		GranteeEmail:         granteeEmail,
		Role:                 "collaborator",
		Status:               "pending",
		InviteTokenHash:      tokenHash,
		InviteTokenExpiresAt: inviteExpiresAt,
		GrantExpiresAt:       req.GrantExpiresAt,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	// Use atomic create-if-absent to prevent duplicate grants from
	// concurrent requests for the same (deviceID, granteeEmail) pair.
	created, ok, err := h.store.CreateShareGrantIfAbsent(c.Context(), grant, now)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to save grant"})
	}
	if !ok {
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "an active or pending grant already exists for this email and device"})
	}
	grant = created
	if err := h.store.SaveInviteGrantMapping(c.Context(), tokenHash, grantID); err != nil {
		// Roll back the persisted grant to prevent an orphaned pending
		// grant that has no redeemable invite token (which would
		// permanently block future invites for this email/device pair).
		grant.Status = "revoked"
		grant.UpdatedAt = time.Now().UTC().Unix()
		_ = h.store.SaveShareGrant(c.Context(), grant)
		_ = h.store.DeleteShareGrantFromDeviceIndex(c.Context(), grant.DeviceID, grant.GrantID)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to save invite"})
	}

	if err := h.durable.PutGrant(c.Context(), grant); err != nil {
		// The token has never been returned. Retire this unique pending grant
		// locally even during an outage so the owner can invite the email again.
		grant.Status = "revoked"
		grant.RevokedAt = time.Now().Unix()
		grant.UpdatedAt = grant.RevokedAt
		grant.RevokedByUID = principal.UID
		saveErr := h.store.SaveShareGrant(c.Context(), grant)
		indexErr := h.store.DeleteShareGrantFromDeviceIndex(c.Context(), grant.DeviceID, grantID)
		inviteErr := h.store.DeleteInviteGrantMapping(c.Context(), tokenHash)
		durableErr := h.durable.PutGrant(c.Context(), grant)
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error": "invite_write_not_confirmed", "grantId": grantID,
			"live_change_may_have_applied": saveErr != nil || indexErr != nil || inviteErr != nil || durableErr != nil,
			"message":                      "Check this grant ID and revoke any remaining invite before creating a new one.",
		})
	}

	return c.Status(fiber.StatusCreated).JSON(fiber.Map{
		"grantId":              grantID,
		"status":               "pending",
		"inviteUrl":            inviteURL(h.cfg.FrontendURL, h.cfg.PublicBaseURL, token),
		"inviteTokenExpiresAt": inviteExpiresAt,
		"grantExpiresAt":       req.GrantExpiresAt,
	})
}

func (h *Handler) AcceptShareInvite(c fiber.Ctx) error {
	principal := auth.PrincipalFromContext(c)
	if principal == nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	acceptorEmail := canonicalEmail(principal.Email)
	if acceptorEmail == "" {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "email is required to accept invites"})
	}

	var req acceptShareInviteRequest
	if err := c.Bind().Body(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid json body"})
	}
	token := strings.TrimSpace(req.Token)
	if token == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "token is required"})
	}
	granteeDeviceID := ""
	if strings.TrimSpace(req.DeviceID) != "" {
		deviceID, err := validateID(req.DeviceID, "deviceId")
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
		rec, exists, err := h.store.GetDevice(c.Context(), deviceID)
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read device"})
		}
		if !exists || rec.OwnerUID != principal.UID {
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "you do not own this device"})
		}
		granteeDeviceID = deviceID
	}

	now := time.Now().UTC().Unix()
	tokenHash := hashToken(token)
	grant, err := h.store.AcceptShareInviteAtomic(c.Context(), tokenHash, principal.UID, acceptorEmail, granteeDeviceID, now)
	if err != nil {
		switch {
		case errors.Is(err, ErrInviteNotFound):
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "invite not found or already used"})
		case errors.Is(err, ErrInviteGrantNotFound):
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "invite not found"})
		case errors.Is(err, ErrInviteExpired):
			return c.Status(fiber.StatusGone).JSON(fiber.Map{"error": "invite has expired"})
		case errors.Is(err, ErrInviteEmailMismatch):
			return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "email does not match this invite"})
		default:
			var statusErr *InviteStatusError
			if errors.As(err, &statusErr) {
				return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": fmt.Sprintf("invite is %s", statusErr.Status)})
			}
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to accept invite"})
		}
	}

	if err := h.durable.PutGrant(c.Context(), grant); err != nil {
		// Acceptance consumes the invitation. Never recreate a pending grant,
		// which could also race a revocation or another invite for this email.
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error": "acceptance_write_not_confirmed", "grantId": grant.GrantID, "live_change_may_have_applied": true,
			"message": "Access may already be active. Ask the owner to check this grant, revoke it and send a new invitation.",
		})
	}

	return c.JSON(fiber.Map{
		"grantId":  grant.GrantID,
		"deviceId": grant.DeviceID,
		"role":     grant.Role,
		"status":   grant.Status,
	})
}

func (h *Handler) ListShareGrants(c fiber.Ctx) error {
	principal := auth.PrincipalFromContext(c)
	if principal == nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	deviceID, err := validateID(c.Params("device_id"), "device_id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}

	now := time.Now().UTC().Unix()
	rec, found, err := h.store.GetDevice(c.Context(), deviceID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read device"})
	}
	if !found {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "device not found"})
	}
	if rec.OwnerUID != principal.UID {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "you do not own this device"})
	}
	deviceGrants, err := h.store.ListAllShareGrantsByDevice(c.Context(), deviceID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read grants"})
	}
	grants := make([]fiber.Map, 0)
	for _, grant := range deviceGrants {
		grants = append(grants, fiber.Map{
			"grantId":         grant.GrantID,
			"granteeEmail":    grant.GranteeEmail,
			"granteeUid":      grant.GranteeUID,
			"granteeDeviceId": grant.GranteeDeviceID,
			"role":            grant.Role,
			"status":          effectiveGrantStatus(grant, now),
			"grantExpiresAt":  grant.GrantExpiresAt,
			"acceptedAt":      grant.AcceptedAt,
			"createdAt":       grant.CreatedAt,
		})
	}

	return c.JSON(fiber.Map{
		"deviceId": deviceID,
		"grants":   grants,
	})
}

func grantPersistenceFailure(c fiber.Ctx) error {
	return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": "grant_revocation_not_persisted", "retryable": true})
}

func (h *Handler) RevokeShareGrant(c fiber.Ctx) error {
	principal := auth.PrincipalFromContext(c)
	if principal == nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	grantID := strings.TrimSpace(c.Params("grant_id"))
	if grantID == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "grant_id is required"})
	}

	grant, found, err := h.store.GetShareGrantForRevocation(c.Context(), grantID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read grant"})
	}
	if !found {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "grant not found"})
	}
	if grant.OwnerUID != principal.UID {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}
	if grant.Status != "revoked" && grant.Status != "pending" && grant.Status != "active" {
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": fmt.Sprintf("cannot revoke grant in %s state", grant.Status)})
	}
	return h.finishGrantRevocation(c, grant, principal.UID)
}

func (h *Handler) LeaveShareGrant(c fiber.Ctx) error {
	principal := auth.PrincipalFromContext(c)
	if principal == nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	grantID := strings.TrimSpace(c.Params("grant_id"))
	if grantID == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "grant_id is required"})
	}

	grant, found, err := h.store.GetShareGrantForRevocation(c.Context(), grantID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read grant"})
	}
	if !found {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "grant not found"})
	}
	if grant.GranteeUID != principal.UID {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}
	if grant.Status != "revoked" && grant.Status != "active" {
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": fmt.Sprintf("cannot leave grant in %s state", grant.Status)})
	}
	return h.finishGrantRevocation(c, grant, principal.UID)
}

// A previous attempt may have committed the revocation to either store and
// failed before clearing the index or closing streams. Retry all cleanup even
// when the grant is already terminal, preserving the original revocation.
func (h *Handler) finishGrantRevocation(c fiber.Ctx, grant *shareGrant, uid string) error {
	save := grant.Status != "revoked" || !validShareGrantCJSONInteger(grant.GrantExpiresAt)
	if grant.Status != "revoked" {
		grant.Status = "revoked"
		grant.RevokedAt = time.Now().UTC().Unix()
		grant.RevokedByUID = uid
		grant.UpdatedAt = grant.RevokedAt
	}
	if !validShareGrantCJSONInteger(grant.GrantExpiresAt) {
		grant.GrantExpiresAt = 0
	}
	if err := h.durable.PutGrant(c.Context(), grant); err != nil {
		return grantPersistenceFailure(c)
	}
	if save {
		if err := h.store.SaveShareGrant(c.Context(), grant); err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to save grant"})
		}
	}
	if grant.GranteeUID != "" {
		h.evictSubscribersByUID(c.Context(), grant.GranteeUID, grant.DeviceID)
	}
	if err := h.store.DeleteShareGrantFromDeviceIndex(c.Context(), grant.DeviceID, grant.GrantID); err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to update grant index"})
	}
	if grant.InviteTokenHash != "" {
		if err := h.store.DeleteInviteGrantMapping(c.Context(), grant.InviteTokenHash); err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to clear invite"})
		}
	}
	return c.JSON(fiber.Map{"grantId": grant.GrantID, "status": "revoked"})
}
