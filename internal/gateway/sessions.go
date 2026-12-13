package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"

	"oss-commands-gateway/internal/auth"
)

const (
	handshakeRetryInterval = 5 * time.Second
	relayRecoveryTimeout   = 5 * time.Second
	// Bound offline/pending session creation per requester and device. The
	// device runtime enforces the same active-conversation magnitude, but the
	// gateway must protect its own durable keys before any frame reaches it.
	maxActiveSessionsPerRequesterDevice = 50
)

func (h *Handler) PostHandshakeClientInit(c fiber.Ctx) error {
	principal := auth.PrincipalFromContext(c)
	if principal == nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}

	sessionID, err := validateID(c.Params("session_id"), "session_id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}

	var body map[string]any
	if err := c.Bind().Body(&body); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid request body"})
	}
	if body == nil {
		body = make(map[string]any)
	}

	deviceID, err := validateID(firstStringMap(body, "device_id", "deviceId"), "device_id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}
	clientEphemeral := strings.TrimSpace(firstStringMap(body, "client_ephemeral_public_key", "clientEphemeralPublicKey"))
	clientNonce := strings.TrimSpace(firstStringMap(body, "client_session_nonce", "clientSessionNonce"))
	handshakeID, err := validateID(firstStringMap(body, "handshake_id", "handshakeId"), "handshake_id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}
	conversationID := strings.TrimSpace(firstStringMap(body, "conversation_id", "conversationId"))
	if conversationID == "" {
		conversationID = defaultConversationIDForSession(sessionID)
	} else {
		conversationID, err = validateConversationID(conversationID)
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
	}
	clientInstanceID, err := validateClientInstanceID(firstStringMap(body, "client_instance_id", "clientInstanceId"))
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}
	protocolVersion, cryptoSuite, err := parseHandshakeProtocol(body)
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}
	keyBytes := handshakePublicKeyBytes
	if protocolVersion == pqHandshakeVersion {
		keyBytes = mlkem768PublicKeyBytes
		clientEphemeral, _ = body["client_ephemeral_public_key"].(string)
		clientNonce, _ = body["client_session_nonce"].(string)
	}
	if err := validateCanonicalBase64Size(clientNonce, handshakeNonceBytes); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid client_session_nonce"})
	}
	if err := validateCanonicalBase64Size(clientEphemeral, keyBytes); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid ephemeral public key"})
	}
	for _, name := range []string{"agent_ephemeral_public_key", "agentEphemeralPublicKey", "agent_kem_ciphertext", "agent_pq_identity_signature"} {
		if _, exists := body[name]; exists {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "unexpected agent handshake fields in client-init"})
		}
	}
	requesterUID := strings.TrimSpace(principal.UID)
	requesterEmail := strings.TrimSpace(principal.Email)
	requesterDisplayName := strings.TrimSpace(principal.DisplayName)
	if len(requesterUID) == 0 || len(requesterUID) > maxRequesterUIDBytes ||
		len(requesterEmail) > maxRequesterEmailBytes || len(requesterDisplayName) > maxRequesterDisplayNameBytes {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "requester_identity_too_large"})
	}

	now := time.Now().UTC()
	nowUnix := now.Unix()

	device, exists, err := h.store.GetDevice(c.Context(), deviceID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read device"})
	}
	if !exists {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "device not found"})
	}
	if len(strings.TrimSpace(device.OwnerUID)) > maxRequesterUIDBytes {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "device_owner_identity_too_large"})
	}
	if !h.canAccessDeviceForPrincipal(c.Context(), principal.UID, principal.Email, deviceID) {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}
	if protocolVersion == pqHandshakeVersion && !validPQIdentity(device) {
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "post-quantum device identity not registered"})
	}

	state, found, err := h.store.GetSession(c.Context(), sessionID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read session"})
	}
	sessionPreexisted := found
	if found && !h.isSessionMemberForDevice(c.Context(), principal.UID, state, device) {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}
	if !found {
		state = &sessionState{
			SessionID:                sessionID,
			HandshakeID:              handshakeID,
			DeviceID:                 deviceID,
			OwnerUID:                 device.OwnerUID,
			ConversationID:           conversationID,
			ClientInstanceID:         clientInstanceID,
			ProtocolVersion:          protocolVersion,
			CryptoSuite:              cryptoSuite,
			ClientEphemeralPublicKey: clientEphemeral,
			ClientSessionNonce:       clientNonce,
			Status:                   "pending_agent_ack",
			CreatedAt:                nowUnix,
			UpdatedAt:                nowUnix,
			RequesterUID:             requesterUID,
			RequesterEmail:           requesterEmail,
			RequesterDisplayName:     requesterDisplayName,
		}
		created := false
		var supersededSessionIDs []string
		if admissionStore, ok := h.store.(SessionSupersessionStore); ok {
			created, supersededSessionIDs, err = admissionStore.CreateSessionWithRequesterLimitAndSupersession(
				c.Context(), state, maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerRequesterDevice,
			)
		} else {
			created, err = h.store.CreateSessionWithRequesterLimit(c.Context(), state, maxActiveSessionsPerRequesterDevice)
		}
		if errors.Is(err, ErrSessionLimitExceeded) {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error":  "too_many_active_sessions",
				"limit":  maxActiveSessionsPerRequesterDevice,
				"device": deviceID,
			})
		}
		if errors.Is(err, ErrRequesterRetainedSessionLimitExceeded) {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "too_many_retained_sessions", "scope": "requester_device", "limit": maxRetainedSessionsPerRequesterDevice, "device": deviceID,
			})
		}
		if errors.Is(err, ErrDeviceRetainedSessionLimitExceeded) {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "too_many_retained_sessions", "scope": "device", "limit": maxRetainedSessionsPerDevice, "device": deviceID,
			})
		}
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to save session"})
		}
		if !created {
			// A concurrent writer created the session between Get and Create.
			state, found, err = h.store.GetSession(c.Context(), sessionID)
			if err != nil {
				return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read session"})
			}
			if !found {
				return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to save session"})
			}
			if !h.isSessionMemberForDevice(c.Context(), principal.UID, state, device) {
				return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
			}
			sessionPreexisted = true
		} else if len(supersededSessionIDs) > 0 {
			h.retireSupersededSessions(supersededSessionIDs)
		}
	}
	if sessionPreexisted {
		if state.Status == sessionStatusCancelled {
			// Spec 57 follow-up 4: a cancelled session id cannot be reused.
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":      "session_cancelled",
				"session_id": sessionID,
			})
		}
		payloadConflictErr := errors.New("payload_conflict")
		conversationConflictErr := errors.New("conversation_conflict")
		cancelledErr := errors.New("session_cancelled")
		updated, err := h.store.UpdateSession(c.Context(), sessionID, func(sess *sessionState) error {
			if sess.Status == sessionStatusCancelled {
				return cancelledErr
			}
			if sess.DeviceID != deviceID || sess.HandshakeID != handshakeID || sess.ClientEphemeralPublicKey != clientEphemeral || sess.ClientSessionNonce != clientNonce || handshakeVersion(sess) != protocolVersion || sess.CryptoSuite != cryptoSuite {
				return payloadConflictErr
			}
			if sess.RequesterUID != "" && sess.RequesterUID != requesterUID {
				return payloadConflictErr
			}
			if sess.ClientInstanceID != "" && sess.ClientInstanceID != clientInstanceID {
				return payloadConflictErr
			}
			if sess.ClientInstanceID == "" && clientInstanceID != "" {
				sess.ClientInstanceID = clientInstanceID
			}
			if sess.ConversationID != "" && sess.ConversationID != conversationID {
				return conversationConflictErr
			}
			if sess.ConversationID == "" {
				sess.ConversationID = conversationID
			}
			if sess.RequesterUID == "" {
				sess.RequesterUID = strings.TrimSpace(principal.UID)
				sess.RequesterEmail = strings.TrimSpace(principal.Email)
				sess.RequesterDisplayName = strings.TrimSpace(principal.DisplayName)
			}
			sess.UpdatedAt = nowUnix
			return nil
		})
		if errors.Is(err, cancelledErr) {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":      "session_cancelled",
				"session_id": sessionID,
			})
		}
		if errors.Is(err, payloadConflictErr) {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "handshake_id already exists with different payload"})
		}
		if errors.Is(err, conversationConflictErr) {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "handshake_id already exists with different conversation_id"})
		}
		if errors.Is(err, ErrSessionLimitExceeded) {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "too_many_active_sessions", "limit": maxActiveSessionsPerRequesterDevice, "device": deviceID,
			})
		}
		if errors.Is(err, ErrRequesterRetainedSessionLimitExceeded) || errors.Is(err, ErrDeviceRetainedSessionLimitExceeded) {
			scope, limit := "requester_device", maxRetainedSessionsPerRequesterDevice
			if errors.Is(err, ErrDeviceRetainedSessionLimitExceeded) {
				scope, limit = "device", maxRetainedSessionsPerDevice
			}
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "too_many_retained_sessions", "scope": scope, "limit": limit, "device": deviceID,
			})
		}
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to save session"})
		}
		state = updated
		if len(state.SupersededSessionIDs) > 0 {
			h.retireSupersededSessions(state.SupersededSessionIDs)
		}
	}

	relayStatus := state.Status
	relayError := ""
	switch state.Status {
	case "agent_acknowledged":
		relayStatus = "already_acknowledged"
	case "pending_agent_ack", "pending_agent_connection":
		updated, err := h.forwardPendingHandshake(c.Context(), state)
		if errors.Is(err, ErrSessionCancelled) {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":      "session_cancelled",
				"session_id": sessionID,
			})
		}
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to save session"})
		}
		state = updated
		relayStatus = "forwarded_to_agent"
		if state.Status == "pending_agent_connection" {
			relayStatus = state.Status
			relayError = state.LastError
		}
	}

	resp := fiber.Map{
		"status":                      state.Status,
		"session_id":                  state.SessionID,
		"sessionId":                   state.SessionID,
		"handshake_id":                state.HandshakeID,
		"handshakeId":                 state.HandshakeID,
		"conversation_id":             state.ConversationID,
		"conversationId":              state.ConversationID,
		"relay_status":                relayStatus,
		"device_id":                   state.DeviceID,
		"deviceId":                    state.DeviceID,
		"client_ephemeral_public_key": state.ClientEphemeralPublicKey,
		"client_session_nonce":        state.ClientSessionNonce,
	}
	// An ACK can commit before forwarding returns. Include the same
	// signed result that the client would receive from GetHandshake.
	if state.Status == "agent_acknowledged" {
		appendStoredAcknowledgment(resp, state)
	} else {
		appendHandshakeProtocol(resp, state)
	}
	if relayError != "" {
		resp["relay_error"] = relayError
	}
	if state.LastError != "" {
		resp["last_error"] = state.LastError
	}

	return c.Status(fiber.StatusAccepted).JSON(resp)
}

// The agent's signed acknowledgment or refusal may commit before the relay
// attempt returns. Both client-init and GET retries must keep that outcome,
// even when the transport reports an error after delivering the request.
func (h *Handler) forwardPendingHandshake(ctx context.Context, state *sessionState) (*sessionState, error) {
	status, lastError := "pending_agent_ack", ""
	if err := h.sendToAgentForSession(ctx, state.SessionID, h.buildHandshakeRequestFrame(state)); err != nil {
		status, lastError = "pending_agent_connection", truncateHandshakeError(err.Error())
	}
	return h.store.UpdateSession(ctx, state.SessionID, func(sess *sessionState) error {
		if sess.HandshakeID != state.HandshakeID {
			return ErrSessionNotFound
		}
		if err := refuseIfCancelled(sess); err != nil {
			return err
		}
		if sess.Status != "pending_agent_ack" && sess.Status != "pending_agent_connection" {
			return errNoStateChange
		}
		sess.Status, sess.LastError = status, lastError
		sess.UpdatedAt = time.Now().UTC().Unix()
		return nil
	})
}

func (h *Handler) GetHandshake(c fiber.Ctx) error {
	principal := auth.PrincipalFromContext(c)
	if principal == nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	sessionID, err := validateID(c.Params("session_id"), "session_id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}
	handshakeID, err := validateID(c.Params("handshake_id"), "handshake_id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}

	state, found, err := h.store.GetSession(c.Context(), sessionID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read session"})
	}
	if !found {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "session not found"})
	}

	device, deviceFound, deviceErr := h.store.GetDevice(c.Context(), state.DeviceID)
	if deviceErr != nil || !deviceFound || strings.TrimSpace(device.OwnerUID) == "" {
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error":     "device_ownership_unavailable",
			"retryable": true,
		})
	}
	if !h.isSessionMemberForDevice(c.Context(), principal.UID, state, device) {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}

	if state.HandshakeID != handshakeID {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "handshake not found"})
	}
	status := state.Status
	lastUpdatedAt := state.UpdatedAt

	if (status == "pending_agent_ack" || status == "pending_agent_connection") && time.Since(time.Unix(lastUpdatedAt, 0)) >= handshakeRetryInterval {
		updated, err := h.forwardPendingHandshake(c.Context(), state)
		if errors.Is(err, ErrSessionNotFound) {
			return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "handshake not found"})
		}
		if errors.Is(err, ErrSessionCancelled) {
			// Cancelled between the snapshot and the retry: report the
			// terminal status instead of the retry outcome.
			if fresh, found, readErr := h.store.GetSession(c.Context(), sessionID); readErr == nil && found {
				updated, err = fresh, nil
			} else {
				return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read session"})
			}
		}
		if err != nil {
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to save session"})
		}
		state = updated
	}

	resp := fiber.Map{
		"session_id":                  state.SessionID,
		"sessionId":                   state.SessionID,
		"handshake_id":                state.HandshakeID,
		"handshakeId":                 state.HandshakeID,
		"conversation_id":             state.ConversationID,
		"conversationId":              state.ConversationID,
		"device_id":                   state.DeviceID,
		"deviceId":                    state.DeviceID,
		"status":                      state.Status,
		"last_error":                  state.LastError,
		"client_ephemeral_public_key": state.ClientEphemeralPublicKey,
		"created_at":                  time.Unix(state.CreatedAt, 0).UTC().Format(time.RFC3339),
		"updated_at":                  time.Unix(state.UpdatedAt, 0).UTC().Format(time.RFC3339),
	}
	appendStoredAcknowledgment(resp, state)
	return c.JSON(resp)
}

func appendStoredAcknowledgment(resp fiber.Map, state *sessionState) {
	ack := handshakeAcknowledgment{
		version: handshakeVersion(state), suite: state.CryptoSuite,
		ephemeral: state.AgentEphemeralPublicKey, kemCiphertext: state.AgentKEMCiphertext,
		signature: state.AgentIdentitySignature, pqSignature: state.AgentPQIdentitySignature,
		transcript: state.TranscriptHash,
	}
	ack.appendTo(resp)
}

func (h *Handler) PostHandshakeAgentAck(c fiber.Ctx) error {
	principal := auth.PrincipalFromContext(c)
	if principal == nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	sessionID, err := validateID(c.Params("session_id"), "session_id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}

	var body map[string]any
	if err := c.Bind().Body(&body); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid request body"})
	}
	if body == nil {
		body = make(map[string]any)
	}

	deviceID, err := validateID(firstStringMap(body, "device_id", "deviceId"), "device_id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}
	handshakeID, err := validateID(firstStringMap(body, "handshake_id", "handshakeId"), "handshake_id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}
	ack, err := parseHandshakeAcknowledgment(body)
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}

	initial, found, err := h.store.GetSession(c.Context(), sessionID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read session"})
	}
	device, hasDevice, err := h.store.GetDevice(c.Context(), deviceID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read device"})
	}
	if !found {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "handshake not found"})
	}
	if !hasDevice || strings.TrimSpace(device.IdentityKey) == "" {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "device identity not found"})
	}
	if device.OwnerUID != principal.UID {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "device identity not found"})
	}

	if initial == nil || initial.HandshakeID != handshakeID {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "handshake not found"})
	}
	if initial.DeviceID != deviceID {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "device_id mismatch for handshake"})
	}
	if initial.Status == sessionStatusCancelled {
		cancelFrame := buildSessionCancelFrame(initial, initial.RequesterUID, initial.RequesterEmail, "session_cancelled")
		if sendErr := h.sendToAgentForSession(c.Context(), sessionID, cancelFrame); sendErr != nil {
			slog.Debug("session.cancel resend on cancelled ack failed", "session", sessionID, "err", sendErr)
		}
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error":        "session_cancelled",
			"session_id":   sessionID,
			"handshake_id": handshakeID,
		})
	}

	if err := ack.verify(initial, device); err != nil {
		if errors.Is(err, errHandshakeSignature) {
			return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "signature verification failed"})
		}
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}

	conversationID := initial.ConversationID
	if conversationID == "" {
		conversationID = defaultConversationIDForSession(sessionID)
	}
	updatedAt := time.Now().UTC()
	eventFrame := map[string]any{
		"type":            "session.handshake.ack",
		"status":          "agent_acknowledged",
		"session_id":      sessionID,
		"handshake_id":    handshakeID,
		"conversation_id": conversationID,
		"device_id":       deviceID,
		"updated_at":      updatedAt.Format(time.RFC3339),
	}
	ack.appendTo(eventFrame)
	eventPayload, err := json.Marshal(eventFrame)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to encode handshake ack"})
	}

	handshakeNotFoundErr := errors.New("handshake_not_found")
	deviceMismatchErr := errors.New("device_mismatch")
	transcriptMismatchErr := errors.New("transcript_mismatch")
	signatureErr := errors.New("signature_verification_failed")
	var cancelledState *sessionState
	updated, event, err := h.store.UpdateSessionAndAppendLifecycleEvent(c.Context(), sessionID, deviceID, principal.UID, handshakeIdentityToken(device, initial), eventPayload, maxEventBacklog, func(sess *sessionState) error {
		if sess.HandshakeID != handshakeID {
			return handshakeNotFoundErr
		}
		if sess.DeviceID != deviceID {
			return deviceMismatchErr
		}
		if err := refuseIfCancelled(sess); err != nil {
			// Spec 57 follow-up 4: cancel is terminal. The ACK must not
			// revive the record; the device is told below.
			cancelledState = cloneSessionState(sess)
			return err
		}
		if sess.ConversationID == "" {
			sess.ConversationID = defaultConversationIDForSession(sessionID)
		}

		if err := ack.verify(sess, device); err != nil {
			if errors.Is(err, errHandshakeSignature) {
				return signatureErr
			}
			return transcriptMismatchErr
		}
		ack.apply(sess)
		sess.Status = "agent_acknowledged"
		sess.LastError = ""
		sess.UpdatedAt = updatedAt.Unix()
		return nil
	})
	if errors.Is(err, ErrSessionCancelled) {
		if cancelledState != nil {
			// Best effort: make sure the device tears the session down.
			cancelFrame := buildSessionCancelFrame(cancelledState, cancelledState.RequesterUID, cancelledState.RequesterEmail, "session_cancelled")
			if sendErr := h.sendToAgentForSession(c.Context(), sessionID, cancelFrame); sendErr != nil {
				slog.Debug("session.cancel resend on cancelled ack failed", "session", sessionID, "err", sendErr)
			}
		}
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error":        "session_cancelled",
			"session_id":   sessionID,
			"handshake_id": handshakeID,
		})
	}
	switch {
	case errors.Is(err, handshakeNotFoundErr):
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "handshake not found"})
	case errors.Is(err, deviceMismatchErr):
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "device_id mismatch for handshake"})
	case errors.Is(err, transcriptMismatchErr):
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "transcript hash mismatch"})
	case errors.Is(err, signatureErr):
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "signature verification failed"})
	case errors.Is(err, ErrDeviceIdentityMismatch):
		// The key was rotated after the optimistic read/signature check but
		// before the atomic commit. This is a definitive revoked-identity result,
		// not an ambiguous durability failure that the caller should retry.
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "signature verification failed"})
	case errors.Is(err, ErrAgentOwnershipLost):
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "device identity not found"})
	case errors.Is(err, ErrHandshakeAckConflict):
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error":        "handshake_ack_conflict",
			"session_id":   sessionID,
			"handshake_id": handshakeID,
		})
	}
	if err != nil || updated == nil || event.ID == "" {
		if _, recovered, ok := h.recoverCommittedHandshakeAck(initial, eventPayload); ok {
			h.publishSessionEvent(sessionID, recovered)
			if current, currentFound, readErr := h.store.GetSession(c.Context(), sessionID); readErr == nil && currentFound && current != nil {
				updated = current
				err = nil
			}
		}
	}
	if err != nil || updated == nil || updated.HandshakeAckEventID == "" {
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error":        "handshake_ack_not_durable",
			"session_id":   sessionID,
			"handshake_id": handshakeID,
		})
	}
	if updated.Status == sessionStatusCancelled {
		cancelFrame := buildSessionCancelFrame(updated, updated.RequesterUID, updated.RequesterEmail, "session_cancelled")
		if sendErr := h.sendToAgentForSession(c.Context(), sessionID, cancelFrame); sendErr != nil {
			slog.Debug("session.cancel resend on raced cancelled ack failed", "session", sessionID, "err", sendErr)
		}
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error":        "session_cancelled",
			"session_id":   sessionID,
			"handshake_id": handshakeID,
		})
	}
	if event.Data != nil {
		h.publishSessionEvent(sessionID, event)
	}
	return c.Status(fiber.StatusAccepted).JSON(fiber.Map{
		"status":          updated.Status,
		"session_id":      updated.SessionID,
		"sessionId":       updated.SessionID,
		"handshake_id":    updated.HandshakeID,
		"handshakeId":     updated.HandshakeID,
		"conversation_id": updated.ConversationID,
		"conversationId":  updated.ConversationID,
	})
}

func (h *Handler) PostSessionMessage(c fiber.Ctx) error {
	principal := auth.PrincipalFromContext(c)
	if principal == nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	sessionID, err := validateID(c.Params("session_id"), "session_id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}

	idempotencyKeyRaw := strings.TrimSpace(c.Get("X-Idempotency-Key"))
	if idempotencyKeyRaw == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "missing X-Idempotency-Key header"})
	}
	idempotencyKey, err := validateIdempotencyKey(idempotencyKeyRaw)
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}

	var payload map[string]any
	if err := c.Bind().Body(&payload); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid request body"})
	}
	if payload == nil {
		payload = make(map[string]any)
	}
	messageID := strings.TrimSpace(firstStringMap(payload, "message_id", "messageId"))
	if messageID != "" {
		messageID, err = validateMessageID(messageID)
		if err != nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
		}
	}
	// An encrypted frame was already bound to message_id in its reconstructed
	// AAD and inner ciphertext before this POST existed. Inventing an id here
	// makes decryption/identifier validation fail at the device after consuming
	// sequence and usage. Reject before any limiter, idempotency, sequence, or
	// usage reservation; server-generated ids remain a legacy-plaintext-only
	// compatibility path below.
	envelopeViolation := validateEncryptedEnvelope(payload)
	if envelopeViolation == "" && messageID == "" {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "invalid message_id"})
	}

	state, found, err := h.store.GetSession(c.Context(), sessionID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read session"})
	}
	if !found {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "session not found"})
	}

	device, deviceFound, deviceErr := h.store.GetDevice(c.Context(), state.DeviceID)
	if deviceErr != nil || !deviceFound || strings.TrimSpace(device.OwnerUID) == "" {
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error":     "device_ownership_unavailable",
			"retryable": true,
		})
	}
	if !h.isSessionMemberForDevice(c.Context(), principal.UID, state, device) {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}

	handshakeStatus := state.Status
	handshakeID := state.HandshakeID
	conversationID := state.ConversationID
	// Derive the billable owner from the device's current owner rather than
	// the stale OwnerUID captured at session creation time. This ensures that
	// after a device ownership transfer, usage is charged to the new owner.
	ownerUID := strings.TrimSpace(device.OwnerUID)
	lastSeq := state.SeqClientToAgent

	if handshakeStatus == sessionStatusCancelled {
		// Spec 57 follow-up 4: a cancelled session no longer accepts messages.
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error":           "session_cancelled",
			"session_id":      sessionID,
			"conversation_id": conversationID,
		})
	}

	if handshakeStatus != "agent_acknowledged" {
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error":           "handshake_not_ready",
			"status":          handshakeStatus,
			"session_id":      sessionID,
			"handshake_id":    handshakeID,
			"conversation_id": conversationID,
		})
	}

	// Spec 57 follow-up 2: optional plaintext kind hint. Telemetry and
	// per-kind limits only — never a billing exemption. The real kind is
	// inside the ciphertext, so this value is client-asserted and can only
	// make a frame subject to stricter limits:
	//   - every frame's body bytes are metered against the daily payload
	//     byte budget (ATTACHMENT_DAILY_BYTE_LIMIT) below, whatever the hint
	//     or size, so chunking an attachment into small `prompt` frames
	//     spends the same budget;
	//   - every frame counts against SESSION_FRAMES_PER_SECOND;
	//   - attachment-class frames (explicit hint, or body above
	//     AttachmentHintFreeBytes) additionally count against the stricter
	//     ATTACHMENT_FRAMES_PER_SECOND.
	messageKind, kindOK := normalizeMessageKind(firstStringMap(payload, "message_kind", "messageKind"))
	if !kindOK {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error":           "invalid_message_kind",
			"session_id":      sessionID,
			"conversation_id": conversationID,
		})
	}
	bodyBytes := int64(len(c.Body()))
	if bodyBytes > maxAgentRelayPayloadBytes {
		return c.Status(fiber.StatusRequestEntityTooLarge).JSON(fiber.Map{
			"error":       "message_too_large",
			"limit_bytes": maxAgentRelayPayloadBytes,
		})
	}
	attachmentClass := isAttachmentClassFrame(messageKind, bodyBytes, h.cfg.AttachmentHintFreeBytes)
	limiterNow := time.Now().UTC()
	limiterMember := frameRateMember(sessionID, principal.UID, idempotencyKey)
	if !h.allowSessionFrame(c.Context(), sessionID, frameClassAll, h.cfg.SessionFramesPerSecond, limiterNow, limiterMember) {
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
			"error":            "session_rate_limited",
			"session_id":       sessionID,
			"conversation_id":  conversationID,
			"limit_per_second": h.cfg.SessionFramesPerSecond,
		})
	}
	if attachmentClass {
		if !h.allowSessionFrame(c.Context(), sessionID, frameClassAttachment, h.cfg.AttachmentFramesPerSecond, limiterNow, limiterMember) {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error":            "attachment_rate_limited",
				"session_id":       sessionID,
				"conversation_id":  conversationID,
				"limit_per_second": h.cfg.AttachmentFramesPerSecond,
			})
		}
	}
	// The daily byte cap is reserved atomically below, together with the
	// per-message charge, right before the relay.

	clientConversationID := strings.TrimSpace(firstStringMap(payload, "conversation_id", "conversationId"))
	if clientConversationID != "" && conversationID != "" && clientConversationID != conversationID {
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error":           "conversation_mismatch",
			"session_id":      sessionID,
			"handshake_id":    handshakeID,
			"conversation_id": conversationID,
		})
	}

	seq := 0
	if violation := envelopeViolation; violation != "" {
		if h.cfg.RequireEncryptedFrames {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error":           "encryption_required",
				"violation":       violation,
				"session_id":      sessionID,
				"conversation_id": conversationID,
			})
		}
	} else {
		parsedSeq, _ := extractPositiveInt(payload, "seq")
		seq = parsedSeq
		// Replay is refused on the snapshot (a stale snapshot only makes
		// this check more lenient). Contiguity (seq == last+1) is decided
		// under the CAS below, where the value is authoritative.
		if seq <= lastSeq {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":           "replay_detected",
				"violation":       "replay_detected",
				"expected":        lastSeq + 1,
				"session_id":      sessionID,
				"conversation_id": conversationID,
			})
		}
	}

	// Synchronous, non-waiting admission comes before any idempotency/usage
	// reservation. Slow local writes or remote ACK waits cannot accumulate
	// attacker-controlled waiters and payloads.
	releaseRelaySlot, relayAdmitted := h.tryAcquireSessionRelayGate(sessionID, state.DeviceID, ownerUID, bodyBytes)
	if !relayAdmitted {
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
			"error":           "conversation_busy",
			"session_id":      sessionID,
			"conversation_id": conversationID,
		})
	}
	defer releaseRelaySlot()

	now := time.Now().UTC()
	// The idempotency reservation records a per-ATTEMPT nonce (review
	// hardening round 5, P1 #4); every usage reservation token of this
	// request derives from it, so a fresh reservation under a released key
	// can never resolve an ambiguous reply from an earlier, refunded attempt.
	reserved, attemptNonce, idempErr := h.reserveIdempotencyAttempt(c.Context(), sessionID, principal.UID, idempotencyKey)
	if idempErr != nil {
		if errors.Is(idempErr, ErrStateCapacityExceeded) {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "idempotency_capacity_exceeded"})
		}
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to check idempotency key"})
	}
	if !reserved {
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error":      "duplicate_request",
			"session_id": sessionID,
		})
	}

	if messageID == "" {
		messageID = newSessionMessageID()
	}

	payload["type"] = "session.message"
	payload["message_id"] = messageID
	payload["requester_uid"] = principal.UID
	if strings.TrimSpace(principal.Email) == "" {
		payload["requester_email"] = nil
	} else {
		payload["requester_email"] = principal.Email
	}
	if strings.TrimSpace(principal.DisplayName) == "" {
		payload["requester_display_name"] = nil
	} else {
		payload["requester_display_name"] = principal.DisplayName
	}
	payload["requester"] = map[string]any{
		"uid":          principal.UID,
		"email":        payload["requester_email"],
		"display_name": payload["requester_display_name"],
	}
	payload["received_at"] = now.Format(time.RFC3339)
	payload["session_id"] = sessionID
	payload["handshake_id"] = handshakeID
	if conversationID != "" {
		payload["conversation_id"] = conversationID
	}

	reservedSeq := 0
	previousSeq := 0
	if seq > 0 {
		// Review hardening round 3: the seq CAS and the relay attempt run
		// under one per-session gate on this node, so seq N+1 cannot be
		// admitted here before the relay of seq N has been attempted here
		// (see tryAcquireSessionRelayGate for the exact guarantee).
		// Review hardening round 4 (P1 #4): refuse a poisoned seq. When a
		// prior message on this seq had a usage charge that may stand but
		// whose relay did not complete, the seq was rolled back and durably
		// poisoned; re-admitting it here would charge the owner a second
		// time once the short idempotency window had expired. Checked under
		// the relay gate (serialised) so it cannot race a concurrent admit.
		if poisoned, perr := h.store.IsSeqPoisoned(c.Context(), sessionID, seq); perr != nil {
			if relErr := h.releaseIdempotencyKey(c.Context(), sessionID, principal.UID, idempotencyKey, attemptNonce); relErr != nil {
				slog.Warn("idempotency key release failed on poison check error", "session", sessionID, "err", relErr)
			}
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to check sequence"})
		} else if poisoned {
			expected := lastSeq + 1
			if fresh, found, ferr := h.store.GetSession(c.Context(), sessionID); ferr == nil && found && fresh != nil {
				expected = fresh.SeqClientToAgent + 1
			}
			if relErr := h.releaseIdempotencyKey(c.Context(), sessionID, principal.UID, idempotencyKey, attemptNonce); relErr != nil {
				slog.Warn("idempotency key release failed on poisoned seq", "session", sessionID, "err", relErr)
			}
			slog.Warn("poisoned seq refused; a prior charge for this seq may stand", "session", sessionID, "seq", seq)
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":           "duplicate_request",
				"violation":       "replay_detected",
				"expected":        expected,
				"session_id":      sessionID,
				"conversation_id": conversationID,
			})
		}

		expected := 0
		updated, err := h.store.UpdateSession(c.Context(), sessionID, func(sess *sessionState) error {
			// Re-check liveness under the same optimistic-version step
			// that reserves the seq: the snapshot read at the top of the
			// handler may predate a concurrent cancel (hardening round 2).
			if err := refuseIfCancelled(sess); err != nil {
				return err
			}
			if sess.Status != "agent_acknowledged" {
				return errSessionNotLive
			}
			// Admission is strictly contiguous: exactly last+1. The device
			// runtime requires the same (unexpected_seq_expected_N_got_M),
			// so a gap admitted here would only be rejected there after
			// being charged.
			expected = sess.SeqClientToAgent + 1
			if seq <= sess.SeqClientToAgent {
				return errSeqReplay
			}
			if seq != expected {
				return errSeqGap
			}
			// The record's poison set is AUTHORITATIVE (review hardening
			// round 5, P1 #6): it lives as long as the session, unlike the
			// TTL'd key marker checked above, so a retained guard can never
			// expire before the session it protects.
			if sess.hasPoisonedSeq(seq) {
				return errSeqPoisoned
			}
			previousSeq = sess.SeqClientToAgent
			sess.SeqClientToAgent = seq
			sess.UpdatedAt = now.Unix()
			return nil
		})
		if errors.Is(err, ErrSessionCancelled) || errors.Is(err, errSessionNotLive) {
			if relErr := h.releaseIdempotencyKey(c.Context(), sessionID, principal.UID, idempotencyKey, attemptNonce); relErr != nil {
				slog.Warn("idempotency key release failed on non-live session", "session", sessionID, "err", relErr)
			}
			if errors.Is(err, ErrSessionCancelled) {
				return c.Status(fiber.StatusConflict).JSON(fiber.Map{
					"error":           "session_cancelled",
					"session_id":      sessionID,
					"conversation_id": conversationID,
				})
			}
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":           "handshake_not_ready",
				"session_id":      sessionID,
				"handshake_id":    handshakeID,
				"conversation_id": conversationID,
			})
		}
		if errors.Is(err, errSeqPoisoned) {
			if err := h.releaseIdempotencyKey(c.Context(), sessionID, principal.UID, idempotencyKey, attemptNonce); err != nil {
				slog.Warn("idempotency key release failed on poisoned seq", "session", sessionID, "err", err)
			}
			slog.Warn("poisoned seq refused by the session record; a prior charge for this seq may stand", "session", sessionID, "seq", seq)
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":           "duplicate_request",
				"violation":       "replay_detected",
				"expected":        expected,
				"session_id":      sessionID,
				"conversation_id": conversationID,
			})
		}
		if errors.Is(err, errSeqReplay) {
			if err := h.releaseIdempotencyKey(c.Context(), sessionID, principal.UID, idempotencyKey, attemptNonce); err != nil {
				slog.Warn("idempotency key release failed on replay",
					"session", sessionID, "err", err)
			}
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":           "replay_detected",
				"violation":       "replay_detected",
				"expected":        expected,
				"session_id":      sessionID,
				"conversation_id": conversationID,
			})
		}
		if errors.Is(err, errSeqGap) {
			if err := h.releaseIdempotencyKey(c.Context(), sessionID, principal.UID, idempotencyKey, attemptNonce); err != nil {
				slog.Warn("idempotency key release failed on unexpected seq",
					"session", sessionID, "err", err)
			}
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":           "unexpected_seq",
				"violation":       "unexpected_seq",
				"expected":        expected,
				"seq":             seq,
				"session_id":      sessionID,
				"conversation_id": conversationID,
			})
		}
		if err != nil {
			if err := h.releaseIdempotencyKey(c.Context(), sessionID, principal.UID, idempotencyKey, attemptNonce); err != nil {
				slog.Warn("idempotency key release failed on session update error",
					"session", sessionID, "err", err)
			}
			return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to save session"})
		}
		state = updated
		reservedSeq = seq
	}

	// rollbackRelayReservations undoes the seq advance and — only when
	// releaseIdempotency is true — the idempotency reservation. Only for
	// outcomes where the frame was definitely NOT accepted by the device.
	// The idempotency guard is KEPT (releaseIdempotency=false) whenever a
	// usage charge may still stand (failed or ambiguous refund, ambiguous
	// reservation): a retry of the same idempotency key then answers 409
	// `duplicate_request` instead of charging a second time (review
	// hardening round 3).
	rollbackRelayReservations := func(releaseIdempotency bool) {
		// Request cancellation is a common reason the caller reaches this path.
		// Recovery must outlive c.Context() or a confirmed refund can leave the
		// seq/idempotency reservations stranded. Each corrective store operation
		// gets its own bounded detached context so one timeout does not suppress
		// the fallback guard operation.
		withRecoveryContext := func(fn func(context.Context) error) error {
			recoveryCtx, cancel := context.WithTimeout(context.Background(), relayRecoveryTimeout)
			defer cancel()
			return fn(recoveryCtx)
		}
		if !releaseIdempotency {
			// A usage charge may stand but the frame was not delivered. The
			// guard must outlive the short idempotency window (review
			// hardening round 4, P1 #4): durably poison the seq and extend
			// the idempotency key, so a later retry — same key, or the same
			// seq under a fresh key — is refused instead of charging the
			// owner again.
			//
			// Round 5 (P1 #5): the poison writes come FIRST and the seq is
			// rolled back ONLY once they are applied, in one atomic store
			// step (PoisonSeqAndRollback: one critical section in memory,
			// one Lua script on Redis). If the guard cannot be retained the
			// seq stays CONSUMED — the safe direction: a retry of that seq
			// is refused as a replay, so a standing charge can never be
			// paired with a reusable seq.
			guardTTL := h.retainedGuardTTL()
			idemStoreKey := idempotencyCompoundKey(sessionID, principal.UID, idempotencyKey)
			if reservedSeq > 0 {
				var rolled bool
				err := withRecoveryContext(func(recoveryCtx context.Context) error {
					var rollbackErr error
					rolled, rollbackErr = h.store.PoisonSeqAndRollback(recoveryCtx, sessionID, reservedSeq, previousSeq, idemStoreKey, attemptNonce, guardTTL)
					return rollbackErr
				})
				if err != nil {
					slog.Error("failed to retain seq guard; seq left consumed (not rolled back) so it cannot be re-admitted",
						"session", sessionID, "seq", reservedSeq, "owner", ownerUID, "err", err)
					// Best effort on the key alone; the seq stays consumed
					// regardless.
					if kerr := withRecoveryContext(func(recoveryCtx context.Context) error {
						return h.poisonIdempotencyKey(recoveryCtx, sessionID, principal.UID, idempotencyKey, attemptNonce)
					}); kerr != nil {
						slog.Error("failed to extend idempotency guard TTL; guard may expire early",
							"session", sessionID, "owner", ownerUID, "err", kerr)
					}
				} else if !rolled {
					slog.Warn("seq guard retained but the seq had already moved; nothing rolled back",
						"session", sessionID, "seq", reservedSeq, "owner", ownerUID)
				}
			} else if err := withRecoveryContext(func(recoveryCtx context.Context) error {
				return h.poisonIdempotencyKey(recoveryCtx, sessionID, principal.UID, idempotencyKey, attemptNonce)
			}); err != nil {
				slog.Error("failed to extend idempotency guard TTL; guard may expire early",
					"session", sessionID, "owner", ownerUID, "err", err)
			}
			slog.Warn("idempotency guard kept: a usage charge may stand for this message; retries answer duplicate_request",
				"session", sessionID, "message_id", messageID, "owner", ownerUID)
			return
		}
		if reservedSeq > 0 {
			_ = withRecoveryContext(func(recoveryCtx context.Context) error {
				_, updateErr := h.store.UpdateSession(recoveryCtx, sessionID, func(sess *sessionState) error {
					if sess.SeqClientToAgent == reservedSeq {
						sess.SeqClientToAgent = previousSeq
						sess.UpdatedAt = time.Now().UTC().Unix()
					}
					return nil
				})
				return updateErr
			})
		}
		if err := withRecoveryContext(func(recoveryCtx context.Context) error {
			return h.releaseIdempotencyKey(recoveryCtx, sessionID, principal.UID, idempotencyKey, attemptNonce)
		}); err != nil {
			slog.Warn("idempotency key release failed; client may see duplicate_request until TTL expires",
				"session", sessionID, "err", err)
		}
	}

	// Reserve usage atomically BEFORE the relay: the daily message limit and
	// the daily payload byte cap are each checked and incremented in one
	// step (Lua on Redis, one critical section in memory), so concurrent
	// requests cannot collectively exceed them. Every accepted POST — prompt,
	// control, attachment, and an ambiguous `delivery_unconfirmed` relay —
	// costs one message and its body bytes; the reservations are refunded
	// only when the relay fails DEFINITELY (the device provably never saw
	// the frame).
	//
	// Backend outcomes (review hardening round 4, P1 #3): the reserve script
	// records its outcome under a durable, readable token BEFORE returning,
	// so an ambiguous (lost reply) round trip is RESOLVED, not assumed.
	//   - DEFINITE failure (nothing applied): 503 `usage_unavailable`, seq
	//     and idempotency rolled back, `retryable: true`. No node-local
	//     fallback.
	//   - AMBIGUOUS reply, token records CHARGED: proceed as charged (the
	//     charge is durable; the receipt is refundable on a definite relay
	//     failure).
	//   - AMBIGUOUS reply, token records LIMITED: 402/413 exactly as if the
	//     reply had arrived — a lost LIMITED can no longer bypass a hard
	//     limit.
	//   - AMBIGUOUS reply, token UNREADABLE: 503 `usage_unavailable` with the
	//     guard KEPT (`retryable: false`) and nothing relayed — the charge
	//     may stand, so a retry must not double-charge.
	resTokenBase := reservationTokenBase(sessionID, principal.UID, idempotencyKey, attemptNonce)
	var (
		messageReceipt *usageReservation
		bytesReceipt   *usageReservation
	)
	refundMessageOnly := func() (clean bool) {
		if h.usage == nil {
			return true
		}
		if err := h.usage.refundMessage(c.Context(), messageReceipt); err != nil {
			slog.Warn("message refund failed or skipped; charge may stand, keeping idempotency guard",
				"session", sessionID, "message_id", messageID, "owner", ownerUID, "receipt", messageReceipt, "err", err)
			return false
		}
		return true
	}
	usageUnavailable := func(err error, releaseIdempotency bool) error {
		slog.Warn("usage backend unavailable (definite); failing closed", "session", sessionID, "owner", ownerUID, "err", err)
		rollbackRelayReservations(releaseIdempotency)
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error":           "usage_unavailable",
			"session_id":      sessionID,
			"conversation_id": conversationID,
			"retryable":       releaseIdempotency,
		})
	}
	if h.usage != nil {
		var (
			limit       int64
			entitlement gatewayEntitlement
		)
		if h.cfg.EnforceUsageEntitlements {
			entitlement = h.usage.resolveGatewayEntitlement(c.Context(), ownerUID)
			limit = entitlement.DailyMessageLimit
		}
		// Empty messageID: the idempotency reservation above already
		// prevents duplicate charges, and a usage-layer dedupe keyed on a
		// client-chosen id would be a bypass vector.
		receipt, messagesToday, err := h.usage.tryConsumeMessageAt(c.Context(), ownerUID, 1, limit, resTokenBase+":m", now)
		if errors.Is(err, errUsageLimitExceeded) {
			rollbackRelayReservations(true)
			return c.Status(fiber.StatusPaymentRequired).JSON(fiber.Map{
				"error":              "daily_message_limit_exceeded",
				"message":            "Daily message limit reached for this account.",
				"tier":               entitlement.Tier,
				"subscription":       entitlement.SubscriptionStatus,
				"messages_today":     messagesToday,
				"daily_limit":        limit,
				"period":             "today",
				"day":                usageDay(now),
				"upgrade_required":   true,
				"entitlement_source": entitlement.Source,
			})
		}
		if err != nil {
			// The reserve failed and (for an ambiguous reply) the outcome
			// could not be resolved from the token. Fail closed. An ambiguous
			// error means the charge MAY stand, so KEEP the guard (not
			// retryable); a definite error applied nothing, so release it
			// (retryable).
			return usageUnavailable(err, !isAmbiguousUsageError(err))
		}
		messageReceipt = receipt

		// Payload byte budget: EVERY frame's observed body bytes, whatever
		// the hint or size (see Config.AttachmentDailyByteLimit).
		bytesRes, used, err := h.usage.tryConsumeAttachmentBytesAt(c.Context(), ownerUID, bodyBytes, h.cfg.AttachmentDailyByteLimit, resTokenBase+":b", now)
		if errors.Is(err, errUsageLimitExceeded) {
			clean := refundMessageOnly()
			rollbackRelayReservations(clean)
			return c.Status(fiber.StatusRequestEntityTooLarge).JSON(fiber.Map{
				"error":                  "attachment_byte_limit_exceeded",
				"session_id":             sessionID,
				"conversation_id":        conversationID,
				"attachment_bytes_today": used,
				"daily_byte_limit":       h.cfg.AttachmentDailyByteLimit,
				"period":                 "today",
			})
		}
		if err != nil {
			// Nothing (readable) applied for the bytes and the frame will not
			// be relayed, so the message charge is refunded. When the byte
			// outcome is ambiguous (may stand) the guard is kept even if the
			// message refund was clean.
			clean := refundMessageOnly()
			return usageUnavailable(err, clean && !isAmbiguousUsageError(err))
		}
		bytesReceipt = bytesRes
	}

	// refundUsage reverses both reservations. Only for DEFINITE relay
	// failures (see relay_outcome.go). Returns false when a charge may
	// still stand (refund failed, or the reservation was ambiguous and is
	// deliberately not refunded), in which case the caller must keep the
	// idempotency guard.
	refundUsage := func() (clean bool) {
		if h.usage == nil {
			return true
		}
		if err := h.usage.refundUsage(c.Context(), messageReceipt, bytesReceipt); err != nil {
			slog.Warn("usage refund bundle failed or skipped; charge may stand, keeping idempotency guard",
				"session", sessionID, "message_id", messageID, "owner", ownerUID,
				"message_receipt", messageReceipt, "bytes_receipt", bytesReceipt, "err", err)
			return false
		}
		return true
	}

	// Last liveness check before the write. For frames that carried a seq
	// the CAS above already refused a cancelled record; this covers
	// plaintext frames (no seq) and narrows the window for the rest.
	//
	// Residual window (documented, not closed): a cancel that is persisted
	// AFTER this read and BEFORE the write below still lets this frame reach
	// the device, possibly after the device already received
	// `session.cancel`. The device-side runtime rejects frames for a
	// cancelled conversation, and any device→client response loses the
	// seq CAS in handleAgentFrame (status re-checked under the same
	// version step), so nothing is appended or acknowledged as live; the
	// client only sees the 202 for this POST. Closing it fully would need
	// the relay write and the status check inside one store transaction.
	if fresh, found, err := h.store.GetSession(c.Context(), sessionID); err == nil && found && fresh != nil && fresh.Status != "agent_acknowledged" {
		clean := refundUsage()
		rollbackRelayReservations(clean)
		if fresh.Status == sessionStatusCancelled {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":           "session_cancelled",
				"session_id":      sessionID,
				"conversation_id": conversationID,
			})
		}
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error":           "handshake_not_ready",
			"status":          fresh.Status,
			"session_id":      sessionID,
			"handshake_id":    handshakeID,
			"conversation_id": conversationID,
		})
	}

	if err := h.sendToAgentForSession(c.Context(), sessionID, payload); err != nil {
		if !isDefiniteRelayFailure(err) {
			// Ambiguous: a write or publish was attempted (or timed out),
			// so the device MAY have the frame. Do NOT roll back the
			// idempotency key, the seq, or the usage charge — a client
			// retry must not deliver the same message twice, and every
			// accepted POST costs one message.
			slog.Warn("relay delivery ambiguous; preserving idempotency reservation and usage charge",
				"session", sessionID, "code", relayFailureCode(err), "err", err)
			return c.Status(fiber.StatusAccepted).JSON(fiber.Map{
				"status":          "delivery_unconfirmed",
				"session_id":      sessionID,
				"conversation_id": conversationID,
			})
		}
		// Definite failure — the device never saw the frame, so the usage
		// reservation and seq advance are rolled back; the idempotency key
		// is released only when every refund is confirmed.
		slog.Info("relay definite failure; refunding reservations", "session", sessionID, "code", relayFailureCode(err), "err", err)
		clean := refundUsage()
		rollbackRelayReservations(clean)
		if errors.Is(err, ErrSessionCancelled) {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":           "session_cancelled",
				"session_id":      sessionID,
				"conversation_id": conversationID,
			})
		}
		if errors.Is(err, errSessionNotLive) {
			return c.Status(fiber.StatusConflict).JSON(fiber.Map{
				"error":           "handshake_not_ready",
				"session_id":      sessionID,
				"conversation_id": conversationID,
			})
		}
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error":           "agent_unavailable",
			"session_id":      sessionID,
			"conversation_id": conversationID,
		})
	}

	slog.Debug("session message forwarded",
		"session", sessionID, "kind", messageKind, "attachment_class", attachmentClass, "bytes", bodyBytes, "owner", ownerUID)

	return c.Status(fiber.StatusAccepted).JSON(fiber.Map{
		"status":          "forwarded_to_agent",
		"session_id":      sessionID,
		"sessionId":       sessionID,
		"handshake_id":    handshakeID,
		"handshakeId":     handshakeID,
		"conversation_id": conversationID,
		"conversationId":  conversationID,
		"message_id":      messageID,
		"messageId":       messageID,
	})
}

// PostSessionCancel forwards a `session.cancel` frame to the agent so it can
// release per-session resources immediately when the requester closes their
// browser tab or hits "End session". Naturally idempotent — multiple calls
// for the same session are no-ops once the agent has already cleaned up.
//
// Cancel frames are NOT encrypted (they carry only session_id and lifecycle
// metadata) which lets the gateway itself originate them — useful for
// `navigator.sendBeacon`-style cleanup where the browser may not be able to
// build a fresh seq/AAD pair.
func (h *Handler) PostSessionCancel(c fiber.Ctx) error {
	principal := auth.PrincipalFromContext(c)
	if principal == nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	sessionID, err := validateID(c.Params("session_id"), "session_id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}

	state, found, err := h.store.GetSession(c.Context(), sessionID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read session"})
	}
	if !found {
		// No session means nothing to cancel — return 202 so beacon-style
		// callers don't see an error after the tab is already closing.
		return c.Status(fiber.StatusAccepted).JSON(fiber.Map{
			"status":     "noop",
			"reason":     "session_not_found",
			"session_id": sessionID,
		})
	}

	if !h.isSessionMemberDynamic(c.Context(), principal.UID, state) {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}

	frame := buildSessionCancelFrame(state, principal.UID, principal.Email, "")

	// Spec 57 follow-up 4: cancel is terminal at ANY handshake stage. Retire
	// the record first, regardless of whether the cancel frame reaches the
	// device: `/messages`, client-init, and every handshake ACK path (HTTP
	// or WS) refuse the session from now on (409 session_cancelled), and
	// the store rejects any transition out of `cancelled`. SSE subscribers
	// keep the stream for a short grace so they can observe the device's
	// `session.cancelled` frame; the record + events are deleted once that
	// frame arrives (or by the idle sweep if it never does).
	alreadyCancelled, err := h.markSessionCancelled(c.Context(), sessionID)
	if errors.Is(err, ErrSessionNotFound) {
		// Raced with deletion: nothing is left to accept messages.
		return c.Status(fiber.StatusAccepted).JSON(fiber.Map{
			"status":     "noop",
			"reason":     "session_not_found",
			"session_id": sessionID,
		})
	}
	if err != nil {
		// Hardening round 2: the record may still be active and would keep
		// accepting messages, so this is NOT a 202. No `session.cancel` is
		// relayed either — the device must not tear down a session the
		// gateway still considers live. markSessionCancelled is idempotent,
		// so the client simply retries.
		slog.Warn("session cancel status update failed; not relaying cancel", "session", sessionID, "err", err)
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{
			"error":      "cancel_not_persisted",
			"session_id": sessionID,
			"retryable":  true,
		})
	}
	if !alreadyCancelled {
		h.forgetSessionFrameRate(sessionID)
		// Review hardening round 4 (P1 #5): keep SSE streams open until the
		// device confirms (which schedules eviction+deletion at
		// confirmation+grace) or the hard cap elapses. Evicting at the plain
		// grace measured from the initial cancel would tear a stream down
		// before a late `session.cancelled` could be replayed.
		h.scheduleCancelBackstopEviction(sessionID)
	}

	// Always tell the device, even before the handshake completed: it
	// discards any partial state and answers with `session.cancelled`,
	// which triggers the record cleanup.
	if err := h.sendToAgentForSession(c.Context(), sessionID, frame); err != nil {
		// Treat any forwarding failure as best-effort — the device's idle
		// timeout eventually reaps an abandoned runtime session (two hours by
		// default), while the gateway record follows the cancel cleanup policy.
		code := relayFailureCode(err)
		if code == relayCodeAgentNotConnected || code == relayCodeSessionNotFound {
			if code == relayCodeAgentNotConnected && !alreadyCancelled {
				// No device will ever confirm this cancel, so retire the
				// record on the grace timer instead of waiting for the
				// idle sweep. Only the transition call owns this timer;
				// idempotent cancel retries must not allocate one each.
				h.scheduleCancelledSessionCleanup(sessionID)
			}
			return c.Status(fiber.StatusAccepted).JSON(fiber.Map{
				"status":     "noop",
				"reason":     code,
				"session_id": sessionID,
			})
		}
		slog.Warn("session.cancel forwarding failed", "session", sessionID, "err", err)
		return c.Status(fiber.StatusAccepted).JSON(fiber.Map{
			"status":     "delivery_unconfirmed",
			"session_id": sessionID,
		})
	}

	return c.Status(fiber.StatusAccepted).JSON(fiber.Map{
		"status":     "forwarded_to_agent",
		"session_id": sessionID,
	})
}

func (h *Handler) GetSessionEvents(c fiber.Ctx) error {
	principal := auth.PrincipalFromContext(c)
	if principal == nil {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{"error": "unauthorized"})
	}
	sessionID, err := validateID(c.Params("session_id"), "session_id")
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}
	lifecycleCtx, finish, admitted := h.beginSSEWork(c.RequestCtx().Conn())
	if !admitted {
		return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"error": "gateway_shutting_down"})
	}
	handedOff := false
	defer func() {
		if !handedOff {
			finish()
		}
	}()
	lastEventID := strings.Clone(strings.TrimSpace(c.Get("Last-Event-ID")))

	state, found, err := h.store.GetSession(lifecycleCtx, sessionID)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "failed to read session"})
	}
	if !found {
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": "session not found"})
	}
	if !h.isSessionMemberDynamic(lifecycleCtx, principal.UID, state) {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "forbidden"})
	}
	if h.cancelStreamRejected(state, time.Now().UTC()) {
		// Past the cancel eviction deadline a cancelled session has nothing
		// left to stream. Before the deadline the stream stays admittable so
		// a late `session.cancelled` confirmation can still be replayed
		// (review hardening round 4, P1 #5).
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{
			"error":      "session_cancelled",
			"session_id": sessionID,
		})
	}

	// Subscribe before replay to avoid missing events in the gap
	sub, admitted := h.subscribe(sessionID, principal.UID)
	if !admitted {
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
			"error":      "too_many_subscribers",
			"session_id": sessionID,
		})
	}

	c.Set(fiber.HeaderContentType, "text/event-stream")
	c.Set(fiber.HeaderCacheControl, "no-cache")
	c.Set(fiber.HeaderConnection, "keep-alive")
	c.Set("X-Accel-Buffering", "no")

	if err := c.SendStreamWriter(func(w *bufio.Writer) {
		defer finish()
		defer h.unsubscribe(sessionID, sub)
		select {
		case <-lifecycleCtx.Done():
			return
		default:
		}
		if err := writeSSEComment(w, "connected"); err != nil {
			return
		}
		// isEvicted is a helper that checks whether the subscriber has been
		// evicted without blocking.
		isEvicted := func() bool {
			select {
			case <-sub.evicted:
				return true
			default:
				return false
			}
		}

		// A later notification must never move the cursor past an earlier
		// stored frame whose notification was lost. Read in log order and
		// preserve the cursor on failed reads so the heartbeat can retry.
		lastSentID := lastEventID
		drain := func() bool {
			for _, evt := range h.replayEvents(lifecycleCtx, sessionID, lastSentID) {
				if lifecycleCtx.Err() != nil || isEvicted() {
					return false
				}
				if err := writeSSEEvent(w, evt); err != nil {
					return false
				}
				lastSentID = evt.ID
			}
			return true
		}
		if !drain() {
			return
		}
		// Heartbeat + durable-log catch-up interval. Shorter than the
		// cancel grace (validated in config) so a stream that missed the
		// bus delivery of `session.cancelled` catches it up from the
		// durable log before the record and events are deleted.
		heartbeat := time.NewTicker(h.sseCatchup())
		defer heartbeat.Stop()
		for {
			// Prioritize eviction check so revoked clients disconnect
			// immediately even if sub.ch has buffered events.
			if isEvicted() {
				return
			}
			select {
			case <-lifecycleCtx.Done():
				return
			case <-sub.evicted:
				// Subscriber evicted (slow client or auth revoked)
				return
			case <-sub.catchup:
				if !drain() {
					return
				}
			case evt := <-sub.ch:
				// A single drain can cover several queued notifications.
				if eventIDGreaterThan(evt.ID, lastSentID) && !drain() {
					return
				}
			case <-heartbeat.C:
				// Re-fetch session state so authorization checks reflect
				// current ownership and grant state rather than the snapshot
				// captured at subscription time.
				freshState, found, err := h.store.GetSession(lifecycleCtx, sessionID)
				if err != nil || !found {
					return
				}
				if !h.isSessionMemberDynamic(lifecycleCtx, principal.UID, freshState) {
					_ = writeSSEComment(w, "authorization_revoked")
					return
				}
				if h.cancelStreamRejected(freshState, time.Now().UTC()) {
					// Cross-node cancel: the eviction timers in
					// PostSessionCancel / scheduleCancelledSessionCleanup
					// only reach subscribers on their own node, so a
					// stream held on another node closes here, on the next
					// heartbeat after the eviction deadline (review
					// hardening round 4, P1 #5: the deadline follows the
					// device's confirmation, so a late `session.cancelled`
					// is replayed on the catch-up pass below before this
					// closes). Nothing can be appended for a cancelled
					// session in the meantime (device frames lose the seq
					// CAS in handleAgentFrame).
					_ = writeSSEComment(w, "session_cancelled")
					return
				}
				// Recover the last frame when no later notification arrives.
				if !drain() {
					return
				}
				if err := writeSSEComment(w, "heartbeat"); err != nil {
					return
				}
			}
		}
	}); err != nil {
		return err
	}
	handedOff = true
	return nil
}

func (h *Handler) buildHandshakeRequestFrame(state *sessionState) map[string]any {
	if state == nil {
		return nil
	}
	frame := map[string]any{
		"type":                        "session.handshake.request",
		"session_id":                  state.SessionID,
		"handshake_id":                state.HandshakeID,
		"conversation_id":             state.ConversationID,
		"device_id":                   state.DeviceID,
		"client_ephemeral_public_key": state.ClientEphemeralPublicKey,
		"client_session_nonce":        state.ClientSessionNonce,
	}
	appendHandshakeProtocol(frame, state)
	// Spec 57 follow-up 3: let the device bind a conversation to its
	// requester at handshake time instead of on the first message.
	for k, v := range requesterFieldsForFrame(state.RequesterUID, state.RequesterEmail, state.RequesterDisplayName) {
		frame[k] = v
	}
	return frame
}

func newSessionMessageID() string {
	return "msg_" + strings.ReplaceAll(uuid.NewString(), "-", "")
}

// isSessionMemberDynamic checks whether the given UID currently has access to the session
// by evaluating the device's current owner and active grant state dynamically.
// This fetches the device's live ownership from the store rather than relying on
// the OwnerUID captured at session creation time, so that device ownership changes
// (e.g. via PutDeviceIdentityKey) are immediately reflected.
// Must be called without holding h.mu.
func (h *Handler) isSessionMemberDynamic(ctx context.Context, uid string, state *sessionState) bool {
	if state == nil {
		return false
	}

	deviceID := state.DeviceID

	// Dynamically check the device's current owner rather than relying on
	// state.OwnerUID, which may be stale if ownership was transferred after
	// the session was created.
	device, found, err := h.store.GetDevice(ctx, deviceID)
	if err != nil || !found || strings.TrimSpace(device.OwnerUID) == "" {
		return false
	}
	return h.isSessionMemberForDevice(ctx, uid, state, device)
}

func (h *Handler) isSessionMemberForDevice(ctx context.Context, uid string, state *sessionState, device deviceRecord) bool {
	if state == nil || state.DeviceID == "" || device.DeviceID != state.DeviceID {
		return false
	}
	currentOwnerUID := strings.TrimSpace(device.OwnerUID)

	// Current device owner always has access
	if uid == currentOwnerUID {
		return true
	}

	// A session created by one grantee is private to that requester. Other
	// grantees of the same device must not read/cancel/bill/disrupt it merely
	// by learning the session id. Legacy records without RequesterUID retain
	// the old any-active-grantee rule until they age out.
	requesterUID := strings.TrimSpace(state.RequesterUID)
	if requesterUID != "" && uid != requesterUID {
		return false
	}
	now := time.Now().UTC().Unix()
	return h.hasActiveGrant(ctx, state.DeviceID, uid, now)
}
