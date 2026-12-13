package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	handshakeNonceBytes          = 16
	handshakePublicKeyBytes      = 32
	handshakeHashBytes           = 32
	handshakeSignatureBytes      = 64
	maxHandshakeErrorBytes       = 512
	maxRequesterUIDBytes         = 256
	maxRequesterEmailBytes       = 320
	maxRequesterDisplayNameBytes = 256
)

func validateCanonicalBase64Size(value string, decodedSize int) error {
	if decodedSize <= 0 || len(value) != base64.StdEncoding.EncodedLen(decodedSize) {
		return fmt.Errorf("invalid encoded length")
	}
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != decodedSize {
		return fmt.Errorf("invalid base64")
	}
	if !bytes.Equal([]byte(value), []byte(base64.StdEncoding.EncodeToString(decoded))) {
		return fmt.Errorf("non-canonical base64")
	}
	return nil
}

func truncateHandshakeError(value string) string {
	value = strings.TrimSpace(value)
	if len(value) <= maxHandshakeErrorBytes {
		return value
	}
	value = value[:maxHandshakeErrorBytes]
	for len(value) > 0 && !utf8.ValidString(value) {
		value = value[:len(value)-1]
	}
	return value
}

func validateID(value, label string) (string, error) {
	value = strings.Clone(strings.TrimSpace(value))
	if value == "" {
		return "", fmt.Errorf("%s is required", label)
	}
	if len(value) < 3 || len(value) > 128 {
		return "", fmt.Errorf("invalid %s", label)
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		switch r {
		case '-', '_', '.', ':':
			continue
		default:
			return "", fmt.Errorf("invalid %s", label)
		}
	}
	return value, nil
}

// validateClientInstanceID mirrors the official web/desktop contract. It is
// intentionally optional; legacy clients omit it and participate only in the
// narrowly scoped at-cap migration recovery.
func validateClientInstanceID(value string) (string, error) {
	value = strings.Clone(strings.TrimSpace(value))
	if value == "" {
		return "", nil
	}
	if len(value) > 96 {
		return "", fmt.Errorf("invalid client_instance_id")
	}
	for i, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		if i > 0 && (r == '.' || r == '_' || r == ':' || r == '-') {
			continue
		}
		return "", fmt.Errorf("invalid client_instance_id")
	}
	return value, nil
}

// validateConversationID keeps conversation directories in their own
// namespace. Generic IDs intentionally permit values such as `index.json` and
// `.writer.lock`; accepting those as conversation IDs lets a device-side store
// collide with profile metadata even when path traversal itself is blocked.
func validateConversationID(value string) (string, error) {
	value = strings.Clone(strings.TrimSpace(value))
	if len(value) < len("conv_")+1 || len(value) > 128 {
		return "", fmt.Errorf("invalid conversation_id")
	}
	// Keep this validator in exact parity with
	// ConversationStore.assertConversationId. The gateway must never finish a
	// handshake for a directory name the device will reject on first bind.
	if !strings.HasPrefix(value, "conv_") || strings.Contains(value, "..") || strings.HasSuffix(value, ".") {
		return "", fmt.Errorf("invalid conversation_id")
	}
	first := value[len("conv_")]
	if !((first >= 'a' && first <= 'z') || (first >= '0' && first <= '9') || first == '-' || first == '_') {
		return "", fmt.Errorf("invalid conversation_id")
	}
	for _, r := range value[len("conv_"):] {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			continue
		}
		return "", fmt.Errorf("invalid conversation_id")
	}
	if quarantineConversationIDSuffix(value) {
		return "", fmt.Errorf("invalid conversation_id")
	}
	return value, nil
}

func quarantineConversationIDSuffix(value string) bool {
	const marker = ".corrupt-"
	idx := strings.LastIndex(strings.ToLower(value), marker)
	if idx < 0 || idx+len(marker) == len(value) {
		return false
	}
	for _, r := range value[idx+len(marker):] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// validateMessageID keeps compatibility with existing short client ids (for
// example "m1") while bounding every gateway/device/AAD/transcript copy.
func validateMessageID(value string) (string, error) {
	value = strings.Clone(strings.TrimSpace(value))
	if value == "" || len(value) > 128 {
		return "", fmt.Errorf("invalid message_id")
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		switch r {
		case '-', '_', '.', ':':
			continue
		default:
			return "", fmt.Errorf("invalid message_id")
		}
	}
	return value, nil
}

// validateIdempotencyKey bounds every retained in-memory/Redis guard key and
// keeps control characters or header punctuation out of derived store keys.
// Official clients use UUIDs (desktop prefixes them with "gw_post_").
func validateIdempotencyKey(value string) (string, error) {
	value = strings.Clone(strings.TrimSpace(value))
	if value == "" || len(value) > 128 {
		return "", fmt.Errorf("invalid X-Idempotency-Key header")
	}
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		switch r {
		case '-', '_', '.', ':':
			continue
		default:
			return "", fmt.Errorf("invalid X-Idempotency-Key header")
		}
	}
	return value, nil
}

// defaultConversationIDForSession preserves the legacy deterministic fallback
// without letting the `conv_` prefix push a long (but valid) session id beyond
// the conversation-id length bound. Lowercase hex stays canonical on
// case-folding filesystems.
func defaultConversationIDForSession(sessionID string) string {
	candidate := "conv_" + sessionID
	if normalized, err := validateConversationID(candidate); err == nil {
		return normalized
	}
	sum := sha256.Sum256([]byte(sessionID))
	return fmt.Sprintf("conv_%x", sum[:])
}

func canonicalEmail(email string) string {
	email = strings.TrimSpace(strings.ToLower(email))
	if email == "" || !strings.Contains(email, "@") {
		return ""
	}
	parts := strings.Split(email, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return email
}

func effectiveGrantStatus(grant *shareGrant, now int64) string {
	status := strings.TrimSpace(grant.Status)
	if status == "pending" && grant.InviteTokenExpiresAt > 0 && now > grant.InviteTokenExpiresAt {
		return "expired"
	}
	if (status == "pending" || status == "active") && grant.GrantExpiresAt > 0 && now > grant.GrantExpiresAt {
		return "expired"
	}
	return status
}

// hasActiveGrant reports whether uid has an active grant for deviceID.
// Must be called without holding h.mu (the store handles its own concurrency).
func (h *Handler) hasActiveGrant(ctx context.Context, deviceID, uid string, now int64) bool {
	if deviceID == "" || uid == "" {
		return false
	}
	grants, err := h.store.ListShareGrantsByDevice(ctx, deviceID)
	if err != nil {
		return false
	}
	for _, grant := range grants {
		if grant == nil || grant.GranteeUID != uid {
			continue
		}
		if effectiveGrantStatus(grant, now) == "active" {
			return true
		}
	}
	return false
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func inviteURL(frontendURL, publicBaseURL, token string) string {
	// Prefer the configured frontend URL when set, so deployments with a
	// separate frontend domain or custom share-accept flow keep working.
	// Fall back to the built-in console when no frontend is configured.
	base := strings.TrimRight(strings.TrimSpace(frontendURL), "/")
	if base == "" || base == "https://example.com" {
		base = strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
		if base == "" {
			base = "https://example.com"
		}
		// Stock installs use the built-in console.
		return base + "/console#/share/" + token
	}
	// Custom frontend — use the frontend's share path convention.
	return base + "/share/" + token
}

func asString(value any) string {
	switch v := value.(type) {
	case string:
		return v
	default:
		return ""
	}
}
