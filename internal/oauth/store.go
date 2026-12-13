package oauth

import "time"

// OAuthStore is the interface for persisting OAuth authorization codes and
// refresh tokens. Implementations must be safe for concurrent use.
type OAuthStore interface {
	// putAuthCode stores an authorization code record with the given TTL.
	// Returns an error if the record could not be persisted.
	putAuthCode(code string, rec authorizationCodeRecord, ttl time.Duration) error

	// getAuthCode retrieves an authorization code record without deleting it.
	// Returns (record, true, nil) on success, (zero, false, nil) if not
	// found/expired, or (zero, false, err) on store failure. Used to validate
	// client binding and PKCE before consuming the code.
	getAuthCode(code string) (authorizationCodeRecord, bool, error)

	// consumeAuthCode atomically retrieves and deletes an authorization code.
	// Returns (record, true, nil) on success, (zero, false, nil) if the code
	// does not exist or has expired, or (zero, false, err) on store failure.
	consumeAuthCode(code string) (authorizationCodeRecord, bool, error)

	// putRefreshToken stores a refresh token record with the given TTL.
	// Returns an error if the record could not be persisted.
	putRefreshToken(token string, rec refreshTokenRecord, ttl time.Duration) error

	// getRefreshFamily locates a family using a current or recently consumed
	// token. Callers must verify the client before rotation or revocation.
	getRefreshFamily(token string) (refreshTokenRecord, bool, error)

	// rotateRefreshToken atomically replaces the active token or revokes the
	// whole family on replay. A missing or revoked family cannot be recreated.
	rotateRefreshToken(oldToken, newToken string, rec refreshTokenRecord, ttl time.Duration) (bool, error)

	// revokeRefreshFamily invalidates the current token and all earlier ones.
	revokeRefreshFamily(familyID string) error

	// close stops any background goroutines (e.g. sweeper).
	close()
}
