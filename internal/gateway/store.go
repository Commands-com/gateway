package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// Lifecycle attempt markers outlive the bounded in-process retry by a wide
	// margin and, unlike the event backlog, are not discarded when newer events
	// trim the stream. The per-session cap fails closed under abusive churn.
	lifecycleAttemptRetention      = 2 * time.Minute
	maxLifecycleAttemptsPerSession = 4096
	// Route activation/deactivation outcomes are immutable commit proofs. They
	// must outlive ingress/idempotency retries and are capped on the memory
	// backend rather than evicting a live proof and replaying a mutation.
	routeActivationOutcomeRetention = 7 * 24 * time.Hour
	maxRouteActivationOutcomes      = 200_000
)

type RouteLease struct {
	RouteID        string
	NodeID         string
	OwnerToken     string
	RenewalAttempt string
	ExpiresAt      time.Time
}

type activeRouteBinding struct {
	DeviceID         string `json:"device_id"`
	NodeID           string `json:"node_id,omitempty"`
	OwnerToken       string `json:"owner_token,omitempty"`
	PreviousDeviceID string `json:"previous_device_id,omitempty"`
}

type SessionMutator func(*sessionState) error
type IntegrationRouteMutator func(*integrationRoute) error

var (
	ErrSessionNotFound        = errors.New("session_not_found")
	ErrSessionVersionConflict = errors.New("session_version_conflict")
	// ErrHandshakeAckConflict means a completed handshake was retried with a
	// different cryptographic outcome. Idempotency is exact-outcome only: a
	// conflicting ACK must never be reported as accepted while the durable
	// record still contains the first key material.
	ErrHandshakeAckConflict = errors.New("handshake_ack_conflict")
	// ErrSessionCancelled is returned by UpdateSession and SaveSession when a
	// write would move a session out of `cancelled`. Cancel is terminal
	// (Spec 57 follow-up 4): no handshake ACK, message, or result path may
	// revive a cancelled record, and the store enforces that regardless of
	// caller or write path.
	ErrSessionCancelled                      = errors.New("session_cancelled")
	ErrSessionLimitExceeded                  = errors.New("session_limit_exceeded")
	ErrRequesterRetainedSessionLimitExceeded = errors.New("requester_retained_session_limit_exceeded")
	ErrDeviceRetainedSessionLimitExceeded    = errors.New("device_retained_session_limit_exceeded")
	ErrStateCapacityExceeded                 = errors.New("state_capacity_exceeded")
	ErrEventCapacityExceeded                 = errors.New("event_capacity_exceeded")
	ErrDeviceIdentityMismatch                = errors.New("device_identity_mismatch")
	// ErrAgentOwnershipLost means a generation-conditional presence write was
	// not applied because the exact (node, connection) ownership lease was
	// missing or had moved to another generation.
	ErrAgentOwnershipLost = errors.New("agent_ownership_lost")
	// ErrAgentOwnershipFenceLost means the short-lived distributed exclusion
	// lease no longer carries this holder's token. It is distinct from
	// ErrAgentOwnershipLost, which describes the device's longer-lived
	// node+connection generation.
	ErrAgentOwnershipFenceLost = errors.New("agent_ownership_fence_lost")
	// ErrAgentOwnershipFenceUncertain means the store could not prove that a
	// distributed exclusion lease remained valid. Callers must fail closed and
	// treat any non-transactional side effect attempted under it as ambiguous.
	ErrAgentOwnershipFenceUncertain = errors.New("agent_ownership_fence_uncertain")
	errNoStateChange                = errors.New("no_state_change")
	// ErrIdempotencyAttemptMismatch means a stale request tried to release or
	// poison a key that a newer attempt now owns. Callers must leave the newer
	// attempt and the session sequence untouched (the expiry/reacquire ABA
	// case).
	ErrIdempotencyAttemptMismatch = errors.New("idempotency_attempt_mismatch")
	ErrRouteNotFound              = errors.New("route_not_found")
	ErrRouteVersionConflict       = errors.New("route_version_conflict")
	ErrRouteForbidden             = errors.New("forbidden")
	ErrInviteNotFound             = errors.New("invite_not_found")
	ErrInviteGrantNotFound        = errors.New("invite_grant_not_found")
	ErrInviteGrantInvalid         = errors.New("invite_grant_invalid")
	ErrInviteExpired              = errors.New("invite_expired")
	ErrInviteEmailMismatch        = errors.New("invite_email_mismatch")
)

func sameHandshakeAckOutcome(current, candidate *sessionState) bool {
	if current == nil || candidate == nil {
		return false
	}
	currentConversationID := strings.TrimSpace(current.ConversationID)
	if currentConversationID == "" {
		currentConversationID = defaultConversationIDForSession(current.SessionID)
	}
	candidateConversationID := strings.TrimSpace(candidate.ConversationID)
	if candidateConversationID == "" {
		candidateConversationID = defaultConversationIDForSession(candidate.SessionID)
	}
	return current.SessionID == candidate.SessionID &&
		current.HandshakeID == candidate.HandshakeID &&
		current.DeviceID == candidate.DeviceID &&
		currentConversationID == candidateConversationID &&
		handshakeVersion(current) == handshakeVersion(candidate) &&
		current.CryptoSuite == candidate.CryptoSuite &&
		current.AgentKEMCiphertext == candidate.AgentKEMCiphertext &&
		current.AgentPQIdentitySignature == candidate.AgentPQIdentitySignature &&
		current.AgentEphemeralPublicKey == candidate.AgentEphemeralPublicKey &&
		current.AgentIdentitySignature == candidate.AgentIdentitySignature &&
		current.TranscriptHash == candidate.TranscriptHash &&
		current.Status == candidate.Status &&
		current.LastError == candidate.LastError
}

// validateFencedGeneration prevents a malformed "fenced" call from silently
// selecting an unfenced internal code path. Every public ...Fenced store method
// must require the complete durable generation as well as the short lease
// token before it reads or mutates state.
func validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken string) error {
	if strings.TrimSpace(fenceToken) == "" {
		return ErrAgentOwnershipFenceLost
	}
	if strings.TrimSpace(deviceID) == "" ||
		strings.TrimSpace(expectedOwnerUID) == "" ||
		strings.TrimSpace(nodeID) == "" ||
		strings.TrimSpace(connID) == "" {
		return ErrAgentOwnershipLost
	}
	return nil
}

func cloneSessionEvent(event sessionEvent) sessionEvent {
	event.Data = bytes.Clone(event.Data)
	return event
}

// AgentOwnershipFenceLease is a renewable, fail-closed exclusion lease.
// Lost closes only when the lease is definitely lost or can no longer be
// proven valid; normal Release does not close it. Err returns the stable first
// loss cause after Lost closes. Check atomically compares the lease token and
// refreshes its TTL. Release is idempotent and reports whether the holder still
// owned the token, account, and durable connection generation at a final
// validation point after the protected operation. Deleting the exact token is
// best-effort cleanup after that proof; an ambiguous delete can delay the next
// acquisition until the refreshed lease expires, but does not invalidate a
// successful final validation.
type AgentOwnershipFenceLease interface {
	Lost() <-chan struct{}
	Err() error
	Token() string
	Check(ctx context.Context) error
	Release() (held bool, err error)
}

type InviteStatusError struct {
	Status string
}

func (e *InviteStatusError) Error() string {
	return "invite_status:" + e.Status
}

type StateStore interface {
	// Devices
	SaveDevice(ctx context.Context, dev deviceRecord) error
	GetDevice(ctx context.Context, deviceID string) (deviceRecord, bool, error)
	ListDevices(ctx context.Context) ([]deviceRecord, error)
	ListDevicesByOwner(ctx context.Context, ownerUID string) ([]deviceRecord, error)
	UpdateDeviceIdentity(ctx context.Context, deviceID string, fn func(*deviceRecord)) error
	// SetDeviceOnline records presence for one connection generation. It is a
	// no-op unless (nodeID, connID) is still the device's owning generation,
	// returning ErrAgentOwnershipLost when it was not applied:
	// the ownership fence is not sufficient on its own, because a holder whose
	// lease was lost or expired mid-write would otherwise blind-write a newer
	// socket's presence and leave the device durably unroutable.
	SetDeviceOnline(ctx context.Context, deviceID, nodeID, connID string, at time.Time, ttl time.Duration) error
	// SetDeviceOnlineFenced publishes presence only while the exact account,
	// durable connection generation, and short ownership-fence token are all
	// still current at the write's commit point.
	SetDeviceOnlineFenced(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID, fenceToken string, at time.Time, ttl time.Duration) error
	// RenewAgentConnectionFenced atomically refreshes the durable owner lease,
	// short exclusion fence, and matching connected-presence generation.
	RenewAgentConnectionFenced(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID, fenceToken string, at time.Time, ownerTTL, presenceTTL time.Duration) error
	// FinalizeAgentConnection publishes a newly claimed connection only while
	// the account and durable generation are exact and no different reconnect
	// intent is pending. It atomically sets presence and renews the owner TTL;
	// setup invokes it after releasing the short exclusion fence.
	FinalizeAgentConnection(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID string, at time.Time, ownerTTL, presenceTTL time.Duration) error
	SetDeviceOffline(ctx context.Context, deviceID, nodeID, connID string) error
	TouchDevicePresence(ctx context.Context, deviceID, nodeID, connID string, at time.Time, ttl time.Duration) error

	// ClaimAgentOwnership atomically verifies the device's current account
	// owner and sets the owning node+conn for that device.
	// Returns the previous owner (nodeID, connID) so the caller can evict it.
	// If the device was already owned by the same node+conn, this is a no-op.
	ClaimAgentOwnership(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID string, ttl time.Duration) (prevNodeID, prevConnID string, err error)
	// GetAgentOwner returns the current owning node+conn for a device.
	GetAgentOwner(ctx context.Context, deviceID string) (nodeID, connID string, ok bool, err error)
	// CheckAgentOwnership atomically verifies both the device's current account
	// owner and its exact node+connection lease. This fences sockets that keep
	// an otherwise-valid lease across an account ownership transfer.
	CheckAgentOwnership(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID string) (bool, error)
	// AcquireAgentOwnershipFence verifies the exact account/node/connection
	// generation and prevents ClaimAgentOwnership from changing it until the
	// returned lease is released. A valid lease can still be lost later; callers
	// must observe Lost and inspect Release rather than treating acquisition as
	// a permanent validity decision.
	AcquireAgentOwnershipFence(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID string) (lease AgentOwnershipFenceLease, valid bool, err error)
	// RenewAgentOwnership extends the TTL of the ownership record only if the
	// caller still owns it. Returns true if the renewal succeeded.
	RenewAgentOwnership(ctx context.Context, deviceID, nodeID, connID string, ttl time.Duration) (bool, error)
	// ReleaseAgentOwnership releases ownership only if the caller still owns it.
	ReleaseAgentOwnership(ctx context.Context, deviceID, nodeID, connID string) error

	// Sessions
	CreateSession(ctx context.Context, sess *sessionState) (bool, error)
	// CreateSessionWithRequesterLimit atomically creates a session only when
	// fewer than maxActive live sessions for the same (device, requester)
	// exist. Terminal records remain in the separate per-device retained index
	// until their normal cleanup, but do not consume an active requester slot.
	CreateSessionWithRequesterLimit(ctx context.Context, sess *sessionState, maxActive int) (bool, error)
	SaveSession(ctx context.Context, sess *sessionState) error
	GetSession(ctx context.Context, sessionID string) (*sessionState, bool, error)
	UpdateSession(ctx context.Context, sessionID string, mutateFn SessionMutator) (*sessionState, error)
	UpdateSessionFenced(ctx context.Context, sessionID, deviceID, expectedOwnerUID, nodeID, connID, fenceToken string, mutateFn SessionMutator) (*sessionState, error)
	ListSessions(ctx context.Context) ([]*sessionState, error)
	ListStaleSessions(ctx context.Context, updatedBefore int64) ([]*sessionState, error)
	ListSessionsByDevice(ctx context.Context, deviceID string) ([]*sessionState, error)

	// Share grants and invite token mappings
	SaveShareGrant(ctx context.Context, grant *shareGrant) error
	// Restore operations only insert missing records. Their index changes are atomic.
	RestoreShareGrant(ctx context.Context, grant *shareGrant) error
	ReconcileRevokedGrants(ctx context.Context, revoked []*shareGrant) error
	GetShareGrant(ctx context.Context, grantID string) (*shareGrant, bool, error)
	// GetShareGrantForRevocation is a cleanup-only read. Implementations may
	// normalize legacy, non-round-trippable integer fields so an authorized
	// owner/grantee can revoke a record that strict access-control reads reject.
	// It must never be used to grant access or resume an invite.
	GetShareGrantForRevocation(ctx context.Context, grantID string) (*shareGrant, bool, error)
	ListShareGrants(ctx context.Context) ([]*shareGrant, error)
	ListShareGrantsByDevice(ctx context.Context, deviceID string) ([]*shareGrant, error)
	ListShareGrantsByGranteeUID(ctx context.Context, granteeUID string) ([]*shareGrant, error)
	ListAllShareGrantsByDevice(ctx context.Context, deviceID string) ([]*shareGrant, error)
	DeleteShareGrantFromDeviceIndex(ctx context.Context, deviceID, grantID string) error
	SaveInviteGrantMapping(ctx context.Context, tokenHash, grantID string) error
	GetInviteGrantID(ctx context.Context, tokenHash string) (string, bool, error)
	DeleteInviteGrantMapping(ctx context.Context, tokenHash string) error
	AcceptShareInviteAtomic(ctx context.Context, tokenHash, acceptorUID, acceptorEmail, granteeDeviceID string, now int64) (*shareGrant, error)
	// CreateShareGrantIfAbsent atomically creates a share grant only if no
	// pending or active grant already exists for the given (deviceID, granteeEmail)
	// pair. Returns (grant, true, nil) on success, (nil, false, nil) if a
	// duplicate exists, or (nil, false, err) on store failure.
	CreateShareGrantIfAbsent(ctx context.Context, grant *shareGrant, now int64) (*shareGrant, bool, error)

	// Integration routes
	SaveIntegrationRoute(ctx context.Context, route *integrationRoute) error
	RestoreIntegrationRoute(ctx context.Context, route *integrationRoute) error
	ReconcileDeletedRoutes(ctx context.Context, deleted []*integrationRoute) error
	DeleteIntegrationRouteWithBarrier(ctx context.Context, routeID string) error
	// RollbackIntegrationRouteCreate removes only an unchanged, unleased creation.
	RollbackIntegrationRouteCreate(ctx context.Context, created integrationRoute) (bool, error)
	GetIntegrationRoute(ctx context.Context, routeID string) (*integrationRoute, bool, error)
	UpdateIntegrationRoute(ctx context.Context, routeID string, mutateFn IntegrationRouteMutator) (*integrationRoute, error)
	SetIntegrationRouteStatus(ctx context.Context, routeID string, status string, updatedAt string) error
	DeleteIntegrationRoute(ctx context.Context, routeID string) error
	TouchIntegrationRouteLastUsed(ctx context.Context, routeID string, ts string) error
	ListIntegrationRoutesByOwner(ctx context.Context, ownerUID string) ([]*integrationRoute, error)
	SetActiveRouteDevice(ctx context.Context, routeID, deviceID string) error
	GetActiveRouteDevice(ctx context.Context, routeID string) (string, bool, error)
	// GetRoutableRouteActivation atomically proves that the durable route,
	// active binding, and unexpired lease all name the same activation token.
	// Ingress must use this generation-coherent snapshot before publishing.
	GetRoutableRouteActivation(ctx context.Context, routeID, ownerToken string) (deviceID string, routable bool, err error)
	DeleteActiveRoute(ctx context.Context, routeID string) error
	// ClaimRouteActivation atomically claims the route lease and publishes the
	// exact tunnel generation as its active binding. DeactivateRouteActivation
	// conditionally removes that binding, lease, and route status in one store
	// mutation, so predecessor cleanup cannot clobber a successor generation.
	ClaimRouteActivation(ctx context.Context, routeID, nodeID, deviceID, ownerToken string, ttl time.Duration) (lease RouteLease, previousDeviceID string, claimed bool, err error)
	RenewRouteActivationLease(ctx context.Context, routeID, nodeID, ownerToken string, ttl time.Duration) (RouteLease, bool, error)
	SetRouteActivationStatus(ctx context.Context, routeID, nodeID, deviceID, ownerToken, status, updatedAt string) (bool, error)
	DeactivateRouteActivation(ctx context.Context, routeID, nodeID, deviceID, ownerToken, status, updatedAt string) (bool, error)
	// AdminDeactivateRouteActivation conditionally removes only the exact
	// activation generation named by expectedOwnerToken. It is atomic across
	// route status, binding, and lease, so a REST update cannot erase a
	// successor activation that won concurrently.
	AdminDeactivateRouteActivation(ctx context.Context, routeID, expectedOwnerToken string) (deviceID string, deactivated bool, err error)

	// Session events
	AppendSessionEvent(ctx context.Context, sessionID string, payload []byte, maxBacklog int) (sessionEvent, error)
	AppendLifecycleSessionEvent(ctx context.Context, sessionID string, payload []byte, maxBacklog int, attemptToken string) (sessionEvent, error)
	UpdateSessionAndAppendLifecycleEvent(ctx context.Context, sessionID, deviceID, expectedOwnerUID, expectedIdentityKey string, payload []byte, maxBacklog int, mutateFn SessionMutator) (*sessionState, sessionEvent, error)
	AppendLifecycleSessionEventFenced(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, expectedOwnerUID, nodeID, connID, fenceToken, attemptToken string) (sessionEvent, error)
	UpdateSessionAndAppendLifecycleEventFenced(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, expectedOwnerUID, expectedIdentityKey, nodeID, connID, fenceToken string, mutateFn SessionMutator) (*sessionState, sessionEvent, error)
	// AppendSessionEventAndAdvanceAgentSeq atomically validates the live
	// session binding, admits the next contiguous device→client sequence, and
	// appends its durable event. A retry after an ambiguous reply returns the
	// original event without appending or advancing a second time.
	AppendSessionEventAndAdvanceAgentSeq(ctx context.Context, sessionID, deviceID, handshakeID string, seq int, payload []byte, maxBacklog int, updatedAt int64) (sessionEvent, *sessionState, error)
	AppendSessionEventAndAdvanceAgentSeqFenced(ctx context.Context, sessionID, deviceID, handshakeID string, seq int, payload []byte, maxBacklog int, updatedAt int64, expectedOwnerUID, nodeID, connID, fenceToken string) (sessionEvent, *sessionState, error)
	// AppendSessionCancelEvent atomically appends the terminal device
	// confirmation and stamps the cancelled session record. Repeating the call
	// returns the original event ID with nil Data, so callers neither duplicate
	// the durable event nor republish a changed retry payload under that ID.
	AppendSessionCancelEvent(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, confirmedAt int64) (sessionEvent, *sessionState, error)
	AppendSessionCancelEventFenced(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, confirmedAt int64, expectedOwnerUID, nodeID, connID, fenceToken string) (sessionEvent, *sessionState, error)
	ListSessionEvents(ctx context.Context, sessionID string) ([]sessionEvent, error)
	DeleteSession(ctx context.Context, sessionID string) error
	DeleteSessionEvents(ctx context.Context, sessionID string) error
	// DeleteSessionIfUnchanged atomically removes the record, event backlog,
	// and device index only when status/version/UpdatedAt still match the
	// caller's snapshot. It prevents stale reapers from deleting a refreshed
	// session and prevents an append racing cleanup from leaving orphan events.
	DeleteSessionIfUnchanged(ctx context.Context, sessionID, expectedStatus string, expectedVersion, expectedUpdatedAt int64) (bool, error)

	// Route lease ownership (for multi-node ingress/tunnel routing).
	ClaimRouteLease(ctx context.Context, routeID, nodeID string, ttl time.Duration) (RouteLease, bool, error)
	RenewRouteLease(ctx context.Context, routeID, nodeID string, ttl time.Duration) (RouteLease, bool, error)
	GetRouteLease(ctx context.Context, routeID string) (RouteLease, bool, error)
	ReleaseRouteLease(ctx context.Context, routeID, nodeID string) error
	ForceReleaseRouteLease(ctx context.Context, routeID string) error

	// Device counting by owner (for limits).
	CountDevicesByOwner(ctx context.Context, ownerUID string) (int, error)

	// Idempotency keys (distributed dedup for session message POSTs).
	CheckAndReserveIdempotencyKey(ctx context.Context, key string, ttl time.Duration) (bool, error)
	// ReserveIdempotencyAttempt is CheckAndReserveIdempotencyKey with a
	// per-attempt nonce recorded as the key's value (review hardening round
	// 5, P1 #4). `recorded` is the nonce now held by the key: `attempt` when
	// this call reserved it, otherwise the nonce of the attempt that holds
	// it. The usage reservation tokens are derived from the nonce, so a
	// fresh reservation after a clean refund (key released) can never read
	// back the outcome of an earlier attempt under the same key.
	ReserveIdempotencyAttempt(ctx context.Context, key, attempt string, ttl time.Duration) (reserved bool, recorded string, err error)
	// ReleaseIdempotencyKey deletes the key only when its recorded attempt nonce
	// matches expectedAttempt. This compare-and-delete closes the expiry/reacquire
	// ABA window between two attempts using the same client key.
	ReleaseIdempotencyKey(ctx context.Context, key, expectedAttempt string) (released bool, err error)
	// PoisonIdempotencyKey extends an idempotency key to a long TTL (keeping
	// its recorded attempt nonce) so a retained guard survives past the short
	// idempotency window (review hardening round 4, P1 #4). Creates the key
	// when absent.
	PoisonIdempotencyKey(ctx context.Context, key, expectedAttempt string, ttl time.Duration) (retained bool, err error)

	// Sequence poisoning (review hardening round 4, P1 #4): when a message's
	// usage charge may stand but its relay did not complete, the sequence is
	// rolled back and its guard retained. PoisonSeq durably marks (session,
	// seq) so the same seq cannot later be re-admitted and charged again once
	// the short idempotency window has expired; IsSeqPoisoned is consulted
	// during seq admission as a FAST PATH — the session record's
	// PoisonedSeqs is authoritative (round 5, P1 #6).
	PoisonSeq(ctx context.Context, sessionID string, seq int, ttl time.Duration) error
	IsSeqPoisoned(ctx context.Context, sessionID string, seq int) (bool, error)
	// PoisonSeqAndRollback retains a guard and rolls the seq back in ONE
	// atomic step (review hardening round 5, P1 #5 + #6): it adds seq to the
	// session record's PoisonedSeqs, writes the key-based (session, seq)
	// marker with ttl, extends idempotencyKey (a compound store key; "" to
	// skip) to ttl, and — only if the record's SeqClientToAgent still equals
	// seq — sets it back to previousSeq. Nothing is rolled back unless every
	// poison write is applied, so a crash or error can never leave a
	// standing charge with a reusable seq. rolledBack reports whether the
	// seq CAS matched. A missing session still writes the key markers. If the
	// idempotency key is currently owned by another attempt, the operation
	// returns ErrIdempotencyAttemptMismatch before writing any marker or
	// changing the session.
	PoisonSeqAndRollback(ctx context.Context, sessionID string, seq, previousSeq int, idempotencyKey, expectedAttempt string, ttl time.Duration) (rolledBack bool, err error)

	// Metrics / health counters.
	CountDevices(ctx context.Context) (int, error)

	CountShareGrants(ctx context.Context) (int, error)
	CountSessions(ctx context.Context) (int, error)
	CountIntegrationRoutes(ctx context.Context) (int, error)
	CountSessionEventBacklogs(ctx context.Context) (int, error)
}

// SessionSupersessionStore extends session admission with the official-client
// lifecycle contract. When the active ceiling would otherwise reject a new
// session, implementations may atomically terminal-cancel the minimum oldest
// live sessions for that same scoped client instance (then legacy empty-id
// sessions during migration). The returned ids are retained records that need
// the normal device/client cancellation relay after the transaction commits.
type SessionSupersessionStore interface {
	CreateSessionWithRequesterLimitAndSupersession(ctx context.Context, sess *sessionState, maxActive, maxRetainedRequester int) (created bool, supersededSessionIDs []string, err error)
}

// SessionIndexReconciler repairs derived requester-retained and device-retained
// indexes from canonical session records without deleting records or events.
type SessionIndexReconciler interface {
	ReconcileSessionIndexes(ctx context.Context) error
}

// SessionDeviceIndexReconciler repairs one device's bounded retained index and
// requester-retained indexes. Redis handshake admission uses a narrower
// internal device-plus-exact-requester repair; this interface remains useful
// for explicit maintenance and conformance tests.
type SessionDeviceIndexReconciler interface {
	ReconcileSessionIndexesForDevice(ctx context.Context, deviceID string) error
}

// IdempotencyKeySweeper is an optional interface that StateStore implementations
// may implement to enable periodic cleanup of expired idempotency keys.
// Stores with native key expiry (e.g., Redis TTL) do not need this.
type IdempotencyKeySweeper interface {
	SweepExpiredIdempotencyKeys(ctx context.Context) error
}

type AgentFencedEventStore interface {
	AppendLifecycleSessionEventFenced(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, expectedOwnerUID, nodeID, connID, fenceToken, attemptToken string) (sessionEvent, error)
	UpdateSessionAndAppendLifecycleEventFenced(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, expectedOwnerUID, expectedIdentityKey, nodeID, connID, fenceToken string, mutateFn SessionMutator) (*sessionState, sessionEvent, error)
	AppendSessionEventAndAdvanceAgentSeqFenced(ctx context.Context, sessionID, deviceID, handshakeID string, seq int, payload []byte, maxBacklog int, updatedAt int64, expectedOwnerUID, nodeID, connID, fenceToken string) (sessionEvent, *sessionState, error)
	AppendSessionCancelEventFenced(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, confirmedAt int64, expectedOwnerUID, nodeID, connID, fenceToken string) (sessionEvent, *sessionState, error)
}

type AgentFencedSessionStore interface {
	UpdateSessionFenced(ctx context.Context, sessionID, deviceID, expectedOwnerUID, nodeID, connID, fenceToken string, mutateFn SessionMutator) (*sessionState, error)
}

// ScopedIdempotencyStore lets the HTTP layer provide the authenticated
// requester/session dimensions that are intentionally not parsed back out of
// the opaque compound key. Memory stores use them for hard per-scope caps;
// distributed stores delegate to their native TTL-backed implementation.
type ScopedIdempotencyStore interface {
	ReserveIdempotencyAttemptScoped(ctx context.Context, key, attempt, sessionID, requesterUID string, ttl time.Duration) (bool, string, error)
	PoisonIdempotencyKeyScoped(ctx context.Context, key, expectedAttempt, sessionID, requesterUID string, ttl time.Duration) (bool, error)
}

type agentOwnerRecord struct {
	NodeID string
	ConnID string
}

type InMemoryStateStore struct {
	mu sync.RWMutex

	devices           map[string]deviceRecord
	devicesByOwner    map[string]map[string]struct{}
	grants            map[string]*shareGrant
	grantsByDevice    map[string][]*shareGrant
	allGrantsByDevice map[string]map[string]struct{} // device→grantIDs (includes revoked)
	grantsByGrantee   map[string]map[string]struct{}
	inviteToID        map[string]string
	sessions          map[string]*sessionState
	sessionsByDevice  map[string]map[string]struct{}

	integrationRoutes        map[string]*integrationRoute
	routeDeleteBarriers      map[string]time.Time
	integrationRouteOwnerIDs map[string]map[string]struct{}
	activeRoutes             map[string]activeRouteBinding
	routeActivationOutcomes  map[string]time.Time

	events              map[string][]sessionEvent
	lifecycleAttempts   map[string]map[string]lifecycleAttemptRecord
	eventSeq            int64
	eventBytesBySession map[string]int64
	eventBytesByDevice  map[string]int64
	eventBytesByOwner   map[string]int64
	eventScopeBySession map[string]eventScope
	eventBytesTotal     int64
	maxEventBytesDevice int64
	maxEventBytesOwner  int64
	maxEventBytesGlobal int64

	routeLeases map[string]RouteLease

	idempotencyKeys map[string]idempotencyEntry
	// poisonedSeqs marks (session, seq) pairs whose usage charge may stand but
	// whose relay did not complete (review hardening round 4, P1 #4). Keyed by
	// "sessionID\x00seq" with an expiry; swept alongside idempotency keys.
	poisonedSeqs               map[string]time.Time
	idempotencyByRequester     map[string]int
	idempotencyBySession       map[string]int
	poisonedSeqBySession       map[string]int
	maxIdempotencyGlobal       int
	maxIdempotencyPerRequester int
	maxIdempotencyPerSession   int
	maxPoisonedSeqGlobal       int

	agentOwners map[string]agentOwnerRecord // deviceID → owner
	// agentFences must be keyed by the complete device id. A fixed set of
	// hashed lanes lets an unrelated device contend with a slow ownership-
	// fenced WebSocket write and be misclassified as having lost ownership.
	agentFenceMu sync.Mutex
	agentFences  map[string]*agentFenceEntry
	agentFenceID uint64
	// agentClaimIntents gives an in-process reconnect the same publication
	// barrier as Redis's bounded supersession-intent key.
	agentClaimIntents map[string]*inMemoryAgentClaimIntent
}

type agentFenceEntry struct {
	token       chan struct{}
	refs        int
	holderToken string
}

type inMemoryAgentClaimIntent struct {
	token    string
	ownerUID string
	nodeID   string
	connID   string
	released chan struct{}
}

type inMemoryAgentFenceLease struct {
	mu          sync.Mutex
	lost        chan struct{}
	token       string
	store       *InMemoryStateStore
	deviceID    string
	entry       *agentFenceEntry
	bound       bool
	expectedUID string
	nodeID      string
	connID      string
	released    bool
	held        bool
	err         error
}

func (l *inMemoryAgentFenceLease) Lost() <-chan struct{} {
	return l.lost
}

func (l *inMemoryAgentFenceLease) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

func (l *inMemoryAgentFenceLease) Token() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.token
}

func (l *inMemoryAgentFenceLease) Check(ctx context.Context) error {
	if ctx != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return l.err
	}
	if l.released {
		return ErrAgentOwnershipFenceLost
	}
	l.store.mu.RLock()
	l.store.agentFenceMu.Lock()
	entry := l.store.agentFences[l.deviceID]
	tokenValid := entry == l.entry && entry != nil && entry.holderToken == l.token
	ownerValid := true
	if tokenValid && l.bound {
		device, found := l.store.devices[l.deviceID]
		owner, owned := l.store.agentOwners[l.deviceID]
		ownerValid = found && owned && strings.TrimSpace(l.expectedUID) != "" &&
			strings.TrimSpace(device.OwnerUID) == strings.TrimSpace(l.expectedUID) &&
			owner.NodeID == l.nodeID && owner.ConnID == l.connID
	}
	l.store.agentFenceMu.Unlock()
	l.store.mu.RUnlock()
	if !tokenValid || !ownerValid {
		if !tokenValid {
			l.err = ErrAgentOwnershipFenceLost
		} else {
			l.err = ErrAgentOwnershipLost
		}
		close(l.lost)
		return l.err
	}
	return nil
}

func (l *inMemoryAgentFenceLease) Release() (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return l.held, l.err
	}
	l.released = true
	priorErr := l.err
	// Validate the account/generation and delete the exact short token while
	// holding the same locks. Even an invalid bound lease releases its own token
	// so it cannot wedge a successor, but reports invalid to its caller.
	l.store.mu.RLock()
	l.store.agentFenceMu.Lock()
	entry := l.store.agentFences[l.deviceID]
	tokenValid := entry == l.entry && entry != nil && entry.holderToken == l.token
	ownerValid := true
	if tokenValid && l.bound {
		device, found := l.store.devices[l.deviceID]
		owner, owned := l.store.agentOwners[l.deviceID]
		ownerValid = found && owned && strings.TrimSpace(l.expectedUID) != "" &&
			strings.TrimSpace(device.OwnerUID) == strings.TrimSpace(l.expectedUID) &&
			owner.NodeID == l.nodeID && owner.ConnID == l.connID
	}
	if entry == l.entry {
		if tokenValid {
			entry.holderToken = ""
			entry.token <- struct{}{}
		}
		entry.refs--
		if entry.refs == 0 {
			delete(l.store.agentFences, l.deviceID)
		}
	}
	l.store.agentFenceMu.Unlock()
	l.store.mu.RUnlock()
	switch {
	case priorErr != nil:
		// Check already invalidated the lease. Still delete its exact token, but
		// preserve the first stable cause and report that it was not valid at
		// release.
	case !tokenValid:
		l.err = ErrAgentOwnershipFenceLost
		close(l.lost)
	case !ownerValid:
		l.err = ErrAgentOwnershipLost
		close(l.lost)
	default:
		l.held = true
	}
	return l.held, l.err
}

// idempotencyEntry is a reserved idempotency key: its expiry and the nonce of
// the attempt holding it (review hardening round 5, P1 #4).
type idempotencyEntry struct {
	expiry       time.Time
	attempt      string
	sessionID    string
	requesterUID string
}

type eventScope struct{ deviceID, ownerUID string }

type lifecycleAttemptRecord struct {
	eventID     string
	payloadHash [sha256.Size]byte
	expiresAt   time.Time
}

const (
	defaultMaxEventBytesDevice = int64(128 * 1024 * 1024)
	defaultMaxEventBytesOwner  = int64(512 * 1024 * 1024)
	defaultMaxEventBytesGlobal = int64(2 * 1024 * 1024 * 1024)
)

const (
	defaultMaxIdempotencyKeysGlobal       = 100_000
	defaultMaxIdempotencyKeysPerRequester = 10_000
	defaultMaxIdempotencyKeysPerSession   = 4_096
	defaultMaxPoisonedSeqsGlobal          = 50_000
)

func NewInMemoryStateStore() *InMemoryStateStore {
	s := &InMemoryStateStore{
		devices:                    make(map[string]deviceRecord),
		devicesByOwner:             make(map[string]map[string]struct{}),
		grants:                     make(map[string]*shareGrant),
		grantsByDevice:             make(map[string][]*shareGrant),
		allGrantsByDevice:          make(map[string]map[string]struct{}),
		grantsByGrantee:            make(map[string]map[string]struct{}),
		inviteToID:                 make(map[string]string),
		sessions:                   make(map[string]*sessionState),
		sessionsByDevice:           make(map[string]map[string]struct{}),
		integrationRoutes:          make(map[string]*integrationRoute),
		integrationRouteOwnerIDs:   make(map[string]map[string]struct{}),
		activeRoutes:               make(map[string]activeRouteBinding),
		routeActivationOutcomes:    make(map[string]time.Time),
		events:                     make(map[string][]sessionEvent),
		lifecycleAttempts:          make(map[string]map[string]lifecycleAttemptRecord),
		eventBytesBySession:        make(map[string]int64),
		eventBytesByDevice:         make(map[string]int64),
		eventBytesByOwner:          make(map[string]int64),
		eventScopeBySession:        make(map[string]eventScope),
		maxEventBytesDevice:        defaultMaxEventBytesDevice,
		maxEventBytesOwner:         defaultMaxEventBytesOwner,
		maxEventBytesGlobal:        defaultMaxEventBytesGlobal,
		routeLeases:                make(map[string]RouteLease),
		agentOwners:                make(map[string]agentOwnerRecord),
		agentFences:                make(map[string]*agentFenceEntry),
		agentClaimIntents:          make(map[string]*inMemoryAgentClaimIntent),
		idempotencyKeys:            make(map[string]idempotencyEntry),
		poisonedSeqs:               make(map[string]time.Time),
		idempotencyByRequester:     make(map[string]int),
		idempotencyBySession:       make(map[string]int),
		poisonedSeqBySession:       make(map[string]int),
		maxIdempotencyGlobal:       defaultMaxIdempotencyKeysGlobal,
		maxIdempotencyPerRequester: defaultMaxIdempotencyKeysPerRequester,
		maxIdempotencyPerSession:   defaultMaxIdempotencyKeysPerSession,
		maxPoisonedSeqGlobal:       defaultMaxPoisonedSeqsGlobal,
	}
	return s
}

func (s *InMemoryStateStore) SaveDevice(_ context.Context, dev deviceRecord) error {
	dev = cloneDeviceRecord(dev)
	s.mu.Lock()
	defer s.mu.Unlock()
	old, hadOld := s.devices[dev.DeviceID]
	s.devices[dev.DeviceID] = dev
	// Maintain owner index
	if hadOld && old.OwnerUID != "" && old.OwnerUID != dev.OwnerUID {
		if ownerDevs, ok := s.devicesByOwner[old.OwnerUID]; ok {
			delete(ownerDevs, dev.DeviceID)
			if len(ownerDevs) == 0 {
				delete(s.devicesByOwner, old.OwnerUID)
			}
		}
	}
	if dev.OwnerUID != "" {
		if _, ok := s.devicesByOwner[dev.OwnerUID]; !ok {
			s.devicesByOwner[dev.OwnerUID] = make(map[string]struct{})
		}
		s.devicesByOwner[dev.OwnerUID][dev.DeviceID] = struct{}{}
	}
	return nil
}

func (s *InMemoryStateStore) UpdateDeviceIdentity(_ context.Context, deviceID string, fn func(*deviceRecord)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dev, ok := s.devices[deviceID]
	if !ok {
		return fmt.Errorf("device not found: %s", deviceID)
	}
	oldOwner := dev.OwnerUID
	fn(&dev)
	dev.DeviceID = deviceID // prevent fn from changing the key
	dev = cloneDeviceRecord(dev)
	s.devices[deviceID] = dev
	// Maintain owner index if owner changed.
	if oldOwner != dev.OwnerUID {
		if oldOwner != "" {
			if ownerDevs, exists := s.devicesByOwner[oldOwner]; exists {
				delete(ownerDevs, deviceID)
				if len(ownerDevs) == 0 {
					delete(s.devicesByOwner, oldOwner)
				}
			}
		}
		if dev.OwnerUID != "" {
			if _, exists := s.devicesByOwner[dev.OwnerUID]; !exists {
				s.devicesByOwner[dev.OwnerUID] = make(map[string]struct{})
			}
			s.devicesByOwner[dev.OwnerUID][deviceID] = struct{}{}
		}
	}
	return nil
}

func (s *InMemoryStateStore) GetDevice(_ context.Context, deviceID string) (deviceRecord, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	dev, ok := s.devices[deviceID]
	return dev, ok, nil
}

func (s *InMemoryStateStore) ListDevices(_ context.Context) ([]deviceRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]deviceRecord, 0, len(s.devices))
	for _, dev := range s.devices {
		out = append(out, dev)
	}
	return out, nil
}

func (s *InMemoryStateStore) ListDevicesByOwner(_ context.Context, ownerUID string) ([]deviceRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.devicesByOwner[ownerUID]
	out := make([]deviceRecord, 0, len(ids))
	for deviceID := range ids {
		if dev, ok := s.devices[deviceID]; ok {
			out = append(out, dev)
		}
	}
	return out, nil
}

func (s *InMemoryStateStore) SetDeviceOnline(_ context.Context, deviceID, nodeID, connID string, at time.Time, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dev, ok := s.devices[deviceID]
	if !ok {
		return ErrAgentOwnershipLost
	}
	// Missing ownership is also a loss. Production always claims the exact
	// generation before publishing presence; accepting an absent lease lets a
	// holder whose lease expired resurrect a dead socket as durably online.
	owner, owned := s.agentOwners[deviceID]
	if !owned || owner.NodeID != nodeID || owner.ConnID != connID {
		return ErrAgentOwnershipLost
	}
	ts := at.Unix()
	dev.Connected = true
	dev.ConnectedNodeID = nodeID
	dev.ConnectedConnID = connID
	dev.ConnectedAt = ts
	dev.LastSeenAt = ts
	if ttl > 0 {
		dev.PresenceExpiresAt = at.Add(ttl).Unix()
	}
	s.devices[deviceID] = dev
	return nil
}

func (s *InMemoryStateStore) SetDeviceOnlineFenced(_ context.Context, deviceID, expectedOwnerUID, nodeID, connID, fenceToken string, at time.Time, ttl time.Duration) error {
	if err := validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.agentFenceMu.Lock()
	defer s.agentFenceMu.Unlock()
	entry := s.agentFences[deviceID]
	if fenceToken == "" || entry == nil || entry.holderToken != fenceToken {
		return ErrAgentOwnershipFenceLost
	}
	dev, found := s.devices[deviceID]
	owner, owned := s.agentOwners[deviceID]
	if !found || !owned || strings.TrimSpace(expectedOwnerUID) == "" ||
		strings.TrimSpace(dev.OwnerUID) != strings.TrimSpace(expectedOwnerUID) ||
		owner.NodeID != nodeID || owner.ConnID != connID {
		return ErrAgentOwnershipLost
	}
	ts := at.Unix()
	dev.Connected = true
	dev.ConnectedNodeID = nodeID
	dev.ConnectedConnID = connID
	dev.ConnectedAt = ts
	dev.LastSeenAt = ts
	if ttl > 0 {
		dev.PresenceExpiresAt = at.Add(ttl).Unix()
	}
	s.devices[deviceID] = dev
	return nil
}

func (s *InMemoryStateStore) RenewAgentConnectionFenced(_ context.Context, deviceID, expectedOwnerUID, nodeID, connID, fenceToken string, at time.Time, _ time.Duration, presenceTTL time.Duration) error {
	if err := validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.agentFenceMu.Lock()
	defer s.agentFenceMu.Unlock()
	entry := s.agentFences[deviceID]
	if fenceToken == "" || entry == nil || entry.holderToken != fenceToken {
		return ErrAgentOwnershipFenceLost
	}
	dev, found := s.devices[deviceID]
	owner, owned := s.agentOwners[deviceID]
	if !found || !owned || strings.TrimSpace(expectedOwnerUID) == "" ||
		strings.TrimSpace(dev.OwnerUID) != strings.TrimSpace(expectedOwnerUID) ||
		owner.NodeID != nodeID || owner.ConnID != connID ||
		!dev.Connected || dev.ConnectedNodeID != nodeID || dev.ConnectedConnID != connID {
		return ErrAgentOwnershipLost
	}
	dev.LastSeenAt = at.Unix()
	if presenceTTL > 0 {
		dev.PresenceExpiresAt = at.Add(presenceTTL).Unix()
	}
	s.devices[deviceID] = dev
	return nil
}

func (s *InMemoryStateStore) FinalizeAgentConnection(_ context.Context, deviceID, expectedOwnerUID, nodeID, connID string, at time.Time, _ time.Duration, presenceTTL time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.agentFenceMu.Lock()
	defer s.agentFenceMu.Unlock()
	dev, found := s.devices[deviceID]
	owner, owned := s.agentOwners[deviceID]
	expectedOwnerUID = strings.TrimSpace(expectedOwnerUID)
	if !found || !owned || expectedOwnerUID == "" || strings.TrimSpace(dev.OwnerUID) != expectedOwnerUID ||
		owner.NodeID != nodeID || owner.ConnID != connID {
		return ErrAgentOwnershipLost
	}
	if intent := s.agentClaimIntents[deviceID]; intent != nil &&
		(intent.ownerUID != expectedOwnerUID || intent.nodeID != nodeID || intent.connID != connID) {
		return ErrAgentOwnershipLost
	}
	ts := at.Unix()
	dev.Connected = true
	dev.ConnectedNodeID = nodeID
	dev.ConnectedConnID = connID
	dev.ConnectedAt = ts
	dev.LastSeenAt = ts
	if presenceTTL > 0 {
		dev.PresenceExpiresAt = at.Add(presenceTTL).Unix()
	} else {
		dev.PresenceExpiresAt = 0
	}
	s.devices[deviceID] = dev
	return nil
}

func (s *InMemoryStateStore) SetDeviceOffline(_ context.Context, deviceID, nodeID, connID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dev, ok := s.devices[deviceID]
	if !ok {
		return nil
	}
	if dev.ConnectedNodeID != nodeID || dev.ConnectedConnID != connID {
		return nil
	}
	dev.Connected = false
	dev.ConnectedNodeID = ""
	dev.ConnectedConnID = ""
	dev.ConnectedAt = 0
	s.devices[deviceID] = dev
	return nil
}

func (s *InMemoryStateStore) TouchDevicePresence(_ context.Context, deviceID, nodeID, connID string, at time.Time, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dev, ok := s.devices[deviceID]
	if !ok || !dev.Connected || dev.ConnectedNodeID != nodeID || dev.ConnectedConnID != connID {
		return nil
	}
	dev.LastSeenAt = at.Unix()
	if ttl > 0 {
		dev.PresenceExpiresAt = at.Add(ttl).Unix()
	}
	s.devices[deviceID] = dev
	return nil
}

func (s *InMemoryStateStore) CreateSession(_ context.Context, sess *sessionState) (bool, error) {
	if sess == nil || sess.SessionID == "" {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.sessions[sess.SessionID]; exists {
		return false, nil
	}
	if len(s.sessionsByDevice[sess.DeviceID]) >= maxRetainedSessionsPerDevice {
		return false, ErrDeviceRetainedSessionLimitExceeded
	}
	next := cloneSessionState(sess)
	if next.Version <= 0 {
		next.Version = 1
	}
	s.sessions[sess.SessionID] = next
	if next.DeviceID != "" {
		if _, ok := s.sessionsByDevice[next.DeviceID]; !ok {
			s.sessionsByDevice[next.DeviceID] = make(map[string]struct{})
		}
		s.sessionsByDevice[next.DeviceID][next.SessionID] = struct{}{}
	}
	return true, nil
}

func (s *InMemoryStateStore) CreateSessionWithRequesterLimit(_ context.Context, sess *sessionState, maxActive int) (bool, error) {
	created, _, err := s.createSessionWithRequesterLimitAndSupersession(sess, maxActive, maxRetainedSessionsPerRequesterDevice)
	return created, err
}

func (s *InMemoryStateStore) CreateSessionWithRequesterLimitAndSupersession(_ context.Context, sess *sessionState, maxActive, maxRetainedRequester int) (bool, []string, error) {
	return s.createSessionWithRequesterLimitAndSupersession(sess, maxActive, maxRetainedRequester)
}

func (s *InMemoryStateStore) createSessionWithRequesterLimitAndSupersession(sess *sessionState, maxActive, maxRetainedRequester int) (bool, []string, error) {
	if sess == nil || sess.SessionID == "" {
		return false, nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.sessions[sess.SessionID]; exists {
		return false, nil, nil
	}
	retainedForDevice := 0
	retainedForRequester := 0
	activeForRequester := 0
	exactSuperseded := make([]*sessionState, 0, 1)
	legacyCandidates := make([]*sessionState, 0)
	for existingID := range s.sessionsByDevice[sess.DeviceID] {
		existing := s.sessions[existingID]
		if existing == nil || existing.DeviceID != sess.DeviceID {
			continue
		}
		retainedForDevice++
		if existing.RequesterUID != sess.RequesterUID {
			continue
		}
		retainedForRequester++
		if !sessionConsumesRequesterSlot(existing) {
			continue
		}
		activeForRequester++
		if sess.ClientInstanceID != "" && existing.ClientInstanceID == sess.ClientInstanceID {
			exactSuperseded = append(exactSuperseded, existing)
		} else if sess.ClientInstanceID != "" && existing.ClientInstanceID == "" {
			legacyCandidates = append(legacyCandidates, existing)
		}
	}
	if retainedForDevice >= maxRetainedSessionsPerDevice {
		return false, nil, ErrDeviceRetainedSessionLimitExceeded
	}
	if maxRetainedRequester > 0 && strings.TrimSpace(sess.RequesterUID) != "" && retainedForRequester >= maxRetainedRequester {
		return false, nil, ErrRequesterRetainedSessionLimitExceeded
	}

	toSupersede := make([]*sessionState, 0, 1)
	if maxActive > 0 && sessionConsumesRequesterSlot(sess) {
		remainingActive := activeForRequester
		// Preserve concurrent tabs below the active ceiling. Only when this
		// admission would exceed the ceiling do we retire the minimum number of
		// old sessions, preferring the oldest exact client-instance match before
		// the migration-only empty-instance fallback. Differently identified
		// clients are never displaced.
		for remainingActive >= maxActive && len(exactSuperseded) > 0 {
			oldestIndex := 0
			for i := 1; i < len(exactSuperseded); i++ {
				if sessionOlderForMigration(exactSuperseded[i], exactSuperseded[oldestIndex]) {
					oldestIndex = i
				}
			}
			toSupersede = append(toSupersede, exactSuperseded[oldestIndex])
			exactSuperseded = append(exactSuperseded[:oldestIndex], exactSuperseded[oldestIndex+1:]...)
			remainingActive--
		}
		for remainingActive >= maxActive && len(legacyCandidates) > 0 {
			oldestIndex := 0
			for i := 1; i < len(legacyCandidates); i++ {
				if sessionOlderForMigration(legacyCandidates[i], legacyCandidates[oldestIndex]) {
					oldestIndex = i
				}
			}
			toSupersede = append(toSupersede, legacyCandidates[oldestIndex])
			legacyCandidates = append(legacyCandidates[:oldestIndex], legacyCandidates[oldestIndex+1:]...)
			remainingActive--
		}
		if remainingActive >= maxActive {
			return false, nil, ErrSessionLimitExceeded
		}
	}

	next := cloneSessionState(sess)
	if next.Version <= 0 {
		next.Version = 1
	}
	supersededIDs := make([]string, 0, len(toSupersede))
	terminalAt := next.UpdatedAt
	if terminalAt <= 0 {
		terminalAt = next.CreatedAt
	}
	for _, existing := range toSupersede {
		terminal := cloneSessionState(existing)
		baseVersion := terminal.Version
		if baseVersion <= 0 {
			baseVersion = 1
		}
		terminal.Version = baseVersion + 1
		terminal.Status = sessionStatusCancelled
		terminal.LastError = ""
		terminal.UpdatedAt = terminalAt
		terminal.CancelledAt = terminalAt
		clampSessionLifecycleTimestamps(existing, terminal)
		terminal.SupersededBySessionID = next.SessionID
		s.sessions[terminal.SessionID] = terminal
		supersededIDs = append(supersededIDs, terminal.SessionID)
	}
	next.SupersededSessionIDs = append([]string(nil), supersededIDs...)
	s.sessions[next.SessionID] = next
	if next.DeviceID != "" {
		if _, ok := s.sessionsByDevice[next.DeviceID]; !ok {
			s.sessionsByDevice[next.DeviceID] = make(map[string]struct{})
		}
		s.sessionsByDevice[next.DeviceID][next.SessionID] = struct{}{}
	}
	return true, supersededIDs, nil
}

func sessionOlderForMigration(left, right *sessionState) bool {
	leftAt, rightAt := left.UpdatedAt, right.UpdatedAt
	if leftAt == rightAt {
		leftAt, rightAt = left.CreatedAt, right.CreatedAt
	}
	if leftAt == rightAt {
		return left.SessionID < right.SessionID
	}
	return leftAt < rightAt
}

func (s *InMemoryStateStore) reconcileSessionIndexesLocked() {
	rebuilt := make(map[string]map[string]struct{})
	for id, sess := range s.sessions {
		if sess == nil || sess.DeviceID == "" {
			continue
		}
		if rebuilt[sess.DeviceID] == nil {
			rebuilt[sess.DeviceID] = make(map[string]struct{})
		}
		rebuilt[sess.DeviceID][id] = struct{}{}
	}
	s.sessionsByDevice = rebuilt
}

func (s *InMemoryStateStore) ReconcileSessionIndexes(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reconcileSessionIndexesLocked()
	return nil
}

func (s *InMemoryStateStore) ReconcileSessionIndexesForDevice(_ context.Context, deviceID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if deviceID == "" {
		return nil
	}
	rebuilt := make(map[string]struct{})
	for id, sess := range s.sessions {
		if sess != nil && sess.DeviceID == deviceID {
			rebuilt[id] = struct{}{}
		}
	}
	if len(rebuilt) == 0 {
		delete(s.sessionsByDevice, deviceID)
	} else {
		s.sessionsByDevice[deviceID] = rebuilt
	}
	return nil
}

func (s *InMemoryStateStore) SaveSession(_ context.Context, sess *sessionState) error {
	if sess == nil || sess.SessionID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	current, exists := s.sessions[sess.SessionID]
	next := cloneSessionState(sess)
	if exists && current != nil {
		if sess.Version <= 0 || sess.Version != current.Version {
			return ErrSessionVersionConflict
		}
		// Cancel is terminal through every write path, not just UpdateSession.
		if err := checkCancelledIsTerminal(current, next); err != nil {
			return err
		}
		next.Version = current.Version + 1
	} else if next.Version <= 0 {
		next.Version = 1
	}
	clampSessionLifecycleTimestamps(current, next)
	if err := s.validateSessionTransitionCapacityLocked(current, next); err != nil {
		return err
	}
	// Update device index if device changed
	if exists && current != nil && current.DeviceID != next.DeviceID {
		s.removeSessionFromDeviceIndexLocked(current.DeviceID, next.SessionID)
	}
	s.sessions[sess.SessionID] = next
	if next.DeviceID != "" {
		if _, ok := s.sessionsByDevice[next.DeviceID]; !ok {
			s.sessionsByDevice[next.DeviceID] = make(map[string]struct{})
		}
		s.sessionsByDevice[next.DeviceID][next.SessionID] = struct{}{}
	}
	return nil
}

func (s *InMemoryStateStore) GetSession(_ context.Context, sessionID string) (*sessionState, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess, ok := s.sessions[sessionID]
	if !ok || sess == nil {
		return nil, false, nil
	}
	return cloneSessionState(sess), true, nil
}

func (s *InMemoryStateStore) UpdateSession(_ context.Context, sessionID string, mutateFn SessionMutator) (*sessionState, error) {
	return s.updateSessionFenced(sessionID, "", "", "", "", "", mutateFn)
}

func (s *InMemoryStateStore) UpdateSessionFenced(_ context.Context, sessionID, deviceID, expectedOwnerUID, nodeID, connID, fenceToken string, mutateFn SessionMutator) (*sessionState, error) {
	if err := validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken); err != nil {
		return nil, err
	}
	return s.updateSessionFenced(sessionID, deviceID, expectedOwnerUID, nodeID, connID, fenceToken, mutateFn)
}

func (s *InMemoryStateStore) updateSessionFenced(sessionID, deviceID, expectedOwnerUID, nodeID, connID, fenceToken string, mutateFn SessionMutator) (*sessionState, error) {
	if mutateFn == nil {
		return nil, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if connID != "" {
		s.agentFenceMu.Lock()
		defer s.agentFenceMu.Unlock()
		entry := s.agentFences[deviceID]
		if fenceToken == "" || entry == nil || entry.holderToken != fenceToken {
			return nil, ErrAgentOwnershipFenceLost
		}
	}

	current, ok := s.sessions[sessionID]
	if !ok || current == nil {
		return nil, ErrSessionNotFound
	}
	if connID != "" {
		device, found := s.devices[deviceID]
		owner, owned := s.agentOwners[deviceID]
		if !found || !owned || current.DeviceID != deviceID ||
			strings.TrimSpace(expectedOwnerUID) == "" ||
			strings.TrimSpace(device.OwnerUID) != strings.TrimSpace(expectedOwnerUID) ||
			owner.NodeID != nodeID || owner.ConnID != connID {
			return nil, ErrAgentOwnershipLost
		}
	}

	working := cloneSessionState(current)
	baseVersion := working.Version
	if baseVersion <= 0 {
		baseVersion = 1
	}
	working.Version = baseVersion

	if err := mutateFn(working); err != nil {
		if errors.Is(err, errNoStateChange) {
			return cloneSessionState(current), nil
		}
		return nil, err
	}
	if err := checkCancelledIsTerminal(current, working); err != nil {
		return nil, err
	}
	clampSessionLifecycleTimestamps(current, working)
	if err := s.validateSessionTransitionCapacityLocked(current, working); err != nil {
		return nil, err
	}
	if current.Version != baseVersion {
		return nil, ErrSessionVersionConflict
	}

	working.Version = baseVersion + 1
	// Maintain sessionsByDevice index if DeviceID changed
	if current.DeviceID != working.DeviceID {
		s.removeSessionFromDeviceIndexLocked(current.DeviceID, sessionID)
		if working.DeviceID != "" {
			if _, ok := s.sessionsByDevice[working.DeviceID]; !ok {
				s.sessionsByDevice[working.DeviceID] = make(map[string]struct{})
			}
			s.sessionsByDevice[working.DeviceID][sessionID] = struct{}{}
		}
	}
	s.sessions[sessionID] = working
	return cloneSessionState(working), nil
}

func (s *InMemoryStateStore) ListSessions(_ context.Context) ([]*sessionState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*sessionState, 0, len(s.sessions))
	for _, sess := range s.sessions {
		if sess == nil {
			continue
		}
		out = append(out, cloneSessionState(sess))
	}
	return out, nil
}

func (s *InMemoryStateStore) ListSessionsByDevice(_ context.Context, deviceID string) ([]*sessionState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.sessionsByDevice[deviceID]
	out := make([]*sessionState, 0, len(ids))
	for sid := range ids {
		sess := s.sessions[sid]
		if sess == nil {
			continue
		}
		out = append(out, cloneSessionState(sess))
	}
	return out, nil
}

func (s *InMemoryStateStore) SaveShareGrant(_ context.Context, grant *shareGrant) error {
	if grant == nil || grant.GrantID == "" {
		return nil
	}
	if err := validateShareGrantPersistedIntegers(grant); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.saveGrantLocked(grant)
}

func (s *InMemoryStateStore) RestoreShareGrant(ctx context.Context, grant *shareGrant) error {
	if err := validateShareGrantPersistedIntegers(grant); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.grants[grant.GrantID] != nil {
		return nil
	}
	if grant.Status == "pending" && grant.InviteTokenHash != "" {
		s.inviteToID[grant.InviteTokenHash] = grant.GrantID
	}
	return s.saveGrantLocked(grant)
}

// Apply only to live rows. A cold cache must not grow with historical deletes.
func (s *InMemoryStateStore) ReconcileRevokedGrants(ctx context.Context, revoked []*shareGrant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, grant := range revoked {
		if old := s.grants[grant.GrantID]; old != nil {
			if old.InviteTokenHash != "" && s.inviteToID[old.InviteTokenHash] == grant.GrantID {
				delete(s.inviteToID, old.InviteTokenHash)
			}
			if old.Status != "revoked" || old.InviteTokenHash != "" {
				if err := s.saveGrantLocked(grant); err != nil {
					return err
				}
			}
		}
		s.removeShareGrantFromDeviceIndexLocked(grant.DeviceID, grant.GrantID)
	}
	return nil
}

func (s *InMemoryStateStore) saveGrantLocked(grant *shareGrant) error {
	stored := cloneShareGrant(grant)
	old, hadOld := s.grants[grant.GrantID]
	s.grants[grant.GrantID] = stored

	// Maintain grantee UID index
	oldGranteeUID := ""
	if hadOld && old != nil {
		oldGranteeUID = old.GranteeUID
	}
	if oldGranteeUID != "" && oldGranteeUID != stored.GranteeUID {
		if granteeGrants, ok := s.grantsByGrantee[oldGranteeUID]; ok {
			delete(granteeGrants, stored.GrantID)
			if len(granteeGrants) == 0 {
				delete(s.grantsByGrantee, oldGranteeUID)
			}
		}
	}
	if stored.GranteeUID != "" {
		if _, ok := s.grantsByGrantee[stored.GranteeUID]; !ok {
			s.grantsByGrantee[stored.GranteeUID] = make(map[string]struct{})
		}
		s.grantsByGrantee[stored.GranteeUID][stored.GrantID] = struct{}{}
	}

	// Maintain device index
	oldDeviceID := ""
	if hadOld && old != nil {
		oldDeviceID = old.DeviceID
	}
	if stored.DeviceID == "" {
		if oldDeviceID != "" {
			s.removeShareGrantFromDeviceIndexLocked(oldDeviceID, stored.GrantID)
		}
		return nil
	}
	if oldDeviceID != "" && oldDeviceID != stored.DeviceID {
		s.removeShareGrantFromDeviceIndexLocked(oldDeviceID, stored.GrantID)
		// Move in all-grants index too
		if ids, ok := s.allGrantsByDevice[oldDeviceID]; ok {
			delete(ids, stored.GrantID)
			if len(ids) == 0 {
				delete(s.allGrantsByDevice, oldDeviceID)
			}
		}
	}
	s.putShareGrantInDeviceIndexLocked(stored.DeviceID, stored)
	// Maintain all-grants-by-device index (includes revoked/expired)
	if _, ok := s.allGrantsByDevice[stored.DeviceID]; !ok {
		s.allGrantsByDevice[stored.DeviceID] = make(map[string]struct{})
	}
	s.allGrantsByDevice[stored.DeviceID][stored.GrantID] = struct{}{}
	return nil
}

func (s *InMemoryStateStore) GetShareGrant(_ context.Context, grantID string) (*shareGrant, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	grant, ok := s.grants[grantID]
	if !ok || grant == nil {
		return nil, false, nil
	}
	return cloneShareGrant(grant), true, nil
}

func (s *InMemoryStateStore) GetShareGrantForRevocation(ctx context.Context, grantID string) (*shareGrant, bool, error) {
	return s.GetShareGrant(ctx, grantID)
}

func (s *InMemoryStateStore) ListShareGrants(_ context.Context) ([]*shareGrant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*shareGrant, 0, len(s.grants))
	for _, grant := range s.grants {
		if grant == nil {
			continue
		}
		out = append(out, cloneShareGrant(grant))
	}
	return out, nil
}

func (s *InMemoryStateStore) ListShareGrantsByDevice(_ context.Context, deviceID string) ([]*shareGrant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	grants := s.grantsByDevice[deviceID]
	out := make([]*shareGrant, 0, len(grants))
	for _, grant := range grants {
		if grant == nil {
			continue
		}
		out = append(out, cloneShareGrant(grant))
	}
	return out, nil
}

func (s *InMemoryStateStore) ListShareGrantsByGranteeUID(_ context.Context, granteeUID string) ([]*shareGrant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.grantsByGrantee[granteeUID]
	out := make([]*shareGrant, 0, len(ids))
	for grantID := range ids {
		grant, ok := s.grants[grantID]
		if !ok || grant == nil {
			continue
		}
		out = append(out, cloneShareGrant(grant))
	}
	return out, nil
}

// ListAllShareGrantsByDevice returns all grants for a device,
// including revoked/expired ones that have been removed from the active device index.
func (s *InMemoryStateStore) ListAllShareGrantsByDevice(_ context.Context, deviceID string) ([]*shareGrant, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.allGrantsByDevice[deviceID]
	out := make([]*shareGrant, 0, len(ids))
	for grantID := range ids {
		grant, ok := s.grants[grantID]
		if !ok || grant == nil {
			continue
		}
		out = append(out, cloneShareGrant(grant))
	}
	return out, nil
}

func (s *InMemoryStateStore) DeleteShareGrantFromDeviceIndex(_ context.Context, deviceID, grantID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeShareGrantFromDeviceIndexLocked(deviceID, grantID)
	return nil
}

func (s *InMemoryStateStore) SaveInviteGrantMapping(_ context.Context, tokenHash, grantID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inviteToID[tokenHash] = grantID
	return nil
}

func (s *InMemoryStateStore) GetInviteGrantID(_ context.Context, tokenHash string) (string, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	grantID, ok := s.inviteToID[tokenHash]
	return grantID, ok, nil
}

func (s *InMemoryStateStore) DeleteInviteGrantMapping(_ context.Context, tokenHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.inviteToID, tokenHash)
	return nil
}

func (s *InMemoryStateStore) AcceptShareInviteAtomic(_ context.Context, tokenHash, acceptorUID, acceptorEmail, granteeDeviceID string, now int64) (*shareGrant, error) {
	if !validShareGrantCJSONInteger(now) {
		return nil, fmt.Errorf("%w: acceptance time is outside the supported range", ErrInviteGrantInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	grantID, ok := s.inviteToID[tokenHash]
	if !ok {
		return nil, ErrInviteNotFound
	}

	grant, ok := s.grants[grantID]
	if !ok || grant == nil {
		delete(s.inviteToID, tokenHash)
		return nil, ErrInviteGrantNotFound
	}
	if err := validateShareGrantPersistedIntegers(grant); err != nil {
		return nil, err
	}

	if grant.Status != "pending" {
		delete(s.inviteToID, tokenHash)
		return nil, &InviteStatusError{Status: grant.Status}
	}

	if grant.InviteTokenExpiresAt > 0 && now > grant.InviteTokenExpiresAt {
		grant.Status = "expired"
		grant.UpdatedAt = now
		delete(s.inviteToID, tokenHash)
		return nil, ErrInviteExpired
	}

	if grant.GranteeEmail != "" && grant.GranteeEmail != acceptorEmail {
		return nil, ErrInviteEmailMismatch
	}

	grant.Status = "active"
	grant.GranteeUID = acceptorUID
	grant.AcceptedAt = now
	grant.UpdatedAt = now
	if granteeDeviceID != "" {
		grant.GranteeDeviceID = granteeDeviceID
	}
	delete(s.inviteToID, tokenHash)

	// Maintain grantee UID index
	if acceptorUID != "" {
		if _, ok := s.grantsByGrantee[acceptorUID]; !ok {
			s.grantsByGrantee[acceptorUID] = make(map[string]struct{})
		}
		s.grantsByGrantee[acceptorUID][grant.GrantID] = struct{}{}
	}

	return cloneShareGrant(grant), nil
}

func (s *InMemoryStateStore) CreateShareGrantIfAbsent(_ context.Context, grant *shareGrant, now int64) (*shareGrant, bool, error) {
	if grant == nil || grant.GrantID == "" || grant.DeviceID == "" || grant.GranteeEmail == "" {
		return nil, false, fmt.Errorf("invalid grant")
	}
	if err := validateShareGrantPersistedIntegers(grant); err != nil {
		return nil, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// Check if a pending or active grant already exists for this (deviceID, granteeEmail).
	for _, existing := range s.grantsByDevice[grant.DeviceID] {
		if existing == nil || existing.GranteeEmail != grant.GranteeEmail {
			continue
		}
		status := existing.Status
		if status == "pending" && existing.InviteTokenExpiresAt > 0 && now > existing.InviteTokenExpiresAt {
			status = "expired"
		}
		if (status == "pending" || status == "active") && existing.GrantExpiresAt > 0 && now > existing.GrantExpiresAt {
			status = "expired"
		}
		if status == "pending" || status == "active" {
			return nil, false, nil // duplicate exists
		}
	}

	// No duplicate — persist the grant and update indexes.
	stored := cloneShareGrant(grant)
	s.grants[stored.GrantID] = stored
	s.putShareGrantInDeviceIndexLocked(stored.DeviceID, stored)
	if _, ok := s.allGrantsByDevice[stored.DeviceID]; !ok {
		s.allGrantsByDevice[stored.DeviceID] = make(map[string]struct{})
	}
	s.allGrantsByDevice[stored.DeviceID][stored.GrantID] = struct{}{}
	if stored.GranteeUID != "" {
		if _, ok := s.grantsByGrantee[stored.GranteeUID]; !ok {
			s.grantsByGrantee[stored.GranteeUID] = make(map[string]struct{})
		}
		s.grantsByGrantee[stored.GranteeUID][stored.GrantID] = struct{}{}
	}
	return cloneShareGrant(stored), true, nil
}

func (s *InMemoryStateStore) SaveIntegrationRoute(_ context.Context, route *integrationRoute) error {
	if route == nil || route.RouteID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.saveRouteLocked(route)
}

func (s *InMemoryStateStore) RestoreIntegrationRoute(ctx context.Context, route *integrationRoute) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.integrationRoutes[route.RouteID] != nil || time.Now().Before(s.routeDeleteBarriers[route.RouteID]) {
		return nil
	}
	return s.saveRouteLocked(route)
}

func (s *InMemoryStateStore) ReconcileDeletedRoutes(ctx context.Context, deleted []*integrationRoute) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, route := range deleted {
		if s.integrationRoutes[route.RouteID] != nil {
			if err := s.deleteRouteWithBarrierLocked(route.RouteID); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *InMemoryStateStore) saveRouteLocked(route *integrationRoute) error {
	stored := cloneIntegrationRoute(route)
	old, hadOld := s.integrationRoutes[stored.RouteID]
	if hadOld && old != nil {
		if stored.Version <= 0 || stored.Version != old.Version {
			return ErrRouteVersionConflict
		}
		stored.Version = old.Version + 1
	} else if stored.Version <= 0 {
		stored.Version = 1
	}
	s.integrationRoutes[stored.RouteID] = stored
	if stored.OwnerUID != "" {
		if _, ok := s.integrationRouteOwnerIDs[stored.OwnerUID]; !ok {
			s.integrationRouteOwnerIDs[stored.OwnerUID] = make(map[string]struct{})
		}
		s.integrationRouteOwnerIDs[stored.OwnerUID][stored.RouteID] = struct{}{}
	}
	if hadOld && old != nil && old.OwnerUID != "" && old.OwnerUID != stored.OwnerUID {
		if ownerRoutes, ok := s.integrationRouteOwnerIDs[old.OwnerUID]; ok {
			delete(ownerRoutes, stored.RouteID)
			if len(ownerRoutes) == 0 {
				delete(s.integrationRouteOwnerIDs, old.OwnerUID)
			}
		}
	}
	return nil
}

func (s *InMemoryStateStore) UpdateIntegrationRoute(_ context.Context, routeID string, mutateFn IntegrationRouteMutator) (*integrationRoute, error) {
	if mutateFn == nil {
		return nil, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	current, ok := s.integrationRoutes[routeID]
	if !ok || current == nil {
		return nil, ErrRouteNotFound
	}

	working := cloneIntegrationRoute(current)
	baseVersion := working.Version
	if baseVersion <= 0 {
		baseVersion = 1
	}
	working.Version = baseVersion

	if err := mutateFn(working); err != nil {
		return nil, err
	}
	if current.Version != baseVersion {
		return nil, ErrRouteVersionConflict
	}

	working.Version = baseVersion + 1
	s.integrationRoutes[routeID] = working
	// Update owner index if owner changed
	if current.OwnerUID != working.OwnerUID {
		if current.OwnerUID != "" {
			if ownerRoutes, has := s.integrationRouteOwnerIDs[current.OwnerUID]; has {
				delete(ownerRoutes, routeID)
				if len(ownerRoutes) == 0 {
					delete(s.integrationRouteOwnerIDs, current.OwnerUID)
				}
			}
		}
		if working.OwnerUID != "" {
			if _, has := s.integrationRouteOwnerIDs[working.OwnerUID]; !has {
				s.integrationRouteOwnerIDs[working.OwnerUID] = make(map[string]struct{})
			}
			s.integrationRouteOwnerIDs[working.OwnerUID][routeID] = struct{}{}
		}
	}
	return cloneIntegrationRoute(working), nil
}

func (s *InMemoryStateStore) SetIntegrationRouteStatus(_ context.Context, routeID string, status string, updatedAt string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	route, ok := s.integrationRoutes[routeID]
	if !ok || route == nil {
		return nil
	}
	route.Status = status
	route.UpdatedAt = updatedAt
	route.Version++
	return nil
}

func (s *InMemoryStateStore) GetIntegrationRoute(_ context.Context, routeID string) (*integrationRoute, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	route, ok := s.integrationRoutes[routeID]
	if !ok || route == nil {
		return nil, false, nil
	}
	return cloneIntegrationRoute(route), true, nil
}

func (s *InMemoryStateStore) RollbackIntegrationRouteCreate(_ context.Context, created integrationRoute) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := created.RouteID
	live := s.integrationRoutes[id]
	_, active := s.activeRoutes[id]
	_, leased := s.routeLeases[id]
	if live == nil || *live != created || active || leased {
		return false, nil
	}
	return true, s.deleteRouteWithBarrierLocked(id)
}

func (s *InMemoryStateStore) DeleteIntegrationRouteWithBarrier(_ context.Context, routeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deleteRouteWithBarrierLocked(routeID)
}

func (s *InMemoryStateStore) deleteRouteWithBarrierLocked(routeID string) error {
	if s.routeDeleteBarriers == nil {
		s.routeDeleteBarriers = make(map[string]time.Time)
	}
	s.routeDeleteBarriers[strings.Clone(routeID)] = time.Now().Add(routeDeletionBarrierTTL)
	return s.deleteRouteLocked(routeID)
}

func (s *InMemoryStateStore) DeleteIntegrationRoute(_ context.Context, routeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deleteRouteLocked(routeID)
}

func (s *InMemoryStateStore) deleteRouteLocked(routeID string) error {
	route, ok := s.integrationRoutes[routeID]
	if !ok {
		return nil
	}
	delete(s.integrationRoutes, routeID)
	delete(s.activeRoutes, routeID)
	delete(s.routeLeases, routeID)
	if route.OwnerUID != "" {
		if ownerRoutes, hasOwner := s.integrationRouteOwnerIDs[route.OwnerUID]; hasOwner {
			delete(ownerRoutes, routeID)
			if len(ownerRoutes) == 0 {
				delete(s.integrationRouteOwnerIDs, route.OwnerUID)
			}
		}
	}
	return nil
}

func (s *InMemoryStateStore) ListIntegrationRoutesByOwner(_ context.Context, ownerUID string) ([]*integrationRoute, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.integrationRouteOwnerIDs[ownerUID]
	out := make([]*integrationRoute, 0, len(ids))
	for routeID := range ids {
		route := s.integrationRoutes[routeID]
		if route == nil {
			continue
		}
		out = append(out, cloneIntegrationRoute(route))
	}
	return out, nil
}

func (s *InMemoryStateStore) TouchIntegrationRouteLastUsed(_ context.Context, routeID string, ts string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	route, ok := s.integrationRoutes[routeID]
	if !ok || route == nil {
		return nil
	}
	route.TokenLastUsedAt = ts
	route.UpdatedAt = ts
	return nil
}

func (s *InMemoryStateStore) SetActiveRouteDevice(_ context.Context, routeID, deviceID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activeRoutes[routeID] = activeRouteBinding{DeviceID: deviceID}
	return nil
}

func (s *InMemoryStateStore) GetActiveRouteDevice(_ context.Context, routeID string) (string, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	binding, ok := s.activeRoutes[routeID]
	return binding.DeviceID, ok, nil
}

func (s *InMemoryStateStore) GetRoutableRouteActivation(_ context.Context, routeID, ownerToken string) (string, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ownerToken = strings.TrimSpace(ownerToken)
	if ownerToken == "" {
		return "", false, nil
	}
	route := s.integrationRoutes[routeID]
	binding, bound := s.activeRoutes[routeID]
	lease, leased := s.routeLeases[routeID]
	if route == nil || !bound || !leased || route.Status != "active" ||
		route.ActivationStatusToken != ownerToken || route.DeviceID != binding.DeviceID ||
		binding.OwnerToken != ownerToken || lease.OwnerToken != ownerToken ||
		binding.NodeID == "" || binding.NodeID != lease.NodeID ||
		!time.Now().UTC().Before(lease.ExpiresAt) {
		return "", false, nil
	}
	return binding.DeviceID, true, nil
}

func routeActivationOutcomeID(kind, routeID, nodeID, deviceID, ownerToken, status, updatedAt string) string {
	payload := strings.Join([]string{kind, routeID, nodeID, deviceID, ownerToken, status, updatedAt}, "\x00")
	return fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
}

// routeOutcomeCommittedLocked also lazily prunes expired proofs. Caller holds
// s.mu for writing.
func (s *InMemoryStateStore) routeOutcomeCommittedLocked(outcomeID string, now time.Time) bool {
	for id, expiresAt := range s.routeActivationOutcomes {
		if !expiresAt.After(now) {
			delete(s.routeActivationOutcomes, id)
		}
	}
	expiresAt, ok := s.routeActivationOutcomes[outcomeID]
	return ok && expiresAt.After(now)
}

// recordRouteOutcomeLocked fails closed at the cap; it never evicts an
// unexpired proof because doing so could replay a successful mutation.
func (s *InMemoryStateStore) recordRouteOutcomeLocked(outcomeID string, now time.Time) error {
	if _, exists := s.routeActivationOutcomes[outcomeID]; !exists && len(s.routeActivationOutcomes) >= maxRouteActivationOutcomes {
		return errors.New("route activation outcome capacity reached")
	}
	s.routeActivationOutcomes[outcomeID] = now.Add(routeActivationOutcomeRetention)
	return nil
}

func (s *InMemoryStateStore) ensureRouteOutcomeCapacityLocked(outcomeID string) error {
	if _, exists := s.routeActivationOutcomes[outcomeID]; !exists && len(s.routeActivationOutcomes) >= maxRouteActivationOutcomes {
		return errors.New("route activation outcome capacity reached")
	}
	return nil
}

func (s *InMemoryStateStore) DeleteActiveRoute(_ context.Context, routeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.activeRoutes, routeID)
	return nil
}

func (s *InMemoryStateStore) ClaimRouteActivation(_ context.Context, routeID, nodeID, deviceID, ownerToken string, ttl time.Duration) (RouteLease, string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	previousDeviceID := s.activeRoutes[routeID].DeviceID
	now := time.Now().UTC()
	current, exists := s.routeLeases[routeID]
	if exists && now.Before(current.ExpiresAt) && current.NodeID != nodeID {
		return current, previousDeviceID, false, nil
	}
	if exists && now.Before(current.ExpiresAt) && current.NodeID == nodeID && current.OwnerToken == ownerToken {
		if binding := s.activeRoutes[routeID]; binding.DeviceID == deviceID && binding.NodeID == nodeID && binding.OwnerToken == ownerToken {
			// Persist the pending generation in the route itself. An admin update
			// on another gateway node can then atomically observe/fence this claim
			// before SetRouteActivationStatus is allowed to publish it active.
			if route := s.integrationRoutes[routeID]; route != nil && route.DeviceID == deviceID && route.Status != "revoked" && route.ActivationStatusToken != ownerToken {
				route.ActivationStatusToken = ownerToken
				route.DeactivationToken = ""
				route.UpdatedAt = now.Format(time.RFC3339Nano)
				route.Version++
			}
			return current, binding.PreviousDeviceID, true, nil
		}
	}
	lease := RouteLease{
		RouteID: routeID, NodeID: nodeID, OwnerToken: ownerToken, ExpiresAt: now.Add(ttl),
	}
	s.routeLeases[routeID] = lease
	s.activeRoutes[routeID] = activeRouteBinding{
		DeviceID: deviceID, NodeID: nodeID, OwnerToken: ownerToken, PreviousDeviceID: previousDeviceID,
	}
	// A crashed predecessor may have left the durable route status `active`
	// after its short lease expired. Demote that stale status in the same
	// critical section that publishes the replacement lease/binding; the new
	// generation only becomes externally routable after its bus subscription is
	// ready and SetRouteActivationStatus commits `active`.
	if route := s.integrationRoutes[routeID]; route != nil && route.DeviceID == deviceID && route.Status != "revoked" {
		changed := false
		if route.Status == "active" {
			route.Status = "provisioned"
			changed = true
		}
		if route.ActivationStatusToken != ownerToken || route.DeactivationToken != "" {
			route.ActivationStatusToken = ownerToken
			route.DeactivationToken = ""
			changed = true
		}
		if changed {
			route.UpdatedAt = now.Format(time.RFC3339Nano)
			route.Version++
		}
	}
	return lease, previousDeviceID, true, nil
}

func (s *InMemoryStateStore) RenewRouteActivationLease(_ context.Context, routeID, nodeID, ownerToken string, ttl time.Duration) (RouteLease, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	now := time.Now().UTC()
	current, exists := s.routeLeases[routeID]
	if !exists || current.NodeID != nodeID || current.OwnerToken != ownerToken || now.After(current.ExpiresAt) {
		return RouteLease{}, false, nil
	}
	current.ExpiresAt = now.Add(ttl)
	current.RenewalAttempt = randomAttemptNonce()
	s.routeLeases[routeID] = current
	return current, true, nil
}

func (s *InMemoryStateStore) SetRouteActivationStatus(_ context.Context, routeID, nodeID, deviceID, ownerToken, status, updatedAt string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	outcomeID := routeActivationOutcomeID("activate", routeID, nodeID, deviceID, ownerToken, status, updatedAt)
	if s.routeOutcomeCommittedLocked(outcomeID, now) {
		return true, nil
	}
	if err := s.ensureRouteOutcomeCapacityLocked(outcomeID); err != nil {
		return false, err
	}
	binding, active := s.activeRoutes[routeID]
	if !active || binding.DeviceID != deviceID || binding.NodeID != nodeID || binding.OwnerToken != ownerToken {
		return false, nil
	}
	lease, leased := s.routeLeases[routeID]
	if !leased || lease.NodeID != nodeID || lease.OwnerToken != ownerToken || !now.Before(lease.ExpiresAt) {
		if leased && !now.Before(lease.ExpiresAt) {
			delete(s.routeLeases, routeID)
		}
		return false, nil
	}
	route := s.integrationRoutes[routeID]
	if route == nil || route.DeviceID != deviceID || route.Status == "revoked" {
		return false, nil
	}
	if route.ActivationStatusToken == ownerToken {
		if route.Status == status && route.UpdatedAt == updatedAt {
			if err := s.recordRouteOutcomeLocked(outcomeID, now); err != nil {
				return false, err
			}
			return true, nil
		}
		// The same live tunnel may deactivate and then reactivate a route.
		// That is a new status outcome even though its generation token is the
		// same, so persist the new tuple below.
	}
	route.Status = status
	route.UpdatedAt = updatedAt
	route.ActivationStatusToken = ownerToken
	route.DeactivationToken = ""
	route.Version++
	if err := s.recordRouteOutcomeLocked(outcomeID, now); err != nil {
		return false, err
	}
	return true, nil
}

func (s *InMemoryStateStore) DeactivateRouteActivation(_ context.Context, routeID, nodeID, deviceID, ownerToken, status, updatedAt string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	outcomeID := routeActivationOutcomeID("deactivate", routeID, nodeID, deviceID, ownerToken, status, updatedAt)
	if s.routeOutcomeCommittedLocked(outcomeID, now) {
		return true, nil
	}
	if err := s.ensureRouteOutcomeCapacityLocked(outcomeID); err != nil {
		return false, err
	}
	binding, active := s.activeRoutes[routeID]
	if !active {
		return false, nil
	}
	if binding.DeviceID != deviceID || binding.NodeID != nodeID || binding.OwnerToken != ownerToken {
		return false, nil
	}
	if lease, found := s.routeLeases[routeID]; found && (lease.NodeID != nodeID || lease.OwnerToken != ownerToken) {
		return false, nil
	}
	if err := s.recordRouteOutcomeLocked(outcomeID, now); err != nil {
		return false, err
	}
	delete(s.activeRoutes, routeID)
	delete(s.routeLeases, routeID)
	if route := s.integrationRoutes[routeID]; route != nil && route.DeviceID == deviceID && route.Status != "revoked" {
		route.Status = status
		route.UpdatedAt = updatedAt
		route.DeactivationToken = ownerToken
		route.Version++
	}
	return true, nil
}

func (s *InMemoryStateStore) AdminDeactivateRouteActivation(_ context.Context, routeID, expectedOwnerToken string) (string, bool, error) {
	expectedOwnerToken = strings.TrimSpace(expectedOwnerToken)
	if expectedOwnerToken == "" {
		return "", false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	route := s.integrationRoutes[routeID]
	if route == nil || strings.TrimSpace(route.ActivationStatusToken) != expectedOwnerToken {
		return "", false, nil
	}
	binding, bound := s.activeRoutes[routeID]
	lease, leased := s.routeLeases[routeID]
	if bound && binding.OwnerToken != expectedOwnerToken {
		return "", false, nil
	}
	if leased && lease.OwnerToken != expectedOwnerToken {
		return "", false, nil
	}
	deviceID := binding.DeviceID
	delete(s.activeRoutes, routeID)
	delete(s.routeLeases, routeID)
	return deviceID, true, nil
}

func (s *InMemoryStateStore) DeleteSession(_ context.Context, sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.sessions[sessionID]; ok && sess != nil {
		s.removeSessionFromDeviceIndexLocked(sess.DeviceID, sessionID)
	}
	delete(s.sessions, sessionID)
	s.deleteSessionEventsLocked(sessionID)
	return nil
}

func (s *InMemoryStateStore) DeleteSessionEvents(_ context.Context, sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deleteSessionEventsLocked(sessionID)
	return nil
}

func (s *InMemoryStateStore) AppendSessionEvent(_ context.Context, sessionID string, payload []byte, maxBacklog int) (sessionEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, ok := s.sessions[sessionID]; !ok || current == nil {
		return sessionEvent{}, ErrSessionNotFound
	}
	return s.appendSessionEventLocked(sessionID, payload, maxBacklog)
}

func (s *InMemoryStateStore) AppendLifecycleSessionEvent(_ context.Context, sessionID string, payload []byte, maxBacklog int, attemptToken string) (sessionEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, ok := s.sessions[sessionID]; !ok || current == nil {
		return sessionEvent{}, ErrSessionNotFound
	}
	return s.appendLifecycleSessionEventLocked(sessionID, payload, maxBacklog, attemptToken)
}

func (s *InMemoryStateStore) AppendLifecycleSessionEventFenced(_ context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, expectedOwnerUID, nodeID, connID, fenceToken, attemptToken string) (sessionEvent, error) {
	if err := validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken); err != nil {
		return sessionEvent{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.agentFenceMu.Lock()
	defer s.agentFenceMu.Unlock()
	entry := s.agentFences[deviceID]
	if fenceToken == "" || entry == nil || entry.holderToken != fenceToken {
		return sessionEvent{}, ErrAgentOwnershipFenceLost
	}
	current, ok := s.sessions[sessionID]
	if !ok || current == nil {
		return sessionEvent{}, ErrSessionNotFound
	}
	device, found := s.devices[deviceID]
	owner, owned := s.agentOwners[deviceID]
	if !found || !owned || current.DeviceID != deviceID ||
		strings.TrimSpace(expectedOwnerUID) == "" ||
		strings.TrimSpace(device.OwnerUID) != strings.TrimSpace(expectedOwnerUID) ||
		owner.NodeID != nodeID || owner.ConnID != connID {
		return sessionEvent{}, ErrAgentOwnershipLost
	}
	return s.appendLifecycleSessionEventLocked(sessionID, payload, maxBacklog, attemptToken)
}

func (s *InMemoryStateStore) appendLifecycleSessionEventLocked(sessionID string, payload []byte, maxBacklog int, attemptToken string) (sessionEvent, error) {
	attemptToken = strings.TrimSpace(attemptToken)
	if attemptToken == "" {
		return sessionEvent{}, ErrIdempotencyAttemptMismatch
	}
	now := time.Now().UTC()
	payloadHash := sha256.Sum256(payload)
	attempts := s.lifecycleAttempts[sessionID]
	if attempts == nil {
		attempts = make(map[string]lifecycleAttemptRecord)
		s.lifecycleAttempts[sessionID] = attempts
	}
	for token, record := range attempts {
		if !record.expiresAt.After(now) {
			delete(attempts, token)
		}
	}
	if record, ok := attempts[attemptToken]; ok {
		if record.payloadHash != payloadHash {
			return sessionEvent{}, ErrIdempotencyAttemptMismatch
		}
		return sessionEvent{ID: record.eventID, Data: bytes.Clone(payload), attemptToken: attemptToken}, nil
	}
	for _, event := range s.events[sessionID] {
		if event.attemptToken != attemptToken {
			continue
		}
		if !bytes.Equal(event.Data, payload) {
			return sessionEvent{}, ErrIdempotencyAttemptMismatch
		}
		if len(attempts) >= maxLifecycleAttemptsPerSession {
			return sessionEvent{}, ErrEventCapacityExceeded
		}
		attempts[attemptToken] = lifecycleAttemptRecord{eventID: event.ID, payloadHash: payloadHash, expiresAt: now.Add(lifecycleAttemptRetention)}
		return cloneSessionEvent(event), nil
	}
	if len(attempts) >= maxLifecycleAttemptsPerSession {
		return sessionEvent{}, ErrEventCapacityExceeded
	}
	event, err := s.appendSessionEventLocked(sessionID, payload, maxBacklog)
	if err != nil {
		return sessionEvent{}, err
	}
	event.attemptToken = attemptToken
	stored := s.events[sessionID]
	stored[len(stored)-1].attemptToken = attemptToken
	s.events[sessionID] = stored
	attempts[attemptToken] = lifecycleAttemptRecord{eventID: event.ID, payloadHash: payloadHash, expiresAt: now.Add(lifecycleAttemptRetention)}
	return event, nil
}

func (s *InMemoryStateStore) UpdateSessionAndAppendLifecycleEvent(_ context.Context, sessionID, deviceID, expectedOwnerUID, expectedIdentityKey string, payload []byte, maxBacklog int, mutateFn SessionMutator) (*sessionState, sessionEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[sessionID]
	if !ok || current == nil {
		return nil, sessionEvent{}, ErrSessionNotFound
	}
	if deviceID == "" {
		deviceID = current.DeviceID
	}
	if current.DeviceID != deviceID {
		return nil, sessionEvent{}, errSessionNotLive
	}
	device, found := s.devices[deviceID]
	if !found || strings.TrimSpace(expectedOwnerUID) == "" || strings.TrimSpace(device.OwnerUID) != strings.TrimSpace(expectedOwnerUID) {
		return nil, sessionEvent{}, ErrAgentOwnershipLost
	}
	if !matchesHandshakeIdentity(device, expectedIdentityKey) {
		return nil, sessionEvent{}, ErrDeviceIdentityMismatch
	}
	if current.Status == sessionStatusCancelled {
		return nil, sessionEvent{}, ErrSessionCancelled
	}
	working := cloneSessionState(current)
	baseVersion := working.Version
	if baseVersion <= 0 {
		baseVersion = 1
	}
	working.Version = baseVersion
	if mutateFn != nil {
		if err := mutateFn(working); err != nil {
			return nil, sessionEvent{}, err
		}
	}
	if working.DeviceID != deviceID {
		return nil, sessionEvent{}, errSessionNotLive
	}
	if err := checkCancelledIsTerminal(current, working); err != nil {
		return nil, sessionEvent{}, err
	}
	clampSessionLifecycleTimestamps(current, working)
	if err := s.validateSessionTransitionCapacityLocked(current, working); err != nil {
		return nil, sessionEvent{}, err
	}
	if current.HandshakeAckEventID != "" {
		if !sameHandshakeAckOutcome(current, working) {
			return nil, sessionEvent{}, ErrHandshakeAckConflict
		}
		return cloneSessionState(current), sessionEvent{ID: current.HandshakeAckEventID}, nil
	}
	working.Version = baseVersion + 1
	event, err := s.appendSessionEventLocked(sessionID, payload, maxBacklog)
	if err != nil {
		return nil, sessionEvent{}, err
	}
	working.HandshakeAckEventID = event.ID
	s.sessions[sessionID] = working
	return cloneSessionState(working), event, nil
}

func (s *InMemoryStateStore) UpdateSessionAndAppendLifecycleEventFenced(_ context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, expectedOwnerUID, expectedIdentityKey, nodeID, connID, fenceToken string, mutateFn SessionMutator) (*sessionState, sessionEvent, error) {
	if err := validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken); err != nil {
		return nil, sessionEvent{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.agentFenceMu.Lock()
	defer s.agentFenceMu.Unlock()
	entry := s.agentFences[deviceID]
	if fenceToken == "" || entry == nil || entry.holderToken != fenceToken {
		return nil, sessionEvent{}, ErrAgentOwnershipFenceLost
	}
	current, ok := s.sessions[sessionID]
	if !ok || current == nil {
		return nil, sessionEvent{}, ErrSessionNotFound
	}
	device, found := s.devices[deviceID]
	owner, owned := s.agentOwners[deviceID]
	if !found || !owned || current.DeviceID != deviceID ||
		strings.TrimSpace(expectedOwnerUID) == "" ||
		strings.TrimSpace(device.OwnerUID) != strings.TrimSpace(expectedOwnerUID) ||
		owner.NodeID != nodeID || owner.ConnID != connID {
		return nil, sessionEvent{}, ErrAgentOwnershipLost
	}
	if !matchesHandshakeIdentity(device, expectedIdentityKey) {
		return nil, sessionEvent{}, ErrDeviceIdentityMismatch
	}
	if current.Status == sessionStatusCancelled {
		return nil, sessionEvent{}, ErrSessionCancelled
	}
	working := cloneSessionState(current)
	baseVersion := working.Version
	if baseVersion <= 0 {
		baseVersion = 1
	}
	working.Version = baseVersion
	if mutateFn != nil {
		if err := mutateFn(working); err != nil {
			return nil, sessionEvent{}, err
		}
	}
	if working.DeviceID != deviceID {
		return nil, sessionEvent{}, ErrAgentOwnershipLost
	}
	if err := checkCancelledIsTerminal(current, working); err != nil {
		return nil, sessionEvent{}, err
	}
	clampSessionLifecycleTimestamps(current, working)
	if err := s.validateSessionTransitionCapacityLocked(current, working); err != nil {
		return nil, sessionEvent{}, err
	}
	if current.HandshakeAckEventID != "" {
		if !sameHandshakeAckOutcome(current, working) {
			return nil, sessionEvent{}, ErrHandshakeAckConflict
		}
		return cloneSessionState(current), sessionEvent{ID: current.HandshakeAckEventID}, nil
	}
	working.Version = baseVersion + 1
	event, err := s.appendSessionEventLocked(sessionID, payload, maxBacklog)
	if err != nil {
		return nil, sessionEvent{}, err
	}
	working.HandshakeAckEventID = event.ID
	s.sessions[sessionID] = working
	return cloneSessionState(working), event, nil
}

func (s *InMemoryStateStore) AppendSessionEventAndAdvanceAgentSeq(_ context.Context, sessionID, deviceID, handshakeID string, seq int, payload []byte, maxBacklog int, updatedAt int64) (sessionEvent, *sessionState, error) {
	return s.appendSessionEventAndAdvanceAgentSeqFenced(sessionID, deviceID, handshakeID, seq, payload, maxBacklog, updatedAt, "", "", "", "")
}

func (s *InMemoryStateStore) AppendSessionEventAndAdvanceAgentSeqFenced(_ context.Context, sessionID, deviceID, handshakeID string, seq int, payload []byte, maxBacklog int, updatedAt int64, expectedOwnerUID, nodeID, connID, fenceToken string) (sessionEvent, *sessionState, error) {
	if err := validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken); err != nil {
		return sessionEvent{}, nil, err
	}
	return s.appendSessionEventAndAdvanceAgentSeqFenced(sessionID, deviceID, handshakeID, seq, payload, maxBacklog, updatedAt, expectedOwnerUID, nodeID, connID, fenceToken)
}

func (s *InMemoryStateStore) appendSessionEventAndAdvanceAgentSeqFenced(sessionID, deviceID, handshakeID string, seq int, payload []byte, maxBacklog int, updatedAt int64, expectedOwnerUID, nodeID, connID, fenceToken string) (sessionEvent, *sessionState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if connID != "" {
		s.agentFenceMu.Lock()
		defer s.agentFenceMu.Unlock()
		entry := s.agentFences[deviceID]
		if fenceToken == "" || entry == nil || entry.holderToken != fenceToken {
			return sessionEvent{}, nil, ErrAgentOwnershipFenceLost
		}
	}
	current, ok := s.sessions[sessionID]
	if !ok || current == nil {
		return sessionEvent{}, nil, ErrSessionNotFound
	}
	if connID != "" {
		device, found := s.devices[deviceID]
		owner := s.agentOwners[deviceID]
		if !found || strings.TrimSpace(device.OwnerUID) != strings.TrimSpace(expectedOwnerUID) || owner.NodeID != nodeID || owner.ConnID != connID {
			return sessionEvent{}, nil, errSessionNotLive
		}
	}
	if current.DeviceID != deviceID || current.HandshakeID != handshakeID {
		return sessionEvent{}, nil, errSessionNotLive
	}
	if current.Status == sessionStatusCancelled {
		return sessionEvent{}, nil, ErrSessionCancelled
	}
	if current.Status != "agent_acknowledged" {
		return sessionEvent{}, nil, errSessionNotLive
	}
	if current.SeqAgentToClient == seq && current.LastAgentEventSeq == seq && current.LastAgentEventID != "" {
		for _, event := range s.events[sessionID] {
			if event.ID == current.LastAgentEventID {
				if !bytes.Equal(event.Data, payload) {
					return sessionEvent{}, nil, errSeqConflict
				}
				return cloneSessionEvent(event), cloneSessionState(current), nil
			}
		}
		return sessionEvent{}, nil, fmt.Errorf("agent event id %s missing from backlog", current.LastAgentEventID)
	}
	if seq <= current.SeqAgentToClient {
		return sessionEvent{}, nil, errSeqReplay
	}
	if seq != current.SeqAgentToClient+1 {
		return sessionEvent{}, nil, errSeqGap
	}
	event, err := s.appendSessionEventLocked(sessionID, payload, maxBacklog)
	if err != nil {
		return sessionEvent{}, nil, err
	}
	working := cloneSessionState(current)
	working.SeqAgentToClient = seq
	working.LastAgentEventSeq = seq
	working.LastAgentEventID = event.ID
	working.UpdatedAt = updatedAt
	clampSessionLifecycleTimestamps(current, working)
	baseVersion := current.Version
	if baseVersion <= 0 {
		baseVersion = 1
	}
	working.Version = baseVersion + 1
	s.sessions[sessionID] = working
	return event, cloneSessionState(working), nil
}

func (s *InMemoryStateStore) appendSessionEventLocked(sessionID string, payload []byte, maxBacklog int) (sessionEvent, error) {
	current := s.sessions[sessionID]
	if current == nil {
		return sessionEvent{}, ErrSessionNotFound
	}
	scope := eventScope{deviceID: current.DeviceID, ownerUID: current.OwnerUID}
	if device, ok := s.devices[current.DeviceID]; ok && strings.TrimSpace(device.OwnerUID) != "" {
		scope.ownerUID = strings.TrimSpace(device.OwnerUID)
	}
	dropBytes := int64(0)
	if maxBacklog > 0 && len(s.events[sessionID]) >= maxBacklog {
		drop := len(s.events[sessionID]) - maxBacklog + 1
		for i := 0; i < drop; i++ {
			dropBytes += int64(len(s.events[sessionID][i].Data))
		}
	}
	delta := int64(len(payload)) - dropBytes
	oldScope, hasOldScope := s.eventScopeBySession[sessionID]
	existingBytes := s.eventBytesBySession[sessionID]
	deviceMove, ownerMove := int64(0), int64(0)
	if hasOldScope && oldScope.deviceID != scope.deviceID {
		deviceMove = existingBytes
	}
	if hasOldScope && oldScope.ownerUID != scope.ownerUID {
		ownerMove = existingBytes
	}
	if (delta > 0 || deviceMove > 0 || ownerMove > 0) && (s.eventBytesByDevice[scope.deviceID]+deviceMove+delta > s.maxEventBytesDevice ||
		s.eventBytesByOwner[scope.ownerUID]+ownerMove+delta > s.maxEventBytesOwner ||
		s.eventBytesTotal+delta > s.maxEventBytesGlobal) {
		return sessionEvent{}, ErrEventCapacityExceeded
	}
	if deviceMove > 0 {
		if s.eventBytesByDevice[oldScope.deviceID] <= deviceMove {
			delete(s.eventBytesByDevice, oldScope.deviceID)
		} else {
			s.eventBytesByDevice[oldScope.deviceID] -= deviceMove
		}
		s.eventBytesByDevice[scope.deviceID] += deviceMove
	}
	if ownerMove > 0 {
		if s.eventBytesByOwner[oldScope.ownerUID] <= ownerMove {
			delete(s.eventBytesByOwner, oldScope.ownerUID)
		} else {
			s.eventBytesByOwner[oldScope.ownerUID] -= ownerMove
		}
		s.eventBytesByOwner[scope.ownerUID] += ownerMove
	}
	s.eventSeq++
	event := sessionEvent{ID: strconv.FormatInt(s.eventSeq, 10), Data: bytes.Clone(payload)}
	s.events[sessionID] = append(s.events[sessionID], event)
	if maxBacklog > 0 && len(s.events[sessionID]) > maxBacklog {
		drop := len(s.events[sessionID]) - maxBacklog
		// Clear dropped Data references before advancing the slice so the
		// backing array cannot retain attacker-sized payloads until its next
		// allocation cycle.
		for i := 0; i < drop; i++ {
			s.events[sessionID][i] = sessionEvent{}
		}
		s.events[sessionID] = s.events[sessionID][drop:]
	}
	s.eventBytesBySession[sessionID] += delta
	s.eventBytesByDevice[scope.deviceID] += delta
	s.eventBytesByOwner[scope.ownerUID] += delta
	s.eventBytesTotal += delta
	s.eventScopeBySession[sessionID] = scope
	return cloneSessionEvent(event), nil
}

func (s *InMemoryStateStore) AppendSessionCancelEvent(_ context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, confirmedAt int64) (sessionEvent, *sessionState, error) {
	return s.appendSessionCancelEventFenced(sessionID, deviceID, payload, maxBacklog, confirmedAt, "", "", "", "")
}

func (s *InMemoryStateStore) AppendSessionCancelEventFenced(_ context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, confirmedAt int64, expectedOwnerUID, nodeID, connID, fenceToken string) (sessionEvent, *sessionState, error) {
	if err := validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken); err != nil {
		return sessionEvent{}, nil, err
	}
	return s.appendSessionCancelEventFenced(sessionID, deviceID, payload, maxBacklog, confirmedAt, expectedOwnerUID, nodeID, connID, fenceToken)
}

func (s *InMemoryStateStore) appendSessionCancelEventFenced(sessionID, deviceID string, payload []byte, maxBacklog int, confirmedAt int64, expectedOwnerUID, nodeID, connID, fenceToken string) (sessionEvent, *sessionState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if connID != "" {
		s.agentFenceMu.Lock()
		defer s.agentFenceMu.Unlock()
		entry := s.agentFences[deviceID]
		if fenceToken == "" || entry == nil || entry.holderToken != fenceToken {
			return sessionEvent{}, nil, ErrAgentOwnershipFenceLost
		}
	}
	current, ok := s.sessions[sessionID]
	if !ok || current == nil {
		return sessionEvent{}, nil, ErrSessionNotFound
	}
	if connID != "" {
		device, found := s.devices[deviceID]
		owner := s.agentOwners[deviceID]
		if !found || strings.TrimSpace(device.OwnerUID) != strings.TrimSpace(expectedOwnerUID) || owner.NodeID != nodeID || owner.ConnID != connID {
			return sessionEvent{}, nil, errSessionNotLive
		}
	}
	if current.DeviceID != deviceID {
		return sessionEvent{}, nil, errSessionNotLive
	}
	working := cloneSessionState(current)
	if working.CancelEventID != "" && hasCancelConfirmation(working) {
		// A nil Data marks an already-created confirmation. Callers must not
		// republish a retry payload under the durable event's existing id or
		// schedule another cleanup timer.
		return sessionEvent{ID: working.CancelEventID}, working, nil
	}
	if confirmedAt <= 0 {
		confirmedAt = time.Now().UTC().Unix()
	}
	event, err := s.appendSessionEventLocked(sessionID, payload, maxBacklog)
	if err != nil {
		return sessionEvent{}, nil, err
	}
	// A device-originated cancellation (notably idle_timeout) is the
	// authoritative terminal transition. Persist it in the same critical
	// section as its client-visible event so a crash cannot leave either half
	// behind, and so the requester slot is released immediately.
	working.Status = sessionStatusCancelled
	working.LastError = ""
	if working.CancelledAt == 0 {
		working.CancelledAt = confirmedAt
	}
	working.CancelConfirmedAt = confirmedAt
	working.CancelEventID = event.ID
	working.UpdatedAt = confirmedAt
	clampSessionLifecycleTimestamps(current, working)
	baseVersion := current.Version
	if baseVersion <= 0 {
		baseVersion = 1
	}
	working.Version = baseVersion + 1
	s.sessions[sessionID] = working
	if working.DeviceID != "" {
		if s.sessionsByDevice[working.DeviceID] == nil {
			s.sessionsByDevice[working.DeviceID] = make(map[string]struct{})
		}
		s.sessionsByDevice[working.DeviceID][working.SessionID] = struct{}{}
	}
	return event, cloneSessionState(working), nil
}

func (s *InMemoryStateStore) DeleteSessionIfUnchanged(_ context.Context, sessionID, expectedStatus string, expectedVersion, expectedUpdatedAt int64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[sessionID]
	if !ok || current == nil {
		return false, nil
	}
	if current.Status != expectedStatus || current.Version != expectedVersion || current.UpdatedAt != expectedUpdatedAt {
		return false, nil
	}
	s.removeSessionFromDeviceIndexLocked(current.DeviceID, sessionID)
	delete(s.sessions, sessionID)
	s.deleteSessionEventsLocked(sessionID)
	return true, nil
}

func (s *InMemoryStateStore) deleteSessionEventsLocked(sessionID string) {
	bytes := s.eventBytesBySession[sessionID]
	scope := s.eventScopeBySession[sessionID]
	delete(s.events, sessionID)
	delete(s.lifecycleAttempts, sessionID)
	delete(s.eventBytesBySession, sessionID)
	delete(s.eventScopeBySession, sessionID)
	if bytes <= 0 {
		return
	}
	if s.eventBytesByDevice[scope.deviceID] <= bytes {
		delete(s.eventBytesByDevice, scope.deviceID)
	} else {
		s.eventBytesByDevice[scope.deviceID] -= bytes
	}
	if s.eventBytesByOwner[scope.ownerUID] <= bytes {
		delete(s.eventBytesByOwner, scope.ownerUID)
	} else {
		s.eventBytesByOwner[scope.ownerUID] -= bytes
	}
	s.eventBytesTotal -= bytes
	if s.eventBytesTotal < 0 {
		s.eventBytesTotal = 0
	}
}

func (s *InMemoryStateStore) ListSessionEvents(_ context.Context, sessionID string) ([]sessionEvent, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	events := s.events[sessionID]
	out := make([]sessionEvent, len(events))
	for i, event := range events {
		out[i] = cloneSessionEvent(event)
	}
	return out, nil
}

func (s *InMemoryStateStore) ClaimRouteLease(_ context.Context, routeID, nodeID string, ttl time.Duration) (RouteLease, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	now := time.Now().UTC()
	current, exists := s.routeLeases[routeID]
	if exists && now.Before(current.ExpiresAt) && (current.NodeID != nodeID || current.OwnerToken != "") {
		return current, false, nil
	}
	lease := RouteLease{
		RouteID:   routeID,
		NodeID:    nodeID,
		ExpiresAt: now.Add(ttl),
	}
	s.routeLeases[routeID] = lease
	return lease, true, nil
}

func (s *InMemoryStateStore) RenewRouteLease(_ context.Context, routeID, nodeID string, ttl time.Duration) (RouteLease, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	now := time.Now().UTC()
	current, exists := s.routeLeases[routeID]
	if !exists || current.NodeID != nodeID || current.OwnerToken != "" || now.After(current.ExpiresAt) {
		return RouteLease{}, false, nil
	}
	current.ExpiresAt = now.Add(ttl)
	s.routeLeases[routeID] = current
	return current, true, nil
}

func (s *InMemoryStateStore) GetRouteLease(_ context.Context, routeID string) (RouteLease, bool, error) {
	// Optimistic read lock — most calls return a valid lease.
	s.mu.RLock()
	current, exists := s.routeLeases[routeID]
	s.mu.RUnlock()
	if !exists {
		return RouteLease{}, false, nil
	}
	if time.Now().UTC().After(current.ExpiresAt) {
		// Expired: escalate to write lock to clean up.
		s.mu.Lock()
		cur, ok := s.routeLeases[routeID]
		if ok && time.Now().UTC().After(cur.ExpiresAt) {
			delete(s.routeLeases, routeID)
			s.mu.Unlock()
			return RouteLease{}, false, nil
		}
		// Another goroutine renewed the lease between our RLock and Lock.
		s.mu.Unlock()
		if ok {
			return cur, true, nil
		}
		return RouteLease{}, false, nil
	}
	return current, true, nil
}

func (s *InMemoryStateStore) ReleaseRouteLease(_ context.Context, routeID, nodeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, exists := s.routeLeases[routeID]
	if !exists {
		return nil
	}
	if current.NodeID == nodeID && current.OwnerToken == "" {
		delete(s.routeLeases, routeID)
	}
	return nil
}

func (s *InMemoryStateStore) ForceReleaseRouteLease(_ context.Context, routeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.routeLeases, routeID)
	return nil
}

func (s *InMemoryStateStore) CheckAndReserveIdempotencyKey(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if entry, exists := s.idempotencyKeys[key]; exists && now.Before(entry.expiry) {
		return false, nil
	} else if exists {
		s.deleteIdempotencyKeyLocked(key, entry)
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if !s.canAddIdempotencyLocked("", "") {
		return false, ErrStateCapacityExceeded
	}
	entry := idempotencyEntry{expiry: now.Add(ttl), attempt: "1"}
	s.idempotencyKeys[key] = entry
	s.incrementIdempotencyScopeLocked(entry)
	return true, nil
}

func (s *InMemoryStateStore) ReserveIdempotencyAttempt(_ context.Context, key, attempt string, ttl time.Duration) (bool, string, error) {
	return s.reserveIdempotencyAttempt(key, attempt, "", "", ttl)
}

func (s *InMemoryStateStore) ReserveIdempotencyAttemptScoped(_ context.Context, key, attempt, sessionID, requesterUID string, ttl time.Duration) (bool, string, error) {
	return s.reserveIdempotencyAttempt(key, attempt, sessionID, requesterUID, ttl)
}

func (s *InMemoryStateStore) reserveIdempotencyAttempt(key, attempt, sessionID, requesterUID string, ttl time.Duration) (bool, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	if entry, exists := s.idempotencyKeys[key]; exists && now.Before(entry.expiry) {
		if entry.attempt == attempt {
			// An exact retry of the store call (for example after the caller
			// loses the first reply) still owns this reservation. Do not turn
			// the first unique HTTP request into a duplicate merely because the
			// backend response was ambiguous.
			return true, entry.attempt, nil
		}
		return false, entry.attempt, nil
	} else if exists {
		s.deleteIdempotencyKeyLocked(key, entry)
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if attempt == "" {
		attempt = "1"
	}
	if !s.canAddIdempotencyLocked(sessionID, requesterUID) {
		return false, "", ErrStateCapacityExceeded
	}
	entry := idempotencyEntry{expiry: now.Add(ttl), attempt: attempt, sessionID: sessionID, requesterUID: requesterUID}
	s.idempotencyKeys[key] = entry
	s.incrementIdempotencyScopeLocked(entry)
	return true, attempt, nil
}

func (s *InMemoryStateStore) ReleaseIdempotencyKey(_ context.Context, key, expectedAttempt string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.idempotencyKeys[key]
	if !ok || entry.attempt != expectedAttempt {
		return false, nil
	}
	s.deleteIdempotencyKeyLocked(key, entry)
	return true, nil
}

func (s *InMemoryStateStore) SweepExpiredIdempotencyKeys(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	for id, expiry := range s.routeDeleteBarriers {
		if !now.Before(expiry) {
			delete(s.routeDeleteBarriers, id)
		}
	}
	for k, entry := range s.idempotencyKeys {
		if !now.Before(entry.expiry) {
			s.deleteIdempotencyKeyLocked(k, entry)
		}
	}
	for k, expiry := range s.poisonedSeqs {
		if !now.Before(expiry) {
			delete(s.poisonedSeqs, k)
			if sessionID, _, ok := strings.Cut(k, "\x00"); ok {
				s.decrementPoisonedSeqScopeLocked(sessionID)
			}
		}
	}
	return nil
}

func (s *InMemoryStateStore) PoisonIdempotencyKey(_ context.Context, key, expectedAttempt string, ttl time.Duration) (bool, error) {
	return s.poisonIdempotencyKey(key, expectedAttempt, "", "", ttl)
}

func (s *InMemoryStateStore) PoisonIdempotencyKeyScoped(_ context.Context, key, expectedAttempt, sessionID, requesterUID string, ttl time.Duration) (bool, error) {
	return s.poisonIdempotencyKey(key, expectedAttempt, sessionID, requesterUID, ttl)
}

func (s *InMemoryStateStore) poisonIdempotencyKey(key, expectedAttempt, sessionID, requesterUID string, ttl time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.poisonIdempotencyKeyLocked(key, expectedAttempt, sessionID, requesterUID, ttl)
}

// poisonIdempotencyKeyLocked extends key to ttl, keeping the attempt nonce
// of the reservation that holds it. Caller holds s.mu.
func (s *InMemoryStateStore) poisonIdempotencyKeyLocked(key, expectedAttempt, sessionID, requesterUID string, ttl time.Duration) (bool, error) {
	if key == "" {
		return false, nil
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	entry, exists := s.idempotencyKeys[key]
	if exists && entry.attempt != expectedAttempt {
		return false, nil
	}
	if !exists {
		if !s.canAddIdempotencyLocked(sessionID, requesterUID) {
			return false, ErrStateCapacityExceeded
		}
		entry.sessionID = sessionID
		entry.requesterUID = requesterUID
		s.incrementIdempotencyScopeLocked(entry)
	}
	entry.attempt = expectedAttempt
	entry.expiry = time.Now().UTC().Add(ttl)
	s.idempotencyKeys[key] = entry
	return true, nil
}

func (s *InMemoryStateStore) canAddIdempotencyLocked(sessionID, requesterUID string) bool {
	if len(s.idempotencyKeys) >= s.maxIdempotencyGlobal {
		return false
	}
	if sessionID != "" && s.idempotencyBySession[sessionID] >= s.maxIdempotencyPerSession {
		return false
	}
	if requesterUID != "" && s.idempotencyByRequester[requesterUID] >= s.maxIdempotencyPerRequester {
		return false
	}
	return true
}

func (s *InMemoryStateStore) incrementIdempotencyScopeLocked(entry idempotencyEntry) {
	if entry.sessionID != "" {
		s.idempotencyBySession[entry.sessionID]++
	}
	if entry.requesterUID != "" {
		s.idempotencyByRequester[entry.requesterUID]++
	}
}

func (s *InMemoryStateStore) deleteIdempotencyKeyLocked(key string, entry idempotencyEntry) {
	delete(s.idempotencyKeys, key)
	if entry.sessionID != "" {
		if s.idempotencyBySession[entry.sessionID] <= 1 {
			delete(s.idempotencyBySession, entry.sessionID)
		} else {
			s.idempotencyBySession[entry.sessionID]--
		}
	}
	if entry.requesterUID != "" {
		if s.idempotencyByRequester[entry.requesterUID] <= 1 {
			delete(s.idempotencyByRequester, entry.requesterUID)
		} else {
			s.idempotencyByRequester[entry.requesterUID]--
		}
	}
}

func poisonSeqMapKey(sessionID string, seq int) string {
	return sessionID + "\x00" + strconv.Itoa(seq)
}

func (s *InMemoryStateStore) PoisonSeq(_ context.Context, sessionID string, seq int, ttl time.Duration) error {
	if sessionID == "" || seq <= 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.poisonSeqLocked(sessionID, seq, ttl)
}

// poisonSeqLocked writes the key-based (session, seq) marker. Caller holds s.mu.
func (s *InMemoryStateStore) poisonSeqLocked(sessionID string, seq int, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	key := poisonSeqMapKey(sessionID, seq)
	if _, exists := s.poisonedSeqs[key]; !exists {
		if len(s.poisonedSeqs) >= s.maxPoisonedSeqGlobal || s.poisonedSeqBySession[sessionID] >= maxPoisonedSeqsPerSession {
			return ErrStateCapacityExceeded
		}
		s.poisonedSeqBySession[sessionID]++
	}
	s.poisonedSeqs[key] = time.Now().UTC().Add(ttl)
	return nil
}

func (s *InMemoryStateStore) decrementPoisonedSeqScopeLocked(sessionID string) {
	if s.poisonedSeqBySession[sessionID] <= 1 {
		delete(s.poisonedSeqBySession, sessionID)
	} else {
		s.poisonedSeqBySession[sessionID]--
	}
}

// PoisonSeqAndRollback applies every poison write and the seq rollback under
// one critical section (review hardening round 5, P1 #5 + #6): there is no
// interleaving in which the seq is rolled back without the guard retained.
func (s *InMemoryStateStore) PoisonSeqAndRollback(_ context.Context, sessionID string, seq, previousSeq int, idempotencyKey, expectedAttempt string, ttl time.Duration) (bool, error) {
	if sessionID == "" || seq <= 0 {
		return false, nil
	}
	if previousSeq < 0 {
		previousSeq = 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if idempotencyKey != "" {
		if holder, exists := s.idempotencyKeys[idempotencyKey]; exists && holder.attempt != expectedAttempt {
			return false, ErrIdempotencyAttemptMismatch
		}
	}
	poisonKey := poisonSeqMapKey(sessionID, seq)
	if _, exists := s.poisonedSeqs[poisonKey]; !exists &&
		(len(s.poisonedSeqs) >= s.maxPoisonedSeqGlobal || s.poisonedSeqBySession[sessionID] >= maxPoisonedSeqsPerSession) {
		return false, ErrStateCapacityExceeded
	}
	if idempotencyKey != "" {
		if _, exists := s.idempotencyKeys[idempotencyKey]; !exists && !s.canAddIdempotencyLocked(sessionID, "") {
			return false, ErrStateCapacityExceeded
		}
	}
	// Poison first (both markers), then the record, then the rollback — all
	// inside the same lock, so partial application is impossible.
	if err := s.poisonSeqLocked(sessionID, seq, ttl); err != nil {
		return false, err
	}
	if _, err := s.poisonIdempotencyKeyLocked(idempotencyKey, expectedAttempt, sessionID, "", ttl); err != nil {
		return false, err
	}
	current, ok := s.sessions[sessionID]
	if !ok || current == nil {
		return false, nil
	}
	working := cloneSessionState(current)
	if _, capped := working.addPoisonedSeq(seq); capped {
		slog.Warn("poisoned seq set capped; oldest guard evicted", "session", sessionID, "cap", maxPoisonedSeqsPerSession)
	}
	rolledBack := false
	if working.SeqClientToAgent == seq {
		working.SeqClientToAgent = previousSeq
		rolledBack = true
	}
	baseVersion := current.Version
	if baseVersion <= 0 {
		baseVersion = 1
	}
	working.Version = baseVersion + 1
	s.sessions[sessionID] = working
	return rolledBack, nil
}

func (s *InMemoryStateStore) IsSeqPoisoned(_ context.Context, sessionID string, seq int) (bool, error) {
	if sessionID == "" || seq <= 0 {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	expiry, ok := s.poisonedSeqs[poisonSeqMapKey(sessionID, seq)]
	if !ok {
		return false, nil
	}
	if time.Now().UTC().After(expiry) {
		delete(s.poisonedSeqs, poisonSeqMapKey(sessionID, seq))
		s.decrementPoisonedSeqScopeLocked(sessionID)
		return false, nil
	}
	return true, nil
}

func (s *InMemoryStateStore) acquireAgentFenceToken(ctx context.Context, deviceID string) (*inMemoryAgentFenceLease, error) {
	return s.acquireAgentFenceTokenWithIntent(ctx, deviceID, "")
}

// acquireAgentFenceTokenWithIntent mirrors the Redis grant rule: once a
// reconnect has installed a supersession intent, a holder that already owns
// the short fence may drain, but no queued ordinary operation from the old
// generation may become the next holder. Only the Claim carrying the exact
// intent token can acquire after that drain.
func (s *InMemoryStateStore) acquireAgentFenceTokenWithIntent(ctx context.Context, deviceID, intentToken string) (*inMemoryAgentFenceLease, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.agentFenceMu.Lock()
	entry := s.agentFences[deviceID]
	if entry == nil {
		entry = &agentFenceEntry{token: make(chan struct{}, 1)}
		entry.token <- struct{}{}
		s.agentFences[deviceID] = entry
	}
	entry.refs++
	if intent := s.agentClaimIntents[deviceID]; intent != nil && intent.token != intentToken {
		entry.refs--
		if entry.refs == 0 {
			delete(s.agentFences, deviceID)
		}
		s.agentFenceMu.Unlock()
		return nil, ErrAgentOwnershipLost
	}
	s.agentFenceMu.Unlock()

	releaseRef := func() {
		s.agentFenceMu.Lock()
		if current := s.agentFences[deviceID]; current == entry {
			entry.refs--
			if entry.refs == 0 {
				delete(s.agentFences, deviceID)
			}
		}
		s.agentFenceMu.Unlock()
	}
	select {
	case <-ctx.Done():
		releaseRef()
		return nil, ctx.Err()
	case <-entry.token:
	}
	s.agentFenceMu.Lock()
	// The ordinary waiter may have queued before the reconnect installed its
	// intent. Recheck after receiving the channel token so that waiter cannot
	// steal the first post-drain grant and starve the Claim indefinitely.
	if intent := s.agentClaimIntents[deviceID]; intent != nil && intent.token != intentToken {
		entry.token <- struct{}{}
		entry.refs--
		if entry.refs == 0 {
			delete(s.agentFences, deviceID)
		}
		s.agentFenceMu.Unlock()
		return nil, ErrAgentOwnershipLost
	}
	s.agentFenceID++
	holderToken := fmt.Sprintf("mem-fence:%d", s.agentFenceID)
	entry.holderToken = holderToken
	s.agentFenceMu.Unlock()
	return &inMemoryAgentFenceLease{
		lost:     make(chan struct{}),
		token:    holderToken,
		store:    s,
		deviceID: deviceID,
		entry:    entry,
	}, nil
}

func (s *InMemoryStateStore) acquireAgentClaimIntent(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	expectedOwnerUID = strings.TrimSpace(expectedOwnerUID)
	for {
		s.mu.RLock()
		device, found := s.devices[deviceID]
		if !found || expectedOwnerUID == "" || strings.TrimSpace(device.OwnerUID) != expectedOwnerUID {
			s.mu.RUnlock()
			return "", fmt.Errorf("device_owner_mismatch")
		}
		s.agentFenceMu.Lock()
		current := s.agentClaimIntents[deviceID]
		if current == nil {
			s.agentFenceID++
			token := fmt.Sprintf("mem-intent:%d", s.agentFenceID)
			s.agentClaimIntents[deviceID] = &inMemoryAgentClaimIntent{
				token: token, ownerUID: expectedOwnerUID, nodeID: nodeID, connID: connID,
				released: make(chan struct{}),
			}
			s.agentFenceMu.Unlock()
			s.mu.RUnlock()
			return token, nil
		}
		wait := current.released
		s.agentFenceMu.Unlock()
		s.mu.RUnlock()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-wait:
		}
	}
}

func (s *InMemoryStateStore) releaseAgentClaimIntent(deviceID, token string) {
	s.agentFenceMu.Lock()
	if current := s.agentClaimIntents[deviceID]; current != nil && current.token == token {
		delete(s.agentClaimIntents, deviceID)
		close(current.released)
	}
	s.agentFenceMu.Unlock()
}

func (s *InMemoryStateStore) ClaimAgentOwnership(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID string, _ time.Duration) (string, string, error) {
	return s.claimAgentOwnership(ctx, deviceID, expectedOwnerUID, nodeID, connID, nil)
}

// claimAgentOwnership contains the in-memory claim and final-release contract.
// beforeRelease is a focused test seam for account/generation changes in the
// otherwise tiny interval between the atomic mutation and final validation.
func (s *InMemoryStateStore) claimAgentOwnership(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID string, beforeRelease func()) (string, string, error) {
	intentToken, err := s.acquireAgentClaimIntent(ctx, deviceID, expectedOwnerUID, nodeID, connID)
	if err != nil {
		return "", "", err
	}
	defer s.releaseAgentClaimIntent(deviceID, intentToken)
	lease, err := s.acquireAgentFenceTokenWithIntent(ctx, deviceID, intentToken)
	if err != nil {
		return "", "", err
	}
	s.mu.Lock()
	device, found := s.devices[deviceID]
	if !found || strings.TrimSpace(device.OwnerUID) != strings.TrimSpace(expectedOwnerUID) || strings.TrimSpace(expectedOwnerUID) == "" {
		s.mu.Unlock()
		held, releaseErr := lease.Release()
		if releaseErr != nil || !held {
			if releaseErr == nil {
				releaseErr = ErrAgentOwnershipFenceLost
			}
			return "", "", errors.Join(fmt.Errorf("device_owner_mismatch"), fmt.Errorf("claim agent ownership final fence validation: %w", releaseErr))
		}
		return "", "", fmt.Errorf("device_owner_mismatch")
	}
	prev := s.agentOwners[deviceID]
	if prev.NodeID != nodeID || prev.ConnID != connID {
		device.Connected = false
		device.ConnectedNodeID = ""
		device.ConnectedConnID = ""
		device.ConnectedAt = 0
		device.PresenceExpiresAt = 0
		s.devices[deviceID] = device
	}
	s.agentOwners[deviceID] = agentOwnerRecord{NodeID: nodeID, ConnID: connID}
	lease.bound = true
	lease.expectedUID = strings.TrimSpace(expectedOwnerUID)
	lease.nodeID = nodeID
	lease.connID = connID
	s.mu.Unlock()
	if beforeRelease != nil {
		beforeRelease()
	}
	held, releaseErr := lease.Release()
	if releaseErr == nil && !held {
		releaseErr = ErrAgentOwnershipFenceLost
	}
	if releaseErr != nil {
		return "", "", fmt.Errorf("claim agent ownership final fence validation: %w", releaseErr)
	}
	return prev.NodeID, prev.ConnID, nil
}

func (s *InMemoryStateStore) AcquireAgentOwnershipFence(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID string) (AgentOwnershipFenceLease, bool, error) {
	lease, err := s.acquireAgentFenceToken(ctx, deviceID)
	if err != nil {
		return nil, false, err
	}
	s.mu.RLock()
	s.agentFenceMu.Lock()
	device, found := s.devices[deviceID]
	rec, owned := s.agentOwners[deviceID]
	entry := s.agentFences[deviceID]
	valid := entry == lease.entry && entry != nil && entry.holderToken == lease.token &&
		found && owned && strings.TrimSpace(expectedOwnerUID) != "" &&
		strings.TrimSpace(device.OwnerUID) == strings.TrimSpace(expectedOwnerUID) &&
		rec.NodeID == nodeID && rec.ConnID == connID
	if valid {
		lease.bound = true
		lease.expectedUID = strings.TrimSpace(expectedOwnerUID)
		lease.nodeID = nodeID
		lease.connID = connID
	}
	s.agentFenceMu.Unlock()
	s.mu.RUnlock()
	if !valid {
		_, releaseErr := lease.Release()
		if releaseErr != nil {
			return nil, false, releaseErr
		}
		return nil, false, nil
	}
	return lease, true, nil
}

func (s *InMemoryStateStore) GetAgentOwner(_ context.Context, deviceID string) (string, string, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.agentOwners[deviceID]
	if !ok {
		return "", "", false, nil
	}
	return rec.NodeID, rec.ConnID, true, nil
}

func (s *InMemoryStateStore) CheckAgentOwnership(_ context.Context, deviceID, expectedOwnerUID, nodeID, connID string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	device, found := s.devices[deviceID]
	if !found || strings.TrimSpace(expectedOwnerUID) == "" || strings.TrimSpace(device.OwnerUID) != strings.TrimSpace(expectedOwnerUID) {
		return false, nil
	}
	rec, ok := s.agentOwners[deviceID]
	return ok && rec.NodeID == nodeID && rec.ConnID == connID, nil
}

func (s *InMemoryStateStore) RenewAgentOwnership(_ context.Context, deviceID, nodeID, connID string, _ time.Duration) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.agentOwners[deviceID]
	if !ok || rec.NodeID != nodeID || rec.ConnID != connID {
		return false, nil
	}
	// In-memory store has no TTL; ownership remains valid. Return true.
	return true, nil
}

func (s *InMemoryStateStore) ReleaseAgentOwnership(_ context.Context, deviceID, nodeID, connID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.agentOwners[deviceID]; ok && rec.NodeID == nodeID && rec.ConnID == connID {
		delete(s.agentOwners, deviceID)
	}
	return nil
}

func (s *InMemoryStateStore) CountDevicesByOwner(_ context.Context, ownerUID string) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.devicesByOwner[ownerUID]), nil
}

// SaveDeviceWithOwnerLimit atomically creates a new device while enforcing
// the per-owner device limit under a single lock to prevent TOCTOU races.
// Returns "device_limit_exceeded" if the limit is reached, or
// "device_already_exists" if the device ID already exists.
func (s *InMemoryStateStore) SaveDeviceWithOwnerLimit(_ context.Context, dev deviceRecord, maxDevices int) error {
	dev = cloneDeviceRecord(dev)
	s.mu.Lock()
	defer s.mu.Unlock()

	// Check if device already exists
	if _, exists := s.devices[dev.DeviceID]; exists {
		return fmt.Errorf("device_already_exists")
	}

	// Check owner device count limit
	if dev.OwnerUID != "" {
		if len(s.devicesByOwner[dev.OwnerUID]) >= maxDevices {
			return fmt.Errorf("device_limit_exceeded")
		}
	}

	// Save device and update owner index atomically
	s.devices[dev.DeviceID] = dev
	if dev.OwnerUID != "" {
		if _, ok := s.devicesByOwner[dev.OwnerUID]; !ok {
			s.devicesByOwner[dev.OwnerUID] = make(map[string]struct{})
		}
		s.devicesByOwner[dev.OwnerUID][dev.DeviceID] = struct{}{}
	}
	return nil
}

// SaveIntegrationRouteWithOwnerLimit atomically creates a new integration
// route while enforcing the per-owner route limit under a single lock to
// prevent TOCTOU races. Returns "route_limit_exceeded" if the limit is
// reached, or "route_already_exists" if the route ID already exists.
func (s *InMemoryStateStore) SaveIntegrationRouteWithOwnerLimit(_ context.Context, route *integrationRoute, maxRoutes int) error {
	if route == nil || route.RouteID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// Check if route already exists
	if _, exists := s.integrationRoutes[route.RouteID]; exists {
		return fmt.Errorf("route_already_exists")
	}

	// Check owner route count limit
	if route.OwnerUID != "" {
		if len(s.integrationRouteOwnerIDs[route.OwnerUID]) >= maxRoutes {
			return fmt.Errorf("route_limit_exceeded")
		}
	}

	// Save route and update owner index atomically
	stored := cloneIntegrationRoute(route)
	if stored.Version <= 0 {
		stored.Version = 1
	}
	s.integrationRoutes[stored.RouteID] = stored
	if stored.OwnerUID != "" {
		if _, ok := s.integrationRouteOwnerIDs[stored.OwnerUID]; !ok {
			s.integrationRouteOwnerIDs[stored.OwnerUID] = make(map[string]struct{})
		}
		s.integrationRouteOwnerIDs[stored.OwnerUID][stored.RouteID] = struct{}{}
	}
	return nil
}

func (s *InMemoryStateStore) CountDevices(_ context.Context) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.devices), nil
}

func (s *InMemoryStateStore) CountShareGrants(_ context.Context) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.grants), nil
}

func (s *InMemoryStateStore) CountSessions(_ context.Context) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions), nil
}

func (s *InMemoryStateStore) CountIntegrationRoutes(_ context.Context) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.integrationRoutes), nil
}

func (s *InMemoryStateStore) CountSessionEventBacklogs(_ context.Context) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.events), nil
}

// checkCancelledIsTerminal rejects a mutation that would move a session out
// of the `cancelled` status. Shared by every StateStore implementation.
func checkCancelledIsTerminal(current, working *sessionState) error {
	if current == nil || working == nil {
		return nil
	}
	if current.Status == sessionStatusCancelled && working.Status != sessionStatusCancelled {
		return ErrSessionCancelled
	}
	return nil
}

// sessionStatusMayBeLive uses an explicit terminal denylist. Unknown or newly
// introduced statuses remain live fail-closed until deliberately classified;
// otherwise an older gateway could undercount or reap a newer live state.
func sessionStatusMayBeLive(status string) bool {
	switch status {
	case sessionStatusCancelled, "agent_error", "handshake_failed":
		return false
	default:
		return true
	}
}

func sessionConsumesRequesterSlot(sess *sessionState) bool {
	return sess != nil && strings.TrimSpace(sess.DeviceID) != "" &&
		strings.TrimSpace(sess.RequesterUID) != "" && sessionStatusMayBeLive(sess.Status)
}

// clampSessionLifecycleTimestamps prevents a gateway whose wall clock trails
// another node from moving persisted activity or cancellation milestones
// backward and triggering premature cleanup.
func clampSessionLifecycleTimestamps(current, next *sessionState) {
	if current == nil || next == nil {
		return
	}
	if next.UpdatedAt < current.UpdatedAt {
		next.UpdatedAt = current.UpdatedAt
	}
	if next.CancelledAt < current.CancelledAt {
		next.CancelledAt = current.CancelledAt
	}
	if next.CancelConfirmedAt < current.CancelConfirmedAt {
		next.CancelConfirmedAt = current.CancelConfirmedAt
	}
	if next.Status == sessionStatusCancelled && next.CancelledAt < current.UpdatedAt {
		next.CancelledAt = current.UpdatedAt
	}
	if next.UpdatedAt < next.CancelledAt {
		next.UpdatedAt = next.CancelledAt
	}
	if next.CancelConfirmedAt > 0 && next.CancelConfirmedAt < next.CancelledAt {
		next.CancelConfirmedAt = next.CancelledAt
	}
	if next.UpdatedAt < next.CancelConfirmedAt {
		next.UpdatedAt = next.CancelConfirmedAt
	}
}

func (s *InMemoryStateStore) validateSessionTransitionCapacityLocked(current, next *sessionState) error {
	if next == nil || strings.TrimSpace(next.DeviceID) == "" {
		return nil
	}
	currentSameDevice := current != nil && current.DeviceID == next.DeviceID
	if !currentSameDevice {
		retained := 0
		for _, existing := range s.sessions {
			if existing != nil && existing.DeviceID == next.DeviceID && existing.SessionID != next.SessionID {
				retained++
			}
		}
		if retained >= maxRetainedSessionsPerDevice {
			return ErrDeviceRetainedSessionLimitExceeded
		}
	}

	requesterChanged := current == nil || current.DeviceID != next.DeviceID || current.RequesterUID != next.RequesterUID
	if requesterChanged && strings.TrimSpace(next.RequesterUID) != "" {
		retained := 0
		for _, existing := range s.sessions {
			if existing != nil && existing.SessionID != next.SessionID && existing.DeviceID == next.DeviceID && existing.RequesterUID == next.RequesterUID {
				retained++
			}
		}
		if retained >= maxRetainedSessionsPerRequesterDevice {
			return ErrRequesterRetainedSessionLimitExceeded
		}
	}

	becameActive := sessionConsumesRequesterSlot(next) &&
		(current == nil || !sessionConsumesRequesterSlot(current) || current.DeviceID != next.DeviceID || current.RequesterUID != next.RequesterUID)
	if becameActive {
		active := 0
		for _, existing := range s.sessions {
			if existing != nil && existing.SessionID != next.SessionID && existing.DeviceID == next.DeviceID &&
				existing.RequesterUID == next.RequesterUID && sessionConsumesRequesterSlot(existing) {
				active++
			}
		}
		if active >= maxActiveSessionsPerRequesterDevice {
			return ErrSessionLimitExceeded
		}
	}
	return nil
}

func cloneSessionState(sess *sessionState) *sessionState {
	if sess == nil {
		return nil
	}
	return &sessionState{
		SessionID:                strings.Clone(sess.SessionID),
		HandshakeID:              strings.Clone(sess.HandshakeID),
		DeviceID:                 strings.Clone(sess.DeviceID),
		OwnerUID:                 strings.Clone(sess.OwnerUID),
		ConversationID:           strings.Clone(sess.ConversationID),
		ClientInstanceID:         strings.Clone(sess.ClientInstanceID),
		SupersededBySessionID:    strings.Clone(sess.SupersededBySessionID),
		SupersededSessionIDs:     append([]string(nil), sess.SupersededSessionIDs...),
		AdmissionAttemptID:       strings.Clone(sess.AdmissionAttemptID),
		Version:                  sess.Version,
		CreatedAt:                sess.CreatedAt,
		ProtocolVersion:          sess.ProtocolVersion,
		CryptoSuite:              strings.Clone(sess.CryptoSuite),
		AgentKEMCiphertext:       strings.Clone(sess.AgentKEMCiphertext),
		AgentPQIdentitySignature: strings.Clone(sess.AgentPQIdentitySignature),
		ClientEphemeralPublicKey: strings.Clone(sess.ClientEphemeralPublicKey),
		ClientSessionNonce:       strings.Clone(sess.ClientSessionNonce),
		AgentEphemeralPublicKey:  strings.Clone(sess.AgentEphemeralPublicKey),
		AgentIdentitySignature:   strings.Clone(sess.AgentIdentitySignature),
		TranscriptHash:           strings.Clone(sess.TranscriptHash),
		LastError:                strings.Clone(sess.LastError),
		SeqClientToAgent:         sess.SeqClientToAgent,
		SeqAgentToClient:         sess.SeqAgentToClient,
		LastAgentEventSeq:        sess.LastAgentEventSeq,
		LastAgentEventID:         strings.Clone(sess.LastAgentEventID),
		HandshakeAckEventID:      strings.Clone(sess.HandshakeAckEventID),
		RequesterUID:             strings.Clone(sess.RequesterUID),
		RequesterEmail:           strings.Clone(sess.RequesterEmail),
		RequesterDisplayName:     strings.Clone(sess.RequesterDisplayName),
		Status:                   strings.Clone(sess.Status),
		UpdatedAt:                sess.UpdatedAt,
		CancelledAt:              sess.CancelledAt,
		CancelConfirmedAt:        sess.CancelConfirmedAt,
		CancelEventID:            strings.Clone(sess.CancelEventID),
		PoisonedSeqs:             clonePoisonedSeqs(sess.PoisonedSeqs),
	}
}

func cloneDeviceRecord(dev deviceRecord) deviceRecord {
	dev.DeviceID = strings.Clone(dev.DeviceID)
	dev.DisplayName = strings.Clone(dev.DisplayName)
	dev.OwnerUID = strings.Clone(dev.OwnerUID)
	dev.OwnerEmail = strings.Clone(dev.OwnerEmail)
	dev.IdentityKey = strings.Clone(dev.IdentityKey)
	dev.PQIdentityAlgorithm = strings.Clone(dev.PQIdentityAlgorithm)
	dev.PQIdentityKey = strings.Clone(dev.PQIdentityKey)
	dev.ConnectedNodeID = strings.Clone(dev.ConnectedNodeID)
	dev.ConnectedConnID = strings.Clone(dev.ConnectedConnID)
	return dev
}

// clonePoisonedSeqs copies a poison set (nil stays nil so omitempty holds).
func clonePoisonedSeqs(in []int) []int {
	if len(in) == 0 {
		return nil
	}
	return append([]int(nil), in...)
}

func cloneShareGrant(grant *shareGrant) *shareGrant {
	if grant == nil {
		return nil
	}
	cloned := *grant
	cloned.GrantID = strings.Clone(grant.GrantID)
	cloned.DeviceID = strings.Clone(grant.DeviceID)
	cloned.OwnerUID = strings.Clone(grant.OwnerUID)
	cloned.OwnerEmail = strings.Clone(grant.OwnerEmail)
	cloned.GranteeUID = strings.Clone(grant.GranteeUID)
	cloned.GranteeEmail = strings.Clone(grant.GranteeEmail)
	cloned.GranteeDeviceID = strings.Clone(grant.GranteeDeviceID)
	cloned.Role = strings.Clone(grant.Role)
	cloned.Status = strings.Clone(grant.Status)
	cloned.InviteTokenHash = strings.Clone(grant.InviteTokenHash)
	cloned.RevokedByUID = strings.Clone(grant.RevokedByUID)
	return &cloned
}

func validShareGrantCJSONInteger(value int64) bool {
	return value >= 0 && value <= maxShareGrantCJSONInteger
}

func validateShareGrantPersistedIntegers(grant *shareGrant) error {
	if grant == nil {
		return ErrInviteGrantInvalid
	}
	fields := []struct {
		name  string
		value int64
	}{
		{"inviteTokenExpiresAt", grant.InviteTokenExpiresAt},
		{"grantExpiresAt", grant.GrantExpiresAt},
		{"acceptedAt", grant.AcceptedAt},
		{"revokedAt", grant.RevokedAt},
		{"createdAt", grant.CreatedAt},
		{"updatedAt", grant.UpdatedAt},
	}
	for _, field := range fields {
		if !validShareGrantCJSONInteger(field.value) {
			return fmt.Errorf("%w: %s is outside the supported range", ErrInviteGrantInvalid, field.name)
		}
	}
	return nil
}

func cloneIntegrationRoute(route *integrationRoute) *integrationRoute {
	if route == nil {
		return nil
	}
	cloned := *route
	cloned.RouteID = strings.Clone(route.RouteID)
	cloned.OwnerUID = strings.Clone(route.OwnerUID)
	cloned.DeviceID = strings.Clone(route.DeviceID)
	cloned.InterfaceID = strings.Clone(route.InterfaceID)
	cloned.InterfaceType = strings.Clone(route.InterfaceType)
	cloned.TokenAuthMode = strings.Clone(route.TokenAuthMode)
	cloned.Status = strings.Clone(route.Status)
	cloned.TokenExpiresAt = strings.Clone(route.TokenExpiresAt)
	cloned.TokenLastUsedAt = strings.Clone(route.TokenLastUsedAt)
	cloned.CreatedAt = strings.Clone(route.CreatedAt)
	cloned.UpdatedAt = strings.Clone(route.UpdatedAt)
	cloned.TokenCurrentHash = strings.Clone(route.TokenCurrentHash)
	cloned.TokenPreviousHash = strings.Clone(route.TokenPreviousHash)
	cloned.TokenPreviousExpiresAt = strings.Clone(route.TokenPreviousExpiresAt)
	return &cloned
}

func (s *InMemoryStateStore) putShareGrantInDeviceIndexLocked(deviceID string, grant *shareGrant) {
	if deviceID == "" || grant == nil || grant.GrantID == "" {
		return
	}
	grants := s.grantsByDevice[deviceID]
	filtered := grants[:0]
	for _, existing := range grants {
		if existing == nil || existing.GrantID == grant.GrantID {
			continue
		}
		filtered = append(filtered, existing)
	}
	filtered = append(filtered, grant)
	s.grantsByDevice[deviceID] = filtered
}

func (s *InMemoryStateStore) removeSessionFromDeviceIndexLocked(deviceID, sessionID string) {
	if deviceID == "" || sessionID == "" {
		return
	}
	if ids, ok := s.sessionsByDevice[deviceID]; ok {
		delete(ids, sessionID)
		if len(ids) == 0 {
			delete(s.sessionsByDevice, deviceID)
		}
	}
}

func (s *InMemoryStateStore) ListStaleSessions(_ context.Context, updatedBefore int64) ([]*sessionState, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*sessionState
	for _, sess := range s.sessions {
		if sess == nil {
			continue
		}
		if sess.UpdatedAt <= updatedBefore {
			out = append(out, cloneSessionState(sess))
		}
	}
	return out, nil
}

func (s *InMemoryStateStore) removeShareGrantFromDeviceIndexLocked(deviceID, grantID string) {
	if deviceID == "" || grantID == "" {
		return
	}
	grants := s.grantsByDevice[deviceID]
	if len(grants) == 0 {
		return
	}
	filtered := grants[:0]
	for _, grant := range grants {
		if grant == nil || grant.GrantID == grantID {
			continue
		}
		filtered = append(filtered, grant)
	}
	if len(filtered) == 0 {
		delete(s.grantsByDevice, deviceID)
		return
	}
	s.grantsByDevice[deviceID] = filtered
}
