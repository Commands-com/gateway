package gateway

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
)

const (
	defaultInviteTTLSeconds int64 = 7 * 24 * 60 * 60
	maxInviteTTLSeconds     int64 = 90 * 24 * 60 * 60
	// Redis's embedded cjson encoder uses %.14g for numbers. Share grants are
	// decoded and re-encoded atomically during invite acceptance, so every
	// persisted integer must stay within 14 decimal digits to round-trip
	// exactly. This is also far below the IEEE-754 exact-integer ceiling.
	maxShareGrantCJSONInteger int64 = 99_999_999_999_999
	// Agent frames are capped at maxAgentFrameBytes and Redis/in-memory event
	// logs retain up to this many entries. Together they impose a hard
	// per-session payload ceiling (32 MiB) instead of the former ~4 GiB
	// count-only worst case.
	maxEventBacklog              = 64
	maxAgentFrameBytes           = 512 * 1024
	maxRetainedAgentEventBytes   = maxEventBacklog * maxAgentFrameBytes
	maxRetainedSessionsPerDevice = 1000
	// Keep one requester from exhausting the shared retained-record budget by
	// rapidly creating and cancelling sessions. This is deliberately larger
	// than the live cap so ordinary reconnect/new-conversation churn has room
	// to drain through the normal cancellation grace period.
	maxRetainedSessionsPerRequesterDevice = 100
	maxInflightRequests                   = 1000
	maxSSESubscribersPerSession           = 8
	maxSSESubscribersPerUID               = 64
	maxSSESubscribersGlobal               = 4096
	agentInboundFramesPerDevice           = 100
	agentInboundFramesPerOwner            = 1000
	agentInboundFramesGlobal              = 10_000
	agentInboundBytesPerDevice            = 8 * 1024 * 1024
	agentInboundBytesPerOwner             = 64 * 1024 * 1024
	agentInboundBytesGlobal               = 512 * 1024 * 1024
	maxRelayInflightPerDevice             = 16
	maxRelayInflightPerOwner              = 64
	maxRelayInflightGlobal                = 512
	maxRelayBytesPerDevice                = 32 * 1024 * 1024
	maxRelayBytesPerOwner                 = 128 * 1024 * 1024
	maxRelayBytesGlobal                   = 512 * 1024 * 1024
	maxAgentRelayPayloadBytes             = 2*1024*1024 + 16*1024
	maxAgentRelayBusEnvelopeBytes         = 3 * 1024 * 1024
	agentRelayQueueDepth                  = 4
	sessionSweepInterval                  = 5 * time.Minute
	sessionMaxIdleAge                     = 24 * time.Hour
	sessionReconcileAttemptBudget         = 30 * time.Second
	// A heartbeat may legitimately wait behind one maximum-duration fenced
	// operation. Keep the durable owner/presence lifetime comfortably above
	// renewal interval + that hold + one store round trip, or a healthy socket
	// can expire while sendMu is doing bounded work.
	presenceTTL             = 2 * time.Minute
	presenceRenewInterval   = 20 * time.Second
	presenceStoreTimeout    = 2 * time.Second
	deviceBusPublishTimeout = 250 * time.Millisecond
)

type Handler struct {
	cfg *config.Config

	// Protects handler-local volatile state (agents, tunnels, inflight, subs).
	mu                   *sync.RWMutex
	store                StateStore
	bus                  MessageBus
	nodeID               string
	usage                *usageService
	subs                 map[string]map[*sseSubscriber]struct{}
	subscriberCountByUID map[string]int
	subscriberCountTotal int
	sessionBusSubs       map[string]*sessionBusSub

	durable      *durableStore
	hydrationErr error

	agents                map[string]*agentConn
	agentConnCountByOwner map[string]int
	// completedAgentRelays makes RelayID an exact receiver-side delivery key.
	// A Redis publish whose reply was lost, a duplicate bus frame, or an ACK
	// retry can replay the recorded outcome but can never write the payload to
	// the device twice.
	completedAgentRelays map[string]*agentRelayDeliveryOutcome
	agentConnectMu       sync.Mutex
	agentConnectLocks    map[string]*agentConnectLock
	agentSetupByOwner    map[string]int
	agentSetupByDevice   map[string]int

	// agentLifecycleMu is the admission boundary for every handler-owned
	// agent/tunnel goroutine and ownership-fence operation. Close sets agentClosing
	// while holding this mutex before it waits, so no WaitGroup Add can race
	// the shutdown Wait. The live-socket sets also include upgraded sockets that
	// are still in setup and have not yet been published in their connection map.
	agentLifecycleMu     sync.Mutex
	agentClosing         bool
	agentShutdownOnce    sync.Once
	agentCloseOnce       sync.Once
	agentWorkWG          sync.WaitGroup
	agentLifecycleCtx    context.Context
	agentLifecycleCancel context.CancelFunc
	agentLiveSockets     map[*socketLifecycle]struct{}
	tunnelLiveSockets    map[*socketLifecycle]struct{}
	sseLiveConns         map[net.Conn]struct{}

	tunnelConns            map[string]*tunnelConn
	tunnelConnCountByOwner map[string]int
	tunnelConnectMu        sync.Mutex
	tunnelConnectLocks     map[string]*tunnelConnectLock
	inflightRequests       map[string]*inflightRequest
	// completedTunnelRequests retains bus-originated request IDs through their
	// deadline after a response or ambiguous socket write. Redis PUBLISH reply
	// loss and partial in-memory fan-out can otherwise replay a fast request
	// after inflightRequests has already been removed.
	completedTunnelRequests map[string]time.Time

	transportTokenIssuer *TransportTokenIssuer
	transportTokenTTL    time.Duration

	agentWriteFn         func(*agentConn, map[string]any) error
	agentSetupWriteFn    func(*agentConn, map[string]any) error
	tunnelWriteFn        func(context.Context, *tunnelConn, map[string]any) error
	routeGenerationMu    sync.Mutex
	routeGenerationGates map[string]*routeGenerationGate
	// Tunnel timing/write overrides keep the production defaults explicit while
	// allowing shutdown and slow-store behavior to be exercised without long
	// sleeps in focused tests.
	tunnelPingEvery       time.Duration
	tunnelPingControlFn   func(*tunnelConn) error
	tunnelLeaseRenewEvery time.Duration

	// frameRate holds node-local per-(session, class) one-second windows
	// for the frame limiters (Spec 57 follow-up 2). With rateLimitRedis set
	// the authoritative window lives in Redis and this map is only the
	// degraded fallback. Bounded (LRU) and guarded by its own mutex.
	frameRate        *localFrameLimiter
	rateLimitRedis   *redis.Client
	agentInboundRate *agentInboundLimiter

	// relayGates serialises the seq-admission + relay of encrypted
	// client→device frames per session on this node (review hardening
	// round 3; see tryAcquireSessionRelayGate). Guarded by mu.
	relayGates         map[string]*sessionRelayGate
	relayCountByDevice map[string]int
	relayCountByOwner  map[string]int
	relayBytesByDevice map[string]int64
	relayBytesByOwner  map[string]int64
	relayBytesTotal    int64

	// cancel deadlines are coalesced in one bounded heap serviced by one
	// goroutine. This avoids allocating a timer/goroutine for every cancelled
	// session while preserving the confirmation/grace lifecycle.
	cancelScheduleMu        sync.Mutex
	cancelScheduleWake      chan struct{}
	cancelScheduleBySession map[string]*cancelDeadline
	cancelScheduleHeap      cancelDeadlineHeap

	// Supersession recovery is durable in the session records, so this
	// process-local queue only bounds and deduplicates transport delivery work.
	// A session stays in pending from enqueue through relay completion; a later
	// periodic sweep can enqueue it again after that attempt finishes.
	supersessionRecoveryMu      sync.Mutex
	supersessionRecoveryPending map[string]struct{}
	supersessionRecoveryQueue   chan string

	// deviceStateNotify is closed-and-replaced whenever an agent connects or
	// disconnects, waking any device-events SSE streams to re-check state.
	deviceStateNotify chan struct{}

	// One shared device bus subscription while any device SSE listeners
	// are present. Stream counts and the active context are guarded by mu.
	deviceStreamsByUID map[string]int
	deviceStreamCount  int
	deviceBusWake      chan struct{}
	deviceBusCtx       context.Context
	deviceBusCancel    context.CancelFunc

	// attemptNonce, when set, replaces the random per-reservation-attempt
	// nonce (review hardening round 5, P1 #4). Tests only.
	attemptNonce func() string

	done chan struct{} // closed on Shutdown to stop background goroutines
}

type deviceRecord struct {
	DeviceID            string
	DisplayName         string
	OwnerUID            string
	OwnerEmail          string
	IdentityKey         string
	PQIdentityAlgorithm string `json:",omitempty"`
	PQIdentityKey       string `json:",omitempty"`
	UpdatedAt           int64

	// Connection presence — written by SetDeviceOnline/SetDeviceOffline.
	Connected         bool
	ConnectedNodeID   string
	ConnectedConnID   string
	ConnectedAt       int64
	LastSeenAt        int64
	PresenceExpiresAt int64
}

type shareGrant struct {
	GrantID              string `json:"grantId"`
	DeviceID             string `json:"deviceId"`
	OwnerUID             string `json:"ownerUid"`
	OwnerEmail           string `json:"ownerEmail,omitempty"`
	GranteeUID           string `json:"granteeUid,omitempty"`
	GranteeEmail         string `json:"granteeEmail"`
	GranteeDeviceID      string `json:"granteeDeviceId,omitempty"`
	Role                 string `json:"role"`
	Status               string `json:"status"`
	InviteTokenHash      string `json:"inviteTokenHash"`
	InviteTokenExpiresAt int64  `json:"inviteTokenExpiresAt"`
	GrantExpiresAt       int64  `json:"grantExpiresAt"`
	AcceptedAt           int64  `json:"acceptedAt,omitempty"`
	RevokedAt            int64  `json:"revokedAt,omitempty"`
	RevokedByUID         string `json:"revokedByUid,omitempty"`
	CreatedAt            int64  `json:"createdAt"`
	UpdatedAt            int64  `json:"updatedAt"`
}

type sessionState struct {
	SessionID      string
	HandshakeID    string
	DeviceID       string
	OwnerUID       string
	ConversationID string
	// ClientInstanceID is an optional stable official-client installation id.
	// It is scoped by (DeviceID, RequesterUID). Sessions with the same scoped
	// instance coexist below the active ceiling (for multi-tab clients); only
	// cap-pressure admission atomically supersedes the minimum oldest matches.
	ClientInstanceID      string `json:",omitempty"`
	SupersededBySessionID string `json:",omitempty"`
	// SupersededSessionIDs makes an admission commit recoverable after an
	// ambiguous Redis reply; it also gives startup reconciliation enough state
	// to finish the normal cancel relay. AdmissionAttemptID is an internal exact
	// commit marker and is never accepted from a client payload.
	SupersededSessionIDs []string `json:",omitempty"`
	AdmissionAttemptID   string   `json:",omitempty"`
	Version              int64

	CreatedAt int64

	ProtocolVersion          int    `json:",omitempty"`
	CryptoSuite              string `json:",omitempty"`
	AgentKEMCiphertext       string `json:",omitempty"`
	AgentPQIdentitySignature string `json:",omitempty"`
	ClientEphemeralPublicKey string
	ClientSessionNonce       string
	AgentEphemeralPublicKey  string
	AgentIdentitySignature   string
	TranscriptHash           string
	LastError                string
	SeqClientToAgent         int
	SeqAgentToClient         int
	// LastAgentEventSeq/ID make the atomic device→client append idempotent
	// after a store reply is lost. Only the head is needed because admission
	// is strictly contiguous and the WebSocket reader is serialized.
	LastAgentEventSeq int    `json:",omitempty"`
	LastAgentEventID  string `json:",omitempty"`
	// HandshakeAckEventID is the durable idempotency/ambiguity marker for the
	// atomic handshake-state + lifecycle-event commit. A non-empty value means
	// that exact handshake ACK event was appended with the current state.
	HandshakeAckEventID string `json:",omitempty"`
	Status              string
	UpdatedAt           int64

	// Spec 57 follow-up 3: requester identity captured at client-init so the
	// device can bind a conversation to its requester at handshake time.
	// Optional for backward compatibility with records written before this
	// field existed (they decode as empty strings).
	RequesterUID         string `json:",omitempty"`
	RequesterEmail       string `json:",omitempty"`
	RequesterDisplayName string `json:",omitempty"`

	// Spec 57 review hardening round 4 (P1 #5): cancel lifecycle timestamps.
	// CancelledAt is when the gateway flipped the record to `cancelled`;
	// CancelConfirmedAt is when the device's `session.cancelled` frame was
	// durably appended. Both are Unix seconds, matching UpdatedAt.
	CancelledAt       int64 `json:",omitempty"`
	CancelConfirmedAt int64 `json:",omitempty"`
	// CancelEventID makes the terminal append/stamp operation idempotent. A
	// retry after a lost Redis reply returns this event instead of appending a
	// second session.cancelled frame.
	CancelEventID string `json:",omitempty"`

	// PoisonedSeqs (review hardening round 5, P1 #6) is the AUTHORITATIVE set
	// of client→agent seqs whose usage charge may stand but whose relay did
	// not complete. It lives in the session record so it lives exactly as
	// long as the session: the key-based `poisonseq~` marker is only a fast
	// path with a TTL. The record remains authoritative until the session's
	// own last activity reaches the 24-hour retention boundary. Bounded to
	// maxPoisonedSeqsPerSession, oldest first; the seq CAS refuses any seq
	// listed here. Insertion order is kept (slice, not map) so oldest-first
	// eviction is deterministic and the JSON/cjson round trip is stable.
	PoisonedSeqs []int `json:",omitempty"`
}

// maxPoisonedSeqsPerSession bounds sessionState.PoisonedSeqs. A session
// needs one entry per retained guard (a charge that may stand for an
// undelivered frame); hundreds on one session means the relay is broken,
// and the store logs when the cap evicts the oldest entry.
const maxPoisonedSeqsPerSession = 256

// hasPoisonedSeq reports whether seq is in the record's poison set.
func (s *sessionState) hasPoisonedSeq(seq int) bool {
	if s == nil || seq <= 0 {
		return false
	}
	for _, p := range s.PoisonedSeqs {
		if p == seq {
			return true
		}
	}
	return false
}

// addPoisonedSeq appends seq to the record's poison set (no-op when already
// present) and evicts the oldest entries past maxPoisonedSeqsPerSession.
// Returns whether the seq was newly added and whether the cap evicted
// anything (callers log the latter).
func (s *sessionState) addPoisonedSeq(seq int) (added bool, capped bool) {
	if s == nil || seq <= 0 || s.hasPoisonedSeq(seq) {
		return false, false
	}
	s.PoisonedSeqs = append(s.PoisonedSeqs, seq)
	if len(s.PoisonedSeqs) > maxPoisonedSeqsPerSession {
		drop := len(s.PoisonedSeqs) - maxPoisonedSeqsPerSession
		s.PoisonedSeqs = append([]int(nil), s.PoisonedSeqs[drop:]...)
		capped = true
	}
	return true, capped
}

type sessionEvent struct {
	ID   string
	Data []byte
	// attemptToken is internal store metadata used to make an ambiguous
	// plaintext lifecycle append exactly idempotent. It is never sent over the
	// client event envelope.
	attemptToken string

	// OriginNodeID is set when publishing to the MessageBus so receivers
	// can skip events that originated on their own node.  It is not
	// persisted by the store — only used in bus transit.
	OriginNodeID string
}

type putDeviceIdentityKeyRequest struct {
	PQAlgorithm     *string `json:"pq_algorithm"`
	PQPublicKey     *string `json:"pq_public_key"`
	Algorithm       string  `json:"algorithm"`
	PublicKey       string  `json:"public_key"`
	LegacyPublicKey string  `json:"identityKey"`
	SnakePublicKey  string  `json:"identity_key"`
	DisplayName     string  `json:"display_name"`
}

type createShareInviteRequest struct {
	DeviceID              string `json:"deviceId"`
	Email                 string `json:"email"`
	GrantExpiresAt        int64  `json:"grantExpiresAt"`
	InviteTokenTtlSeconds int64  `json:"inviteTokenTtlSeconds"`
}

type acceptShareInviteRequest struct {
	Token    string `json:"token"`
	DeviceID string `json:"deviceId"`
}

type HandlerOptions struct {
	Store        StateStore
	Bus          MessageBus
	NodeID       string
	RedisClient  *redis.Client
	DynamoClient *dynamodb.Client
}

// HydrationError reports a startup failure before the app admits requests.
// The caller still owns Close, including when initialization failed.
func (h *Handler) HydrationError() error { return h.hydrationErr }

func NewHandler(cfg *config.Config) *Handler {
	return NewHandlerWithOptions(cfg, HandlerOptions{})
}

func NewHandlerWithOptions(cfg *config.Config, opts HandlerOptions) *Handler {
	transportTokenTTL := cfg.TransportTokenTTL
	if transportTokenTTL <= 0 {
		transportTokenTTL = time.Hour
	}
	var transportTokenIssuer *TransportTokenIssuer
	if strings.TrimSpace(cfg.TransportTokenSecret) != "" {
		transportTokenIssuer = NewTransportTokenIssuer(cfg.TransportTokenSecret)
	}

	store := opts.Store
	if store == nil {
		store = NewInMemoryStateStore()
	}
	bus := opts.Bus
	if bus == nil {
		bus = NewInMemoryMessageBus()
	}
	nodeID := strings.TrimSpace(opts.NodeID)
	if nodeID == "" {
		nodeID = "node-local"
	}

	// Build durable store for DynamoDB write-through. Blank table names disable these features.
	durable := newDurableStore(opts.DynamoClient, cfg.GatewayShareGrantsTableName, cfg.GatewayIntegrationRoutesTableName)

	h := &Handler{
		cfg:                         cfg,
		mu:                          &sync.RWMutex{},
		store:                       store,
		bus:                         bus,
		nodeID:                      nodeID,
		durable:                     durable,
		usage:                       newUsageService(cfg, opts.RedisClient, opts.DynamoClient),
		subs:                        make(map[string]map[*sseSubscriber]struct{}),
		subscriberCountByUID:        make(map[string]int),
		sessionBusSubs:              make(map[string]*sessionBusSub),
		agents:                      make(map[string]*agentConn),
		agentConnCountByOwner:       make(map[string]int),
		completedAgentRelays:        make(map[string]*agentRelayDeliveryOutcome),
		agentConnectLocks:           make(map[string]*agentConnectLock),
		agentSetupByOwner:           make(map[string]int),
		agentSetupByDevice:          make(map[string]int),
		tunnelConns:                 make(map[string]*tunnelConn),
		tunnelConnCountByOwner:      make(map[string]int),
		tunnelConnectLocks:          make(map[string]*tunnelConnectLock),
		tunnelPingEvery:             tunnelPingInterval,
		tunnelLeaseRenewEvery:       routeLeaseRenewEvery,
		inflightRequests:            make(map[string]*inflightRequest),
		completedTunnelRequests:     make(map[string]time.Time),
		routeGenerationGates:        make(map[string]*routeGenerationGate),
		frameRate:                   newLocalFrameLimiter(localFrameLimiterMaxEntries),
		agentInboundRate:            newAgentInboundLimiter(100_000),
		relayGates:                  make(map[string]*sessionRelayGate),
		relayCountByDevice:          make(map[string]int),
		relayCountByOwner:           make(map[string]int),
		relayBytesByDevice:          make(map[string]int64),
		relayBytesByOwner:           make(map[string]int64),
		cancelScheduleWake:          make(chan struct{}, 1),
		cancelScheduleBySession:     make(map[string]*cancelDeadline),
		supersessionRecoveryPending: make(map[string]struct{}),
		supersessionRecoveryQueue:   make(chan string, maxSupersessionRecoveryQueue),
		rateLimitRedis:              opts.RedisClient,
		transportTokenIssuer:        transportTokenIssuer,
		transportTokenTTL:           transportTokenTTL,
		deviceStateNotify:           make(chan struct{}),
		deviceStreamsByUID:          make(map[string]int),
		deviceBusWake:               make(chan struct{}, 1),
		done:                        make(chan struct{}),
	}

	// A partial restore may leave previously revoked records in the live store.
	// Do not start subscriptions or maintenance until recovery succeeds.
	if err := durable.HydrateStateStore(context.Background(), store); err != nil {
		h.hydrationErr = err
		return h
	}

	// A nil agentWriteFn selects the production WebSocket writer. Tests may
	// replace it with a transport hook; keeping the default implicit lets the
	// ownership-fenced paths choose the already-send-locked write variant.
	h.tunnelWriteFn = func(ctx context.Context, tc *tunnelConn, payload map[string]any) error {
		return tc.writeJSONWhileSendLockedContext(ctx, payload)
	}
	h.startInflightSweeper()
	h.startSupersessionRecoveryWorkers()
	h.startSessionSweeper()
	h.startCancelDeadlineWorker()
	h.startAgentRelaySubscriber()
	h.startAgentEvictSubscriber()
	h.goAgentWork(h.runDeviceEventSubscriber)
	return h
}

func (h *Handler) startSessionSweeper() {
	// Persistent maintenance starts immediately but is never an admission
	// barrier. One slow or repeatedly failing global SCAN must not prevent the
	// ticker, cancellation recovery, idle cleanup, or unrelated handshakes.
	if h.cfg != nil && h.cfg.StateBackend == config.StateBackendRedis {
		h.goAgentWork(func(lifecycleCtx context.Context) {
			if reconciler, ok := h.store.(SessionIndexReconciler); ok {
				reconcileCtx, reconcileCancel := context.WithTimeout(lifecycleCtx, sessionReconcileAttemptBudget)
				err := reconciler.ReconcileSessionIndexes(reconcileCtx)
				reconcileCancel()
				if err != nil {
					slog.Warn("startup session index reconciliation failed; periodic maintenance will retry", "err", err)
				}
			}
			h.sweepStaleSessions(time.Now().UTC())
		})
	}

	h.goAgentWork(func(lifecycleCtx context.Context) {
		ticker := time.NewTicker(sessionSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-lifecycleCtx.Done():
				return
			case <-h.done:
				return
			case <-ticker.C:
				if reconciler, ok := h.store.(SessionIndexReconciler); ok {
					reconcileCtx, reconcileCancel := context.WithTimeout(lifecycleCtx, sessionReconcileAttemptBudget)
					err := reconciler.ReconcileSessionIndexes(reconcileCtx)
					reconcileCancel()
					if err != nil {
						slog.Warn("periodic session index reconciliation failed", "err", err)
					}
				}
				h.sweepStaleSessions(time.Now().UTC())
			}
		}
	})
}

func (h *Handler) sweepStaleSessions(now time.Time) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-h.done:
			cancel()
		case <-ctx.Done():
		}
	}()

	// Sweep expired idempotency keys if the store supports it.
	if sweeper, ok := h.store.(IdempotencyKeySweeper); ok {
		if err := sweeper.SweepExpiredIdempotencyKeys(ctx); err != nil {
			slog.Warn("idempotency key sweep failed", "err", err)
		}
	}

	// One listing serves all three passes: recovering a supersession commit
	// whose terminal frame was not relayed, the confirmed-cancel reaper (review
	// hardening round 5, P2 #4), and the idle sweep. Use the canonical full
	// listing rather than filtering by wall time so a future-stamped record from
	// a skewed gateway node cannot suppress transport recovery. Retention below
	// still treats missing/future timestamps as invalid deletion evidence.
	sessions, err := h.store.ListSessions(ctx)
	if err != nil {
		return
	}
	pendingSuperseded := make([]string, 0)
	idleCutoff := now.Add(-sessionMaxIdleAge).Unix()
	for _, sess := range sessions {
		if sess == nil {
			continue
		}
		if sess.Status == sessionStatusCancelled && sess.SupersededBySessionID != "" && sess.CancelConfirmedAt == 0 {
			// Register the persisted hard cap synchronously. Relay recovery is
			// deliberately bounded and may be queued; existing SSE subscribers must
			// still close on time even when all transport workers are saturated.
			if deadline, ok := h.cancelEvictionDeadline(sess); ok {
				h.enqueueCancelDeadline(sess.SessionID, deadline, false)
			}
			pendingSuperseded = append(pendingSuperseded, sess.SessionID)
		}
		// Confirmed-cancel reaper: a cancelled session whose device
		// confirmation was persisted (CancelConfirmedAt) but whose cleanup
		// never ran — the node crashed between confirmation and the
		// grace timer, or the timer's delete failed — is finished here once
		// its eviction deadline has passed, instead of lingering until the
		// idle sweep.
		if h.cancelCleanupDue(sess, now) {
			deleted, err := h.store.DeleteSessionIfUnchanged(ctx, sess.SessionID, sess.Status, sess.Version, sess.UpdatedAt)
			if err != nil {
				slog.Warn("confirmed-cancel reaper: atomic delete failed", "session", sess.SessionID, "err", err)
			} else if deleted {
				h.evictSessionSubscribers(sess.SessionID)
				h.forgetSessionFrameRate(sess.SessionID)
			}
			continue
		}
		if sess.UpdatedAt <= 0 || sess.UpdatedAt > now.Unix() {
			// Missing/future timestamps are invalid retention evidence. Keep the
			// record fail-closed rather than guessing that it is safe to delete.
			continue
		}
		if sess.UpdatedAt > idleCutoff {
			continue
		}
		// Do not infer that a live session is stale solely from wall-clock age
		// while its device is connected. Gateway nodes do not share a trusted
		// monotonic clock, so a skewed node must not delete another node's fresh
		// session. Official clients cancel proactively, device idle_timeout is
		// terminalized on receipt, and at-cap instance/legacy recovery handles
		// abandoned records without clock-based deletion.
		if sess.DeviceID != "" && sessionStatusMayBeLive(sess.Status) {
			dev, found, err := h.store.GetDevice(ctx, sess.DeviceID)
			if err != nil {
				continue
			}
			if found && dev.Connected && (dev.PresenceExpiresAt == 0 || now.Unix() <= dev.PresenceExpiresAt) {
				continue
			}
		}
		// Record, device index and event backlog are deleted in one conditional
		// store operation. Any refresh/append changes version or UpdatedAt and
		// makes this stale snapshot lose, so cleanup cannot burn live events or
		// leave an orphan stream behind.
		deleted, err := h.store.DeleteSessionIfUnchanged(ctx, sess.SessionID, sess.Status, sess.Version, sess.UpdatedAt)
		if err != nil {
			slog.Warn("idle session reaper: atomic delete failed", "session", sess.SessionID, "err", err)
		} else if deleted {
			h.evictSessionSubscribers(sess.SessionID)
			h.forgetSessionFrameRate(sess.SessionID)
		}
	}
	// retireSupersededSessions is asynchronous and re-checks each canonical
	// record before relay. Re-running this every maintenance interval is safe:
	// device cancellation is idempotent, and a persisted confirmation removes
	// the record from this retry set. A transient startup/list/relay failure can
	// therefore no longer strand records until the 24-hour retention sweep.
	h.retireSupersededSessions(pendingSuperseded)
}

// notifyDeviceStateChange wakes all local device-events SSE listeners and
// publishes to the bus so listeners on other nodes are woken too.
func (h *Handler) notifyDeviceStateChange() {
	h.wakeDeviceStreams()
	pubCtx, pubCancel := context.WithTimeout(context.Background(), deviceBusPublishTimeout)
	defer pubCancel()
	if err := h.bus.PublishDeviceEvent(pubCtx); err != nil {
		slog.Warn("device-state bus publish failed", "err", err)
	}
}

// BeginShutdown closes the handler admission boundary and wakes long-lived
// streams and sockets, but deliberately does not join workers or close the
// usage service. Fiber invokes this in OnPreShutdown so its active SSE
// callbacks can return. Ordinary HTTP callbacks may still be reserving usage
// at that point, so final resource closure belongs to Close in OnPostShutdown.
func (h *Handler) BeginShutdown() {
	h.agentShutdownOnce.Do(func() {
		h.agentLifecycleMu.Lock()
		h.agentClosing = true
		if h.agentLifecycleCtx == nil {
			h.agentLifecycleCtx, h.agentLifecycleCancel = context.WithCancel(context.Background())
		}
		lifecycleCancel := h.agentLifecycleCancel
		liveSockets := make([]*socketLifecycle, 0, len(h.agentLiveSockets)+len(h.tunnelLiveSockets))
		for live := range h.agentLiveSockets {
			liveSockets = append(liveSockets, live)
		}
		for live := range h.tunnelLiveSockets {
			liveSockets = append(liveSockets, live)
		}
		liveSSEConns := make([]net.Conn, 0, len(h.sseLiveConns))
		for conn := range h.sseLiveConns {
			liveSSEConns = append(liveSSEConns, conn)
		}
		h.agentLifecycleMu.Unlock()
		var liveSubscribers []*sseSubscriber
		if h.mu != nil {
			h.mu.Lock()
			for _, state := range h.agents {
				if state != nil {
					state.ready.Store(false)
				}
			}
			for _, sessionSubscribers := range h.subs {
				for sub := range sessionSubscribers {
					liveSubscribers = append(liveSubscribers, sub)
				}
			}
			h.mu.Unlock()
		}
		for _, sub := range liveSubscribers {
			sub.evict()
		}

		if h.done != nil {
			select {
			case <-h.done:
			default:
				close(h.done)
			}
		}
		if lifecycleCancel != nil {
			lifecycleCancel()
		}
		// Raw-close transports instead of taking sendMu: a fenced write may be
		// holding it, and closing the socket is what interrupts that write.
		for _, live := range liveSockets {
			live.interrupt()
		}
		for _, conn := range liveSSEConns {
			_ = conn.Close()
		}

	})
}

// Close stops background sweeper goroutines and drains every handler-owned
// agent socket, ownership lease, subscriber, worker, and cleanup operation
// before returning. The server invokes it after Fiber has joined ordinary
// request callbacks and closes the StateStore only after this method returns.
func (h *Handler) Close() {
	h.agentCloseOnce.Do(func() {
		h.BeginShutdown()
		h.agentWorkWG.Wait()
		if h.usage != nil {
			h.usage.Close()
		}
	})
}
