package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

//go:embed scripts/atomic_append_and_notify.lua
var atomicAppendAndNotifyLuaScript string

// Redis key prefixes.
// Entity keys use {prefix}{id} and index keys use {prefix}~{qualifier}~{id}
// so the ~ separator cleanly distinguishes entities from indexes even when
// IDs contain colons (which validateID allows).
const (
	rKeyDevice             = "dev~"            // dev~{deviceID} → JSON deviceRecord
	rKeyDeviceOwnerIdx     = "dev~idx~owner~"  // dev~idx~owner~{ownerUID} → SET of deviceIDs
	rKeySession            = "sess~"           // sess~{sessionID} → JSON sessionState
	rKeySessionDevIdx      = "sess~idx~dev~"   // sess~idx~dev~{deviceID} → SET of sessionIDs
	rKeySessionReqIdx      = "sess~idx~req~"   // sess~idx~req~{deviceID}:{sha256(requester)} → retained session IDs
	rKeyGrant              = "grant~"          // grant~{grantID} → JSON shareGrant
	rKeyGrantDevIdx        = "grant~idx~dev~"  // grant~idx~dev~{deviceID} → SET of grantIDs (active)
	rKeyGrantDevAllIdx     = "grant~idx~deva~" // grant~idx~deva~{deviceID} → SET of grantIDs (all incl revoked)
	rKeyGrantGranteeIdx    = "grant~idx~gre~"  // grant~idx~gre~{granteeUID} → SET of grantIDs
	rKeyInviteMap          = "invite~"         // invite~{tokenHash} → grantID
	rKeyRoute              = "route~"          // route~{routeID} → JSON integrationRoute
	rKeyRouteDeleteBarrier = "route~deleted~"
	rKeyRouteOwnerIdx      = "route~idx~own~" // route~idx~own~{ownerUID} → SET of routeIDs
	rKeyActiveRoute        = "aroute~"        // aroute~{routeID} → deviceID
	rKeyEvents             = "evt~"           // evt~{sessionID} → Redis Stream of events
	rKeyEventsPubSub       = "evt~ps~"        // evt~ps~{sessionID} → PubSub notify channel
	rKeyEventBytesGlobal   = "evtbytes~global"
	rKeyEventBytesDevice   = "evtbytes~dev~"
	rKeyEventBytesOwner    = "evtbytes~owner~"
	rKeyEventBytesSession  = "evtbytes~sess~"
	rKeyEventBytesMeta     = "evtbytes~meta~"
	rKeyLifecycleAttempts  = "evtatt~"         // evtatt~{sessionID} → HASH token hash → payload hash:event id
	rKeyLifecycleAttemptAt = "evtattx~"        // evtattx~{sessionID} → ZSET token hash by creation time
	rKeySessionMutation    = "sessmut~"        // sessmut~{sessionID}:{attempt} → committed payload hash
	rKeySessionDelete      = "sessdel~"        // sessdel~{sessionID}:{attempt} → committed conditional delete
	rKeyRouteLease         = "rlease~"         // rlease~{routeID} → JSON RouteLease
	rKeyRouteOutcome       = "routcome~"       // routcome~{sha256(attempt tuple)} → exact committed route mutation
	rKeyRouteAdminOutcome  = "radmout~"        // radmout~{attempt} → exact admin deactivation result
	rKeyRouteOutcomeIdx    = "routcome~idx"    // capped ZSET of all route/admin outcome keys by logical expiry
	rKeyIdempotency        = "idemp~"          // idemp~{key} → "1" with TTL
	rKeyPoisonSeq          = "poisonseq~"      // poisonseq~{sessionID}:{seq} → "1" with TTL
	rKeyAgentOwner         = "agtowner~"       // agtowner~{deviceID} → "nodeID:connID" with TTL
	rKeyAgentFence         = "agtfence~"       // agtfence~{deviceID} → random token, short TTL
	rKeyAgentFenceRegistry = "agtfencereg~"    // capped HASH of admitted token → logical expiry
	rKeyAgentFenceIntent   = "agtfenceintent~" // exact reconnect-supersession intent, short TTL
)

const (
	eventStreamTTLSeconds = 30 * 60 // 30 minutes
	eventStreamMaxLen     = 1000

	// The ownership fence is renewed while held. A crashed holder therefore
	// releases it after at most one lease, while a healthy holder is not
	// pre-empted merely because a WebSocket/store operation lasts longer than
	// the original lease. Acquisition is bounded by the caller, not by a
	// private two-second deadline: reconnects must be allowed to wait behind a
	// live generation's bounded WebSocket write.
	defaultRedisAgentFenceLeaseTTL    = agentOwnershipFenceMaxHold + 15*time.Second
	defaultRedisAgentFenceRenewEvery  = 10 * time.Second
	defaultRedisAgentFenceRetryDelay  = 5 * time.Millisecond
	redisAgentFenceCommandTimeout     = 2 * time.Second
	redisAgentFenceCancelWorkers      = 4
	redisAgentFenceCancelPending      = 16
	redisAgentFenceRegistryMaxFields  = 32
	redisAgentFenceCloseDrainTimeout  = 10 * time.Second
	redisAgentFenceActiveCloseTimeout = agentOwnershipFenceMaxHold + redisAgentFenceCommandTimeout
	redisSessionOutcomeRetention      = 5 * time.Minute
	redisSessionOutcomeReadTimeout    = 2 * time.Second
)

type redisAgentFenceCancelTask struct {
	key           string
	registryKey   string
	token         string
	intentKey     string
	intentToken   string
	waitForIntent bool
	retryDelay    time.Duration
	deadline      time.Time
}

// RedisStateStore implements StateStore backed by Redis.
type RedisStateStore struct {
	rdb                   *redis.Client
	agentFenceRDB         *redis.Client
	eventStoreScript      *redis.Script
	maxEventBytesDevice   int64
	maxEventBytesOwner    int64
	maxEventBytesGlobal   int64
	maxRouteOutcomes      int64
	agentFenceLeaseTTL    time.Duration
	agentFenceRenewEvery  time.Duration
	agentFenceRetryDelay  time.Duration
	agentFenceCancelOnce  sync.Once
	agentFenceCancelSlots chan struct{}
	agentFenceCancelQueue chan redisAgentFenceCancelTask
	agentFenceCancelDrain chan struct{}
	agentFenceCancelStop  chan struct{}
	agentFenceCancelWG    sync.WaitGroup
	agentFenceCleanupWG   sync.WaitGroup
	agentFenceLifecycleMu sync.Mutex
	agentFenceClosed      bool
	agentFenceActive      map[*redisAgentFenceLease]struct{}
	agentFenceActiveWake  chan struct{}
	agentFenceCloseOnce   sync.Once
	agentFenceCloseErr    error
	sessionOutcomeOnce    sync.Once
	sessionOutcomeQueue   chan string
	sessionOutcomeStop    chan struct{}
	sessionOutcomeWG      sync.WaitGroup
}

// NewRedisStateStore creates a new Redis-backed StateStore.
func NewRedisStateStore(rdb *redis.Client) *RedisStateStore {
	stateRDB := newContextBoundRedisClient(rdb)
	s := &RedisStateStore{
		rdb:                   stateRDB,
		agentFenceRDB:         newNonRetryingRedisClient(stateRDB),
		eventStoreScript:      redis.NewScript(atomicAppendAndNotifyLuaScript),
		maxEventBytesDevice:   defaultMaxEventBytesDevice,
		maxEventBytesOwner:    defaultMaxEventBytesOwner,
		maxEventBytesGlobal:   defaultMaxEventBytesGlobal,
		maxRouteOutcomes:      int64(maxRouteActivationOutcomes),
		agentFenceLeaseTTL:    defaultRedisAgentFenceLeaseTTL,
		agentFenceRenewEvery:  defaultRedisAgentFenceRenewEvery,
		agentFenceRetryDelay:  defaultRedisAgentFenceRetryDelay,
		agentFenceCancelSlots: make(chan struct{}, redisAgentFenceCancelPending),
		agentFenceCancelQueue: make(chan redisAgentFenceCancelTask, redisAgentFenceCancelPending),
		agentFenceCancelDrain: make(chan struct{}),
		agentFenceCancelStop:  make(chan struct{}),
		agentFenceActive:      make(map[*redisAgentFenceLease]struct{}),
		agentFenceActiveWake:  make(chan struct{}),
		sessionOutcomeQueue:   make(chan string, redisAgentFenceCancelPending),
		sessionOutcomeStop:    make(chan struct{}),
	}
	// Pre-load script into Redis for EVALSHA performance.
	loadCtx, loadCancel := context.WithTimeout(context.Background(), redisAgentFenceCommandTimeout)
	_ = s.eventStoreScript.Load(loadCtx, stateRDB)
	loadCancel()
	return s
}

// Close stops cleanup admission, gives every already-admitted task a bounded
// synchronous drain attempt, then stops the fixed workers and closes only the
// store-owned context-bound Redis clients. The base Redis client supplied by
// the application remains the caller's responsibility.
func (s *RedisStateStore) Close() error {
	if s == nil {
		return nil
	}
	s.agentFenceCloseOnce.Do(func() {
		s.agentFenceLifecycleMu.Lock()
		s.agentFenceClosed = true
		close(s.agentFenceCancelDrain)
		close(s.sessionOutcomeStop)
		// Prevent a cleanup call racing shutdown from starting workers after the
		// drain snapshot. If startup already won, Once waits for it.
		s.agentFenceCancelOnce.Do(func() {})
		s.sessionOutcomeOnce.Do(func() {})
		s.agentFenceLifecycleMu.Unlock()

		drained := make(chan struct{})
		go func() {
			s.agentFenceCleanupWG.Wait()
			close(drained)
		}()
		timedOut := false
		timer := time.NewTimer(redisAgentFenceCloseDrainTimeout)
		select {
		case <-drained:
			if !timer.Stop() {
				<-timer.C
			}
		case <-timer.C:
			timedOut = true
			slog.Warn("agent fence cleanup drain reached shutdown deadline", "pending", len(s.agentFenceCancelSlots))
		}
		close(s.agentFenceCancelStop)
		s.agentFenceCancelWG.Wait()
		s.sessionOutcomeWG.Wait()
		// Keep the owned Redis client alive while normally released leases finish
		// their final validation/cleanup. The wait is hard-bounded; leaked leases
		// are then signalled lost so shutdown cannot wedge indefinitely.
		s.waitForActiveAgentFenceLeases()
		if s.agentFenceRDB != nil {
			s.agentFenceCloseErr = s.agentFenceRDB.Close()
		}
		if timedOut {
			// Closing the owned client after the drain bound interrupts any
			// non-worker short-fence command whose caller violated the normal
			// connection-setup deadline. Its reservation is released on return.
			s.agentFenceCleanupWG.Wait()
		}
		if s.rdb != nil {
			s.agentFenceCloseErr = errors.Join(s.agentFenceCloseErr, s.rdb.Close())
		}
	})
	return s.agentFenceCloseErr
}

func eventOwnerCounterKey(ownerUID string) string {
	sum := sha256.Sum256([]byte(ownerUID))
	return fmt.Sprintf("%s%x", rKeyEventBytesOwner, sum[:])
}

func redisEventCounterKeys(sessionID, deviceID, ownerUID string) []string {
	return []string{
		rKeyEventBytesGlobal,
		rKeyEventBytesDevice + deviceID,
		eventOwnerCounterKey(ownerUID),
		rKeyEventBytesSession + sessionID,
		rKeyEventBytesMeta + sessionID,
	}
}

func requesterSessionIndexKey(deviceID, requesterUID string) string {
	if deviceID == "" || requesterUID == "" {
		return "__noop__"
	}
	sum := sha256.Sum256([]byte(requesterUID))
	return fmt.Sprintf("%s%s:%x", rKeySessionReqIdx, deviceID, sum[:])
}

// ── Devices ──────────────────────────────────────────────────────────

func (s *RedisStateStore) SaveDevice(ctx context.Context, dev deviceRecord) error {
	data, err := json.Marshal(dev)
	if err != nil {
		return fmt.Errorf("redis: marshal device: %w", err)
	}

	pipe := s.rdb.TxPipeline()

	// Check for old owner to remove from index
	oldData, err := s.rdb.Get(ctx, rKeyDevice+dev.DeviceID).Bytes()
	if err == nil {
		var old deviceRecord
		if json.Unmarshal(oldData, &old) == nil && old.OwnerUID != "" && old.OwnerUID != dev.OwnerUID {
			pipe.SRem(ctx, rKeyDeviceOwnerIdx+old.OwnerUID, dev.DeviceID)
		}
	}

	pipe.Set(ctx, rKeyDevice+dev.DeviceID, data, 0)
	if dev.OwnerUID != "" {
		pipe.SAdd(ctx, rKeyDeviceOwnerIdx+dev.OwnerUID, dev.DeviceID)
	}
	_, err = pipe.Exec(ctx)
	return err
}

// Lua: atomically check owner device count and save a new device if under the limit.
// If the device key already exists (concurrent first-registration race), the
// script returns an error so the caller can re-check ownership and update
// through the normal SaveDevice path which cleans up stale owner indexes.
var luaSaveDeviceWithOwnerLimit = redis.NewScript(`
local devKey = KEYS[1]
local ownerIdxKey = KEYS[2]
local data = ARGV[1]
local maxDevices = tonumber(ARGV[2])
local deviceID = ARGV[3]

if redis.call('EXISTS', devKey) == 1 then
  return redis.error_reply('device_already_exists')
end

local count = redis.call('SCARD', ownerIdxKey)
if count >= maxDevices then
  return redis.error_reply('device_limit_exceeded')
end

redis.call('SET', devKey, data)
redis.call('SADD', ownerIdxKey, deviceID)
return 1
`)

// SaveDeviceWithOwnerLimit atomically saves a new device while enforcing
// the per-owner device limit via a Lua script to prevent TOCTOU races.
func (s *RedisStateStore) SaveDeviceWithOwnerLimit(ctx context.Context, dev deviceRecord, maxDevices int) error {
	data, err := json.Marshal(dev)
	if err != nil {
		return fmt.Errorf("redis: marshal device: %w", err)
	}
	devKey := rKeyDevice + dev.DeviceID
	ownerIdxKey := rKeyDeviceOwnerIdx + dev.OwnerUID

	_, err = luaSaveDeviceWithOwnerLimit.Run(ctx, s.rdb,
		[]string{devKey, ownerIdxKey},
		data, maxDevices, dev.DeviceID,
	).Result()
	if err != nil {
		if strings.Contains(err.Error(), "device_limit_exceeded") {
			return fmt.Errorf("device_limit_exceeded")
		}
		if strings.Contains(err.Error(), "device_already_exists") {
			return fmt.Errorf("device_already_exists")
		}
		return err
	}
	return nil
}

// UpdateDeviceIdentity atomically updates identity-related fields (owner, key,
// display name, etc.) without clobbering live presence state.  Uses the same
// WATCH/MULTI/EXEC optimistic-locking pattern as updateDeviceField.
func (s *RedisStateStore) UpdateDeviceIdentity(ctx context.Context, deviceID string, fn func(*deviceRecord)) error {
	key := rKeyDevice + deviceID
	for range 3 {
		err := s.rdb.Watch(ctx, func(tx *redis.Tx) error {
			data, err := tx.Get(ctx, key).Bytes()
			if errors.Is(err, redis.Nil) {
				return fmt.Errorf("device not found: %s", deviceID)
			}
			if err != nil {
				return err
			}
			var dev deviceRecord
			if err := json.Unmarshal(data, &dev); err != nil {
				return err
			}
			oldOwner := dev.OwnerUID
			fn(&dev)
			dev.DeviceID = deviceID // prevent fn from changing the key
			out, err := json.Marshal(dev)
			if err != nil {
				return err
			}
			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.Set(ctx, key, out, 0)
				// Maintain owner index if owner changed.
				if oldOwner != dev.OwnerUID {
					if oldOwner != "" {
						pipe.SRem(ctx, rKeyDeviceOwnerIdx+oldOwner, deviceID)
					}
					if dev.OwnerUID != "" {
						pipe.SAdd(ctx, rKeyDeviceOwnerIdx+dev.OwnerUID, deviceID)
					}
				}
				return nil
			})
			return err
		}, key)
		if errors.Is(err, redis.TxFailedErr) {
			continue
		}
		return err
	}
	return fmt.Errorf("redis: UpdateDeviceIdentity: too many retries for %s", deviceID)
}

func (s *RedisStateStore) GetDevice(ctx context.Context, deviceID string) (deviceRecord, bool, error) {
	data, err := s.rdb.Get(ctx, rKeyDevice+deviceID).Bytes()
	if errors.Is(err, redis.Nil) {
		return deviceRecord{}, false, nil
	}
	if err != nil {
		return deviceRecord{}, false, err
	}
	var dev deviceRecord
	if err := json.Unmarshal(data, &dev); err != nil {
		return deviceRecord{}, false, err
	}
	return dev, true, nil
}

func (s *RedisStateStore) ListDevices(ctx context.Context) ([]deviceRecord, error) {
	keys, err := scanKeys(ctx, s.rdb, rKeyDevice+"*")
	if err != nil {
		return nil, err
	}
	// Filter out index keys (which contain ~idx~)
	var deviceKeys []string
	for _, k := range keys {
		if !strings.Contains(k, "~idx~") {
			deviceKeys = append(deviceKeys, k)
		}
	}
	return mgetDevices(ctx, s.rdb, deviceKeys)
}

func (s *RedisStateStore) ListDevicesByOwner(ctx context.Context, ownerUID string) ([]deviceRecord, error) {
	ids, err := s.rdb.SMembers(ctx, rKeyDeviceOwnerIdx+ownerUID).Result()
	if err != nil {
		return nil, err
	}
	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i] = rKeyDevice + id
	}
	return mgetDevices(ctx, s.rdb, keys)
}

func (s *RedisStateStore) SetDeviceOnline(ctx context.Context, deviceID, nodeID, connID string, at time.Time, ttl time.Duration) error {
	// Only the owning generation may publish presence (see the interface).
	// The ownership read and the presence write must be ONE atomic step: a
	// separate pre-check leaves a window in which ownership moves on and the
	// superseded generation still commits, which is exactly the state this
	// guard exists to prevent.
	return s.updateDeviceFieldOwnedBy(ctx, deviceID, nodeID+":"+connID, func(dev *deviceRecord) bool {
		ts := at.Unix()
		dev.Connected = true
		dev.ConnectedNodeID = nodeID
		dev.ConnectedConnID = connID
		dev.ConnectedAt = ts
		dev.LastSeenAt = ts
		if ttl > 0 {
			dev.PresenceExpiresAt = at.Add(ttl).Unix()
		}
		return true
	})
}

func (s *RedisStateStore) SetDeviceOnlineFenced(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID, fenceToken string, at time.Time, ttl time.Duration) error {
	if err := validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken); err != nil {
		return err
	}
	key := rKeyDevice + deviceID
	ownerKey := rKeyAgentOwner + deviceID
	fenceKey := rKeyAgentFence + deviceID
	expectedOwnerUID = strings.TrimSpace(expectedOwnerUID)
	for range 3 {
		err := s.rdb.Watch(ctx, func(tx *redis.Tx) error {
			fence, err := tx.Get(ctx, fenceKey).Result()
			switch {
			case errors.Is(err, redis.Nil), fenceToken == "", fence != fenceToken:
				return ErrAgentOwnershipFenceLost
			case err != nil:
				return err
			}
			owner, err := tx.Get(ctx, ownerKey).Result()
			switch {
			case errors.Is(err, redis.Nil), owner != nodeID+":"+connID:
				return ErrAgentOwnershipLost
			case err != nil:
				return err
			}
			data, err := tx.Get(ctx, key).Bytes()
			if errors.Is(err, redis.Nil) {
				return ErrAgentOwnershipLost
			}
			if err != nil {
				return err
			}
			var dev deviceRecord
			if err := json.Unmarshal(data, &dev); err != nil {
				return err
			}
			if expectedOwnerUID == "" || strings.TrimSpace(dev.OwnerUID) != expectedOwnerUID {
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
			out, err := json.Marshal(dev)
			if err != nil {
				return err
			}
			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.Set(ctx, key, out, 0)
				return nil
			})
			return err
		}, key, ownerKey, fenceKey)
		if errors.Is(err, redis.TxFailedErr) {
			continue
		}
		return err
	}
	return fmt.Errorf("set device online fenced %s: too much contention", deviceID)
}

var luaRenewAgentConnectionFenced = redis.NewScript(`
if ARGV[4] == '' or redis.call('GET', KEYS[3]) ~= ARGV[4] then
  return redis.error_reply('agent_fence_lost')
end
local redisTime = redis.call('TIME')
local nowMS = tonumber(redisTime[1]) * 1000 + math.floor(tonumber(redisTime[2]) / 1000)
local registryExpiry = tonumber(redis.call('HGET', KEYS[4], ARGV[4]) or '0')
if registryExpiry <= nowMS then
  redis.call('HDEL', KEYS[4], ARGV[4])
  if redis.call('HLEN', KEYS[4]) == 0 then redis.call('DEL', KEYS[4]) end
  return redis.error_reply('agent_fence_lost')
end
local raw = redis.call('GET', KEYS[1])
local owner = redis.call('GET', KEYS[2])
if not raw or not owner then return redis.error_reply('agent_owner_mismatch') end
local device = cjson.decode(raw)
if ARGV[1] == '' or (device.OwnerUID or '') ~= ARGV[1] or owner ~= ARGV[2] .. ':' .. ARGV[3] then
  return redis.error_reply('agent_owner_mismatch')
end
if not device.Connected or (device.ConnectedNodeID or '') ~= ARGV[2] or (device.ConnectedConnID or '') ~= ARGV[3] then
  return redis.error_reply('presence_generation_mismatch')
end
device.LastSeenAt = tonumber(ARGV[5])
if ARGV[6] ~= '' then device.PresenceExpiresAt = tonumber(ARGV[6]) end
redis.call('SET', KEYS[1], cjson.encode(device))
if tonumber(ARGV[7]) > 0 then redis.call('PEXPIRE', KEYS[2], ARGV[7]) end
if tonumber(ARGV[8]) > 0 then redis.call('PEXPIRE', KEYS[3], ARGV[8]) end
redis.call('HSET', KEYS[4], ARGV[4], nowMS + tonumber(ARGV[8]))
redis.call('PEXPIRE', KEYS[4], ARGV[9])
return 1
`)

func (s *RedisStateStore) RenewAgentConnectionFenced(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID, fenceToken string, at time.Time, ownerTTL, presenceTTL time.Duration) error {
	if err := validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken); err != nil {
		return err
	}
	presenceExpiresAt := ""
	if presenceTTL > 0 {
		presenceExpiresAt = strconv.FormatInt(at.Add(presenceTTL).Unix(), 10)
	}
	leaseTTL, _, _ := s.agentFenceTimings()
	_, err := luaRenewAgentConnectionFenced.Run(
		ctx,
		s.agentFenceRDB,
		[]string{rKeyDevice + deviceID, rKeyAgentOwner + deviceID, rKeyAgentFence + deviceID, rKeyAgentFenceRegistry + deviceID},
		strings.TrimSpace(expectedOwnerUID),
		nodeID,
		connID,
		fenceToken,
		at.Unix(),
		presenceExpiresAt,
		ownerTTL.Milliseconds(),
		leaseTTL.Milliseconds(),
		agentFenceRegistryTTL(leaseTTL).Milliseconds(),
	).Int64()
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "agent_fence_lost"):
			return ErrAgentOwnershipFenceLost
		case strings.Contains(err.Error(), "agent_owner_mismatch"), strings.Contains(err.Error(), "presence_generation_mismatch"):
			return ErrAgentOwnershipLost
		default:
			return fmt.Errorf("renew agent connection fenced: %w", err)
		}
	}
	return nil
}

var luaFinalizeAgentConnection = redis.NewScript(`
local raw = redis.call('GET', KEYS[1])
local owner = redis.call('GET', KEYS[2])
if not raw or not owner then return redis.error_reply('agent_owner_mismatch') end
local device = cjson.decode(raw)
if ARGV[1] == '' or (device.OwnerUID or '') ~= ARGV[1] or owner ~= ARGV[2] .. ':' .. ARGV[3] then
  return redis.error_reply('agent_owner_mismatch')
end
local intentRaw = redis.call('GET', KEYS[3])
if intentRaw then
  local ok, intent = pcall(cjson.decode, intentRaw)
  if not ok or (intent.OwnerUID or '') ~= ARGV[1] or
     (intent.NodeID or '') ~= ARGV[2] or (intent.ConnID or '') ~= ARGV[3] then
    return redis.error_reply('agent_intent_mismatch')
  end
end
device.Connected = true
device.ConnectedNodeID = ARGV[2]
device.ConnectedConnID = ARGV[3]
device.ConnectedAt = tonumber(ARGV[4])
device.LastSeenAt = tonumber(ARGV[4])
device.PresenceExpiresAt = tonumber(ARGV[5])
redis.call('SET', KEYS[1], cjson.encode(device))
if tonumber(ARGV[6]) > 0 then redis.call('PEXPIRE', KEYS[2], ARGV[6]) end
return 1
`)

func (s *RedisStateStore) FinalizeAgentConnection(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID string, at time.Time, ownerTTL, presenceTTL time.Duration) error {
	ownerTTLMS := ownerTTL.Milliseconds()
	if ownerTTLMS <= 0 {
		ownerTTLMS = 60000
	}
	presenceExpiresAt := int64(0)
	if presenceTTL > 0 {
		presenceExpiresAt = at.Add(presenceTTL).Unix()
	}
	_, err := luaFinalizeAgentConnection.Run(
		ctx,
		s.rdb,
		[]string{rKeyDevice + deviceID, rKeyAgentOwner + deviceID, rKeyAgentFenceIntent + deviceID},
		strings.TrimSpace(expectedOwnerUID),
		nodeID,
		connID,
		at.Unix(),
		presenceExpiresAt,
		ownerTTLMS,
	).Int64()
	if err != nil {
		if strings.Contains(err.Error(), "agent_owner_mismatch") || strings.Contains(err.Error(), "agent_intent_mismatch") {
			return ErrAgentOwnershipLost
		}
		return fmt.Errorf("finalize agent connection: %w", err)
	}
	return nil
}

func (s *RedisStateStore) SetDeviceOffline(ctx context.Context, deviceID, nodeID, connID string) error {
	return s.updateDeviceField(ctx, deviceID, func(dev *deviceRecord) bool {
		if dev.ConnectedNodeID != nodeID || dev.ConnectedConnID != connID {
			return false
		}
		dev.Connected = false
		dev.ConnectedNodeID = ""
		dev.ConnectedConnID = ""
		dev.ConnectedAt = 0
		return true
	})
}

func (s *RedisStateStore) TouchDevicePresence(ctx context.Context, deviceID, nodeID, connID string, at time.Time, ttl time.Duration) error {
	return s.updateDeviceField(ctx, deviceID, func(dev *deviceRecord) bool {
		if !dev.Connected || dev.ConnectedNodeID != nodeID || dev.ConnectedConnID != connID {
			return false
		}
		dev.LastSeenAt = at.Unix()
		if ttl > 0 {
			dev.PresenceExpiresAt = at.Add(ttl).Unix()
		}
		return true
	})
}

func newAgentFenceToken() (string, error) {
	var tokenBytes [16]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return "", fmt.Errorf("agent fence entropy: %w", err)
	}
	return hex.EncodeToString(tokenBytes[:]), nil
}

func agentFenceIntentTTL() time.Duration {
	ttl := agentConnectSetupBudget
	if ttl <= 0 {
		ttl = agentOwnershipFenceMaxHold + redisAgentFenceCommandTimeout
	}
	return ttl
}

func (s *RedisStateStore) acquireAgentFenceIntent(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID string) (string, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	token, err := newAgentFenceToken()
	if err != nil {
		return "", "", err
	}
	intentKey := rKeyAgentFenceIntent + deviceID
	intentTTL := agentFenceIntentTTL()
	_, _, retryDelay := s.agentFenceTimings()
	for {
		if err := s.reserveAgentFenceCancelSlot(ctx); err != nil {
			return "", "", err
		}
		installed, installErr := luaInstallAgentFenceIntent.Run(
			ctx,
			s.agentFenceRDB,
			[]string{intentKey, rKeyDevice + deviceID},
			token,
			strings.TrimSpace(expectedOwnerUID),
			nodeID,
			connID,
			intentTTL.Milliseconds(),
		).Int64()
		if installErr != nil {
			// These script errors prove the intent was not installed. Scheduling a
			// wait-for-a-delayed-write cleanup would retain one bounded worker slot
			// for the full intent TTL and let invalid identities exhaust cleanup
			// capacity without ever issuing an ambiguous Redis write.
			if strings.Contains(installErr.Error(), "device_not_found") ||
				strings.Contains(installErr.Error(), "device_owner_mismatch") {
				s.releaseAgentFenceCancelSlot()
				return "", "", fmt.Errorf("install agent fence intent: %w", installErr)
			}
			_, cancelErr := s.cancelAgentFenceIntentReserved(ctx, intentKey, token, intentTTL, retryDelay, true)
			if cancelErr != nil {
				return "", "", fmt.Errorf("install agent fence intent: %w (cleanup uncertain: %v)", installErr, cancelErr)
			}
			return "", "", fmt.Errorf("install agent fence intent: %w", installErr)
		}
		s.releaseAgentFenceCancelSlot()
		switch installed {
		case 1:
			return intentKey, token, nil
		case 0:
			// Another reconnect owns the bounded intent. Wait under this caller's
			// end-to-end setup budget; its exact cleanup or TTL will unblock us.
		default:
			return "", "", fmt.Errorf("install agent fence intent: invalid outcome %d", installed)
		}
		timer := time.NewTimer(retryDelay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return "", "", ctx.Err()
		case <-timer.C:
		}
	}
}

func (s *RedisStateStore) cancelAgentFenceIntentReserved(callerCtx context.Context, intentKey, token string, intentTTL, retryDelay time.Duration, waitForIntent bool) (bool, error) {
	budget := redisAgentFenceCommandTimeout
	if callerCtx != nil {
		if callerCtx.Err() != nil {
			budget = 0
		} else if deadline, ok := callerCtx.Deadline(); ok {
			if remaining := time.Until(deadline); remaining < budget {
				budget = remaining
			}
		}
	}
	var syncErr error = context.DeadlineExceeded
	if budget > 0 {
		cleanupParent := callerCtx
		if cleanupParent == nil {
			cleanupParent = context.Background()
		}
		cleanupCtx, cleanupCancel := context.WithTimeout(cleanupParent, budget)
		removed, cleanupErr := luaReleaseAgentFenceIntent.Run(cleanupCtx, s.agentFenceRDB, []string{intentKey}, token).Int64()
		cleanupCancel()
		if cleanupErr == nil && (removed == 1 || (!waitForIntent && removed == 0)) {
			s.releaseAgentFenceCancelSlot()
			return true, nil
		}
		if cleanupErr == nil {
			cleanupErr = fmt.Errorf("invalid intent cleanup outcome %d", removed)
		}
		syncErr = cleanupErr
	}
	s.scheduleAgentFenceAcquireCancel(redisAgentFenceCancelTask{
		intentKey:     intentKey,
		intentToken:   token,
		waitForIntent: waitForIntent,
		retryDelay:    retryDelay,
		deadline:      time.Now().Add(intentTTL),
	})
	return false, syncErr
}

func (s *RedisStateStore) releaseAgentFenceIntent(ctx context.Context, intentKey, token string) {
	if !s.tryReserveAgentFenceCancelSlot() {
		slog.Warn("agent fence intent cleanup admission unavailable")
		return
	}
	_, _, retryDelay := s.agentFenceTimings()
	if _, err := s.cancelAgentFenceIntentReserved(ctx, intentKey, token, agentFenceIntentTTL(), retryDelay, false); err != nil {
		slog.Warn("agent fence intent cleanup was not confirmed", "err", err)
	}
}

func (s *RedisStateStore) ClaimAgentOwnership(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID string, ttl time.Duration) (previousNode, previousConn string, retErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	intentKey, intentToken, err := s.acquireAgentFenceIntent(ctx, deviceID, expectedOwnerUID, nodeID, connID)
	if err != nil {
		return "", "", err
	}
	defer s.releaseAgentFenceIntent(ctx, intentKey, intentToken)
	fenceLease, err := s.acquireRedisAgentFenceWithIntent(ctx, deviceID, intentToken)
	if err != nil {
		return "", "", err
	}
	defer func() {
		held, releaseErr := fenceLease.releaseWithContext(ctx)
		if releaseErr == nil && !held {
			releaseErr = ErrAgentOwnershipFenceLost
		}
		if releaseErr != nil {
			// The ownership mutation may have committed, but the caller cannot
			// safely proceed unless the short fence was still valid at the
			// operation's final validation point.
			previousNode, previousConn = "", ""
			retErr = errors.Join(retErr, fmt.Errorf("claim agent ownership final fence validation: %w", releaseErr))
		}
	}()
	bindClaimedGeneration := func() {
		// The renewal loop reads these fields while holding commandMu. Bind the
		// post-claim account/generation under the same lock so a long Claim cannot
		// race its background renewal.
		fenceLease.commandMu.Lock()
		defer fenceLease.commandMu.Unlock()
		fenceLease.bound = true
		fenceLease.expectedOwnerUID = strings.TrimSpace(expectedOwnerUID)
		fenceLease.nodeID = nodeID
		fenceLease.connID = connID
	}
	key := rKeyAgentOwner + deviceID
	newVal := nodeID + ":" + connID

	ttlMS := ttl.Milliseconds()
	if ttlMS <= 0 {
		ttlMS = 60000
	}
	claimCtx, claimCancel := context.WithTimeout(ctx, redisAgentFenceCommandTimeout)
	result, err := luaClaimAgentOwnership.Run(claimCtx, s.agentFenceRDB, []string{key, rKeyDevice + deviceID, fenceLease.key, fenceLease.registryKey}, newVal, ttlMS, strings.TrimSpace(expectedOwnerUID), fenceLease.token).Result()
	claimCancel()
	if err != nil && err != redis.Nil {
		// Script-declared authorization/existence failures are definitive, not
		// ambiguous transport outcomes. In particular, an old matching lease
		// must not turn device_owner_mismatch into success after account transfer.
		errText := err.Error()
		if strings.Contains(errText, "agent_fence_lost") {
			fenceLease.markLost(ErrAgentOwnershipFenceLost)
			return "", "", ErrAgentOwnershipFenceLost
		}
		if strings.Contains(errText, "device_owner_mismatch") || strings.Contains(errText, "device_not_found") {
			return "", "", fmt.Errorf("claim agent ownership: %w", err)
		}
		// EVAL may have committed even when its reply was lost. Reconcile that
		// ambiguous outcome before rejecting the WebSocket: a reconnect must not
		// be closed while the durable owner remains pointed at that now-closed
		// generation. connID is globally unique, so an exact readback is a safe
		// success; every other outcome remains an error.
		current, readErr := s.rdb.Get(ctx, key).Result()
		if readErr == nil && current == newVal {
			bindClaimedGeneration()
			return "", "", nil
		}
		return "", "", fmt.Errorf("claim agent ownership: %w", err)
	}
	if result == nil || err == redis.Nil {
		bindClaimedGeneration()
		return "", "", nil
	}
	raw, _ := result.(string)
	parts := strings.SplitN(raw, ":", 2)
	bindClaimedGeneration()
	if len(parts) == 2 {
		return parts[0], parts[1], nil
	}
	return raw, "", nil
}

// luaClaimAgentOwnership checks the short-lived fence token in the same Redis
// script that changes the durable node+connection generation. A holder paused
// past its lease therefore cannot wake and overwrite a successor's claim.
var luaClaimAgentOwnership = redis.NewScript(`
if redis.call('GET', KEYS[3]) ~= ARGV[4] then
  return redis.error_reply('agent_fence_lost')
end
local registryExpiry = tonumber(redis.call('HGET', KEYS[4], ARGV[4]) or '0')
local redisTime = redis.call('TIME')
local nowMS = tonumber(redisTime[1]) * 1000 + math.floor(tonumber(redisTime[2]) / 1000)
if registryExpiry <= nowMS then
  redis.call('HDEL', KEYS[4], ARGV[4])
  if redis.call('HLEN', KEYS[4]) == 0 then redis.call('DEL', KEYS[4]) end
  return redis.error_reply('agent_fence_lost')
end
local device = redis.call('GET', KEYS[2])
if not device then return redis.error_reply('device_not_found') end
local decoded = cjson.decode(device)
if (decoded.OwnerUID or '') ~= ARGV[3] or ARGV[3] == '' then
  return redis.error_reply('device_owner_mismatch')
end
local prev = redis.call('GET', KEYS[1])
if prev ~= ARGV[1] then
  decoded.Connected = false
  decoded.ConnectedNodeID = ''
  decoded.ConnectedConnID = ''
  decoded.ConnectedAt = 0
  decoded.PresenceExpiresAt = 0
  redis.call('SET', KEYS[2], cjson.encode(decoded))
end
redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
return prev
`)

// luaInstallAgentFenceIntent installs one exact reconnect intent before Claim
// waits for the short fence. Ordinary operations may finish a fence they
// already hold, but cannot grant a new token after that holder drains.
var luaInstallAgentFenceIntent = redis.NewScript(`
local device = redis.call('GET', KEYS[2])
if not device then return redis.error_reply('device_not_found') end
local decoded = cjson.decode(device)
if ARGV[2] == '' or (decoded.OwnerUID or '') ~= ARGV[2] then
  return redis.error_reply('device_owner_mismatch')
end
local current = redis.call('GET', KEYS[1])
if current then
  local ok, intent = pcall(cjson.decode, current)
  if not ok or (intent.Token or '') ~= ARGV[1] or
     (intent.OwnerUID or '') ~= ARGV[2] or
     (intent.NodeID or '') ~= ARGV[3] or
     (intent.ConnID or '') ~= ARGV[4] then
    return 0
  end
  redis.call('PEXPIRE', KEYS[1], ARGV[5])
  return 1
end
redis.call('SET', KEYS[1], cjson.encode({
  Token = ARGV[1], OwnerUID = ARGV[2], NodeID = ARGV[3], ConnID = ARGV[4]
}), 'PX', ARGV[5])
return 1
`)

var luaReleaseAgentFenceIntent = redis.NewScript(`
local current = redis.call('GET', KEYS[1])
if not current then return 0 end
local ok, intent = pcall(cjson.decode, current)
if ok and (intent.Token or '') == ARGV[1] then
  redis.call('DEL', KEYS[1])
  return 1
end
return 0
`)

// luaRegisterAgentFenceAttempt admits a token into one bounded per-device
// registry without granting the fence. An ambiguous registration is therefore
// safe to abandon: no acquire command is sent until registration is confirmed.
// Logical field expiries are pruned on every admission so refreshing the hash
// key for a live lease cannot retain abandoned tokens indefinitely.
var luaRegisterAgentFenceAttempt = redis.NewScript(`
local redisTime = redis.call('TIME')
local nowMS = tonumber(redisTime[1]) * 1000 + math.floor(tonumber(redisTime[2]) / 1000)
local entries = redis.call('HGETALL', KEYS[1])
for i = 1, #entries, 2 do
  if tonumber(entries[i + 1] or '0') <= nowMS then
    redis.call('HDEL', KEYS[1], entries[i])
  end
end
local current = tonumber(redis.call('HGET', KEYS[1], ARGV[1]) or '0')
if current > nowMS then
  redis.call('PEXPIRE', KEYS[1], ARGV[3])
  return 1
end
if redis.call('HLEN', KEYS[1]) >= tonumber(ARGV[2]) then return 0 end
redis.call('HSET', KEYS[1], ARGV[1], nowMS + tonumber(ARGV[3]))
redis.call('PEXPIRE', KEYS[1], ARGV[3])
return 1
`)

// luaAcquireAgentFenceWithIntent adds bounded reconnect priority to the
// registry-gated grant. A current holder may renew/drain, but once its token is
// gone only the exact Claim intent may create the next fence.
var luaAcquireAgentFenceWithIntent = redis.NewScript(`
local redisTime = redis.call('TIME')
local nowMS = tonumber(redisTime[1]) * 1000 + math.floor(tonumber(redisTime[2]) / 1000)
local registryExpiry = tonumber(redis.call('HGET', KEYS[2], ARGV[1]) or '0')
if registryExpiry <= nowMS then
  redis.call('HDEL', KEYS[2], ARGV[1])
  if redis.call('HLEN', KEYS[2]) == 0 then redis.call('DEL', KEYS[2]) end
  return -1
end
local current = redis.call('GET', KEYS[1])
if current == ARGV[1] then
  redis.call('PEXPIRE', KEYS[1], ARGV[2])
  redis.call('HSET', KEYS[2], ARGV[1], nowMS + tonumber(ARGV[2]))
  redis.call('PEXPIRE', KEYS[2], ARGV[3])
  return 1
end
if current then
  redis.call('HSET', KEYS[2], ARGV[1], nowMS + tonumber(ARGV[3]))
  redis.call('PEXPIRE', KEYS[2], ARGV[3])
  return 0
end
local intentRaw = redis.call('GET', KEYS[3])
local intentToken = ''
if intentRaw then
  local intentOK, intent = pcall(cjson.decode, intentRaw)
  if not intentOK then return -2 end
  intentToken = intent.Token or ''
end
if intentToken ~= '' and intentToken ~= ARGV[4] then return -2 end
if ARGV[4] ~= '' and intentToken ~= ARGV[4] then return -2 end
redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
redis.call('HSET', KEYS[2], ARGV[1], nowMS + tonumber(ARGV[2]))
redis.call('PEXPIRE', KEYS[2], ARGV[3])
if ARGV[4] ~= '' then redis.call('PEXPIRE', KEYS[3], ARGV[5]) end
return 1
`)

// Cancellation is idempotent and atomically invalidates future delayed grants
// before deleting only this token's live fence.
var luaCancelAgentFenceAcquire = redis.NewScript(`
redis.call('HDEL', KEYS[2], ARGV[1])
if redis.call('HLEN', KEYS[2]) == 0 then redis.call('DEL', KEYS[2]) end
if redis.call('GET', KEYS[1]) == ARGV[1] then
  redis.call('DEL', KEYS[1])
end
return 1
`)

var luaReleaseAgentFence = redis.NewScript(`
redis.call('HDEL', KEYS[2], ARGV[1])
if redis.call('HLEN', KEYS[2]) == 0 then redis.call('DEL', KEYS[2]) end
if redis.call('GET', KEYS[1]) == ARGV[1] then redis.call('DEL', KEYS[1]) end
return 1
`)

var luaRenewAgentFence = redis.NewScript(`
local redisTime = redis.call('TIME')
local nowMS = tonumber(redisTime[1]) * 1000 + math.floor(tonumber(redisTime[2]) / 1000)
local registryExpiry = tonumber(redis.call('HGET', KEYS[2], ARGV[1]) or '0')
if registryExpiry <= nowMS or redis.call('GET', KEYS[1]) ~= ARGV[1] then
  if registryExpiry <= nowMS then
    redis.call('HDEL', KEYS[2], ARGV[1])
    if redis.call('HLEN', KEYS[2]) == 0 then redis.call('DEL', KEYS[2]) end
  end
  return 0
end
redis.call('PEXPIRE', KEYS[1], ARGV[2])
redis.call('HSET', KEYS[2], ARGV[1], nowMS + tonumber(ARGV[2]))
redis.call('PEXPIRE', KEYS[2], ARGV[3])
return 1
`)

var luaCheckAgentFenceAndOwner = redis.NewScript(`
local redisTime = redis.call('TIME')
local nowMS = tonumber(redisTime[1]) * 1000 + math.floor(tonumber(redisTime[2]) / 1000)
local registryExpiry = tonumber(redis.call('HGET', KEYS[4], ARGV[1]) or '0')
if registryExpiry <= nowMS then
  redis.call('HDEL', KEYS[4], ARGV[1])
  if redis.call('HLEN', KEYS[4]) == 0 then redis.call('DEL', KEYS[4]) end
  return -1
end
local fence = redis.call('GET', KEYS[1])
if not fence or fence ~= ARGV[1] then return -1 end
local device = redis.call('GET', KEYS[2])
local owner = redis.call('GET', KEYS[3])
if not device or not owner or ARGV[2] == '' then return 0 end
local decoded = cjson.decode(device)
if (decoded.OwnerUID or '') ~= ARGV[2] or owner ~= ARGV[3] .. ':' .. ARGV[4] then
  return 0
end
redis.call('PEXPIRE', KEYS[1], ARGV[5])
redis.call('HSET', KEYS[4], ARGV[1], nowMS + tonumber(ARGV[5]))
redis.call('PEXPIRE', KEYS[4], ARGV[6])
return 1
`)

type redisAgentFenceLease struct {
	store            *RedisStateStore
	deviceID         string
	key              string
	registryKey      string
	token            string
	expectedOwnerUID string
	nodeID           string
	connID           string
	bound            bool
	leaseTTL         time.Duration
	renewEvery       time.Duration

	commandMu sync.Mutex
	stateMu   sync.Mutex
	lost      chan struct{}
	cause     error
	released  bool
	// cleanupDisabled is set only by the store's bounded forced-close path.
	// It prevents a later Release from touching the cloned Redis client after
	// Close has drained all in-flight lease commands and closed that client.
	cleanupDisabled bool
	stopRenew       chan struct{}
	renewDone       chan struct{}
	renewCtx        context.Context
	renewCancel     context.CancelFunc
	stopOnce        sync.Once

	releaseOnce sync.Once
	releaseHeld bool
	releaseErr  error
}

func (l *redisAgentFenceLease) Lost() <-chan struct{} {
	return l.lost
}

func (l *redisAgentFenceLease) Err() error {
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	return l.cause
}

func (l *redisAgentFenceLease) Token() string {
	return l.token
}

func (l *redisAgentFenceLease) markLost(err error) error {
	if err == nil {
		err = ErrAgentOwnershipFenceUncertain
	}
	l.stateMu.Lock()
	if l.cause == nil {
		l.cause = err
		close(l.lost)
	}
	cause := l.cause
	l.stateMu.Unlock()
	return cause
}

func (l *redisAgentFenceLease) localState() (cause error, released bool) {
	l.stateMu.Lock()
	defer l.stateMu.Unlock()
	return l.cause, l.released
}

func agentFenceUncertain(err error) error {
	if err == nil {
		return ErrAgentOwnershipFenceUncertain
	}
	return fmt.Errorf("%w: %v", ErrAgentOwnershipFenceUncertain, err)
}

func (l *redisAgentFenceLease) checkToken(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	l.commandMu.Lock()
	defer l.commandMu.Unlock()
	return l.checkTokenLocked(ctx)
}

// checkTokenLocked performs the lease's fail-closed validation and refresh.
// The caller must hold commandMu so renewal, final validation, and release
// cleanup cannot overlap on this lease object.
func (l *redisAgentFenceLease) checkTokenLocked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if cause, released := l.localState(); cause != nil {
		return cause
	} else if released {
		return ErrAgentOwnershipFenceLost
	}
	checkCtx, checkCancel := context.WithTimeout(ctx, redisAgentFenceCommandTimeout)
	var renewed int64
	var err error
	if l.bound {
		renewed, err = luaCheckAgentFenceAndOwner.Run(
			checkCtx,
			l.store.agentFenceRDB,
			[]string{l.key, rKeyDevice + l.deviceID, rKeyAgentOwner + l.deviceID, l.registryKey},
			l.token,
			l.expectedOwnerUID,
			l.nodeID,
			l.connID,
			l.leaseTTL.Milliseconds(),
			agentFenceRegistryTTL(l.leaseTTL).Milliseconds(),
		).Int64()
	} else {
		renewed, err = luaRenewAgentFence.Run(
			checkCtx,
			l.store.agentFenceRDB,
			[]string{l.key, l.registryKey},
			l.token,
			l.leaseTTL.Milliseconds(),
			agentFenceRegistryTTL(l.leaseTTL).Milliseconds(),
		).Int64()
	}
	checkCancel()
	if err != nil {
		// Release stops the renewal loop by closing stopRenew AND cancelling
		// renewCtx, so a renewal in flight at that moment fails with our own
		// cancellation. That says nothing about the fence: recording it as an
		// uncertain loss makes the lease's own Release report held=false, and
		// callers treat that as fence loss and tear down a healthy connection.
		// The renewal loop already declines to terminalize once stopping; the
		// state must not be poisoned before it gets the chance.
		if l.stopping() && errors.Is(err, context.Canceled) {
			return err
		}
		return l.markLost(agentFenceUncertain(err))
	}
	if renewed < 0 || (!l.bound && renewed != 1) {
		return l.markLost(ErrAgentOwnershipFenceLost)
	}
	if renewed != 1 {
		return l.markLost(ErrAgentOwnershipLost)
	}
	if cause, _ := l.localState(); cause != nil {
		return cause
	}
	return nil
}

func (l *redisAgentFenceLease) Check(ctx context.Context) error {
	return l.checkToken(ctx)
}

func (l *redisAgentFenceLease) checkOwner(ctx context.Context, expectedOwnerUID, nodeID, connID string) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	l.commandMu.Lock()
	defer l.commandMu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if cause, released := l.localState(); cause != nil {
		return false, cause
	} else if released {
		return false, ErrAgentOwnershipFenceLost
	}
	checkCtx, checkCancel := context.WithTimeout(ctx, redisAgentFenceCommandTimeout)
	result, err := luaCheckAgentFenceAndOwner.Run(
		checkCtx,
		l.store.agentFenceRDB,
		[]string{l.key, rKeyDevice + l.deviceID, rKeyAgentOwner + l.deviceID, l.registryKey},
		l.token,
		strings.TrimSpace(expectedOwnerUID),
		nodeID,
		connID,
		l.leaseTTL.Milliseconds(),
		agentFenceRegistryTTL(l.leaseTTL).Milliseconds(),
	).Int64()
	checkCancel()
	if err != nil {
		return false, l.markLost(agentFenceUncertain(err))
	}
	if result < 0 {
		return false, l.markLost(ErrAgentOwnershipFenceLost)
	}
	if result == 1 {
		l.bound = true
		l.expectedOwnerUID = strings.TrimSpace(expectedOwnerUID)
		l.nodeID = nodeID
		l.connID = connID
		return true, nil
	}
	return false, nil
}

func (l *redisAgentFenceLease) terminalizeRenewalError(err error) error {
	if err == nil {
		return nil
	}
	if l.Err() == nil {
		return l.markLost(agentFenceUncertain(err))
	}
	return err
}

// stopping reports whether Release/Close has already asked the renewal loop
// to stop, which makes a context cancellation this lease's own doing.
func (l *redisAgentFenceLease) stopping() bool {
	select {
	case <-l.stopRenew:
		return true
	default:
		return false
	}
}

func (l *redisAgentFenceLease) renewLoop() {
	defer close(l.renewDone)
	ticker := time.NewTicker(l.renewEvery)
	defer ticker.Stop()
	for {
		select {
		case <-l.stopRenew:
			return
		case <-ticker.C:
			// checkToken derives the Redis command timeout only after it acquires
			// commandMu. Foreground Check/Release contention therefore cannot
			// consume this renewal's budget and falsely invalidate a healthy token.
			err := l.checkToken(l.renewCtx)
			if err != nil {
				select {
				case <-l.stopRenew:
					return
				default:
				}
				err = l.terminalizeRenewalError(err)
				if errors.Is(err, ErrAgentOwnershipFenceLost) {
					slog.Warn("agent ownership fence lease lost", "device", l.deviceID)
				} else {
					slog.Warn("agent ownership fence renewal became unverifiable", "device", l.deviceID, "err", err)
				}
				return
			}
		}
	}
}

func (l *redisAgentFenceLease) Release() (bool, error) {
	return l.releaseWithContext(context.Background())
}

func (l *redisAgentFenceLease) releaseWithContext(ctx context.Context) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	l.releaseOnce.Do(func() {
		defer l.store.unregisterAgentFenceLease(l)
		l.stopOnce.Do(func() {
			close(l.stopRenew)
			l.renewCancel()
		})
		<-l.renewDone

		l.commandMu.Lock()
		// The safety proof is this post-operation token+identity+generation
		// validation, not the subsequent delete. It also refreshes the token so
		// ambiguous cleanup has a bounded availability impact.
		validationErr := l.checkTokenLocked(ctx)
		if validationErr != nil {
			l.releaseHeld = false
			l.releaseErr = validationErr
		} else {
			l.releaseHeld = true
			l.releaseErr = nil
		}

		l.stateMu.Lock()
		cleanupDisabled := l.cleanupDisabled
		l.stateMu.Unlock()
		if !cleanupDisabled {
			// Cleanup is exact-token and uses the non-retrying client. Once final
			// validation succeeded, a transport error here affects only how soon a
			// successor can acquire; it must not turn a proven held-at-end result into
			// ambiguous delivery for existing callers.
			releaseCtx, releaseCancel := context.WithTimeout(ctx, redisAgentFenceCommandTimeout)
			deleted, cleanupErr := luaReleaseAgentFence.Run(
				releaseCtx,
				l.store.agentFenceRDB,
				[]string{l.key, l.registryKey},
				l.token,
			).Int64()
			releaseCancel()
			if cleanupErr != nil {
				slog.Warn("agent ownership fence cleanup was not confirmed", "device", l.deviceID, "held_at_end", l.releaseHeld, "err", cleanupErr)
				if l.store.tryReserveAgentFenceCancelSlot() {
					_, _, retryDelay := l.store.agentFenceTimings()
					registryTTL := agentFenceRegistryTTL(l.leaseTTL)
					l.store.scheduleAgentFenceAcquireCancel(redisAgentFenceCancelTask{
						key:         l.key,
						registryKey: l.registryKey,
						token:       l.token,
						retryDelay:  retryDelay,
						deadline:    time.Now().Add(registryTTL),
					})
				}
			} else if deleted != 1 {
				slog.Debug("agent ownership fence token was already absent at cleanup", "device", l.deviceID, "held_at_end", l.releaseHeld)
			}
		}
		l.stateMu.Lock()
		l.released = true
		l.stateMu.Unlock()
		l.commandMu.Unlock()
	})
	l.stateMu.Lock()
	held, err := l.releaseHeld, l.releaseErr
	l.stateMu.Unlock()
	return held, err
}

func (s *RedisStateStore) admitAgentFenceLease(lease *redisAgentFenceLease) bool {
	s.agentFenceLifecycleMu.Lock()
	defer s.agentFenceLifecycleMu.Unlock()
	if s.agentFenceClosed {
		return false
	}
	s.agentFenceActive[lease] = struct{}{}
	return true
}

func (s *RedisStateStore) unregisterAgentFenceLease(lease *redisAgentFenceLease) {
	s.agentFenceLifecycleMu.Lock()
	if _, exists := s.agentFenceActive[lease]; exists {
		delete(s.agentFenceActive, lease)
		wake := s.agentFenceActiveWake
		s.agentFenceActiveWake = make(chan struct{})
		close(wake)
	}
	s.agentFenceLifecycleMu.Unlock()
}

func (s *RedisStateStore) waitForActiveAgentFenceLeases() {
	timer := time.NewTimer(redisAgentFenceActiveCloseTimeout)
	defer timer.Stop()
	for {
		s.agentFenceLifecycleMu.Lock()
		if len(s.agentFenceActive) == 0 {
			s.agentFenceLifecycleMu.Unlock()
			return
		}
		wake := s.agentFenceActiveWake
		s.agentFenceLifecycleMu.Unlock()
		select {
		case <-wake:
			continue
		case <-timer.C:
		}

		s.agentFenceLifecycleMu.Lock()
		leaked := make([]*redisAgentFenceLease, 0, len(s.agentFenceActive))
		for lease := range s.agentFenceActive {
			leaked = append(leaked, lease)
			delete(s.agentFenceActive, lease)
		}
		wake = s.agentFenceActiveWake
		s.agentFenceActiveWake = make(chan struct{})
		close(wake)
		s.agentFenceLifecycleMu.Unlock()
		for _, lease := range leaked {
			lease.forceStoreClose()
		}
		slog.Warn("agent fence store shutdown forced unreleased leases closed", "count", len(leaked))
		return
	}
}

// forceStoreClose ends a leaked lease without closing the cloned Redis client
// under a renewal, Check, or Release. Marking the lease lost first ensures new
// foreground calls do not start Redis work; waiting for renewDone and then
// taking commandMu drains any command that was already in flight. A later
// Release observes cleanupDisabled and cannot race the client close.
func (l *redisAgentFenceLease) forceStoreClose() {
	l.stopOnce.Do(func() {
		close(l.stopRenew)
		l.renewCancel()
	})
	l.markLost(agentFenceUncertain(errors.New("redis state store closed with unreleased fence lease")))
	<-l.renewDone
	l.commandMu.Lock()
	l.stateMu.Lock()
	l.cleanupDisabled = true
	l.stateMu.Unlock()
	l.commandMu.Unlock()
}

func (s *RedisStateStore) agentFenceTimings() (leaseTTL, renewEvery, retryDelay time.Duration) {
	leaseTTL = s.agentFenceLeaseTTL
	if leaseTTL <= 0 {
		leaseTTL = defaultRedisAgentFenceLeaseTTL
	}
	renewEvery = s.agentFenceRenewEvery
	if renewEvery <= 0 || renewEvery >= leaseTTL {
		renewEvery = leaseTTL / 3
	}
	if renewEvery <= 0 {
		renewEvery = time.Millisecond
	}
	retryDelay = s.agentFenceRetryDelay
	if retryDelay <= 0 {
		retryDelay = defaultRedisAgentFenceRetryDelay
	}
	return leaseTTL, renewEvery, retryDelay
}

func (s *RedisStateStore) acquireRedisAgentFence(ctx context.Context, deviceID string) (*redisAgentFenceLease, error) {
	return s.acquireRedisAgentFenceWithIntent(ctx, deviceID, "")
}

func (s *RedisStateStore) acquireRedisAgentFenceWithIntent(ctx context.Context, deviceID, intentToken string) (*redisAgentFenceLease, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	token, err := newAgentFenceToken()
	if err != nil {
		return nil, err
	}
	key := rKeyAgentFence + deviceID
	registryKey := rKeyAgentFenceRegistry + deviceID
	intentKey := rKeyAgentFenceIntent + deviceID
	leaseTTL, renewEvery, retryDelay := s.agentFenceTimings()
	registryTTL := agentFenceRegistryTTL(leaseTTL)
	if err := s.reserveAgentFenceCancelSlot(ctx); err != nil {
		return nil, err
	}
	registered, err := luaRegisterAgentFenceAttempt.Run(
		ctx,
		s.agentFenceRDB,
		[]string{registryKey},
		token,
		redisAgentFenceRegistryMaxFields,
		registryTTL.Milliseconds(),
	).Int64()
	s.releaseAgentFenceCancelSlot()
	if err != nil {
		// Registration alone cannot grant a fence. A lost reply is safe to
		// abandon, and its one bounded hash field expires without cleanup.
		return nil, fmt.Errorf("register agent fence attempt: %w", err)
	}
	if registered != 1 {
		if registered == 0 {
			return nil, ErrStateCapacityExceeded
		}
		return nil, fmt.Errorf("register agent fence attempt: invalid outcome %d", registered)
	}
	newLease := func() *redisAgentFenceLease {
		renewCtx, renewCancel := context.WithCancel(context.Background())
		return &redisAgentFenceLease{
			store:       s,
			deviceID:    deviceID,
			key:         key,
			registryKey: registryKey,
			token:       token,
			leaseTTL:    leaseTTL,
			renewEvery:  renewEvery,
			lost:        make(chan struct{}),
			stopRenew:   make(chan struct{}),
			renewDone:   make(chan struct{}),
			renewCtx:    renewCtx,
			renewCancel: renewCancel,
		}
	}
	for {
		// Reserve bounded cleanup capacity before sending the sole no-retry
		// acquire command. If its reply is ambiguous, ownership of this slot is
		// transferred to a fixed cleanup worker; Redis outages therefore exert
		// backpressure instead of spawning an unbounded goroutine per reconnect.
		if err := s.reserveAgentFenceCancelSlot(ctx); err != nil {
			s.cleanupRegisteredAgentFenceAttempt(ctx, key, registryKey, token, leaseTTL, retryDelay)
			return nil, err
		}
		outcome, err := luaAcquireAgentFenceWithIntent.Run(
			ctx,
			s.agentFenceRDB,
			[]string{key, registryKey, intentKey},
			token,
			leaseTTL.Milliseconds(),
			registryTTL.Milliseconds(),
			intentToken,
			agentFenceIntentTTL().Milliseconds(),
		).Int64()
		if err != nil {
			_, cancelErr := s.cancelAmbiguousAgentFenceAcquireReserved(ctx, key, registryKey, token, leaseTTL, retryDelay)
			if cancelErr != nil {
				return nil, fmt.Errorf("acquire agent fence: %w", errors.Join(err, fmt.Errorf("cancel uncertain: %w", cancelErr)))
			}
			return nil, fmt.Errorf("acquire agent fence: %w", err)
		}
		switch outcome {
		case 1:
			lease := newLease()
			if !s.admitAgentFenceLease(lease) {
				_, cancelErr := s.cancelAmbiguousAgentFenceAcquireReserved(ctx, key, registryKey, token, leaseTTL, retryDelay)
				if cancelErr != nil {
					return nil, fmt.Errorf("redis state store closed (granted fence cleanup uncertain: %v)", cancelErr)
				}
				return nil, errors.New("redis state store closed")
			}
			s.releaseAgentFenceCancelSlot()
			go lease.renewLoop()
			return lease, nil
		case -1:
			s.releaseAgentFenceCancelSlot()
			return nil, ErrAgentOwnershipFenceUncertain
		case -2:
			s.releaseAgentFenceCancelSlot()
			s.cleanupRegisteredAgentFenceAttempt(ctx, key, registryKey, token, leaseTTL, retryDelay)
			return nil, ErrAgentOwnershipLost
		case 0:
			s.releaseAgentFenceCancelSlot()
			// A different token owns the short fence. Wait and retry this same
			// attempt token. The Lua operation also makes a deliberately repeated
			// command idempotent, while the Redis client itself never retries.
		default:
			s.releaseAgentFenceCancelSlot()
			// A script can return only {-1,0,1}. Treat any injected/corrupt reply
			// as uncertain and invalidate its registry field before
			// returning. Re-reserve a slot because the definite result path above
			// already released the command's reservation.
			if reserveErr := s.reserveAgentFenceCancelSlot(ctx); reserveErr != nil {
				return nil, fmt.Errorf("acquire agent fence: invalid outcome %d (cancel admission: %v)", outcome, reserveErr)
			}
			_, cancelErr := s.cancelAmbiguousAgentFenceAcquireReserved(ctx, key, registryKey, token, leaseTTL, retryDelay)
			if cancelErr != nil {
				return nil, fmt.Errorf("acquire agent fence: invalid outcome %d (cancel uncertain: %v)", outcome, cancelErr)
			}
			return nil, fmt.Errorf("acquire agent fence: invalid outcome %d", outcome)
		}
		timer := time.NewTimer(retryDelay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			s.cleanupRegisteredAgentFenceAttempt(ctx, key, registryKey, token, leaseTTL, retryDelay)
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (s *RedisStateStore) cleanupRegisteredAgentFenceAttempt(callerCtx context.Context, key, registryKey, token string, leaseTTL, retryDelay time.Duration) {
	// This runs on setup failure and must not extend the caller's end-to-end
	// connect budget. Transfer the exact-token cleanup to the existing bounded
	// worker pool when the caller is already cancelled; the registry field has
	// its own logical expiry if cleanup admission is saturated.
	if !s.tryReserveAgentFenceCancelSlot() {
		slog.Warn("registered agent fence cleanup admission failed")
		return
	}
	if _, err := s.cancelAmbiguousAgentFenceAcquireReserved(callerCtx, key, registryKey, token, leaseTTL, retryDelay); err != nil {
		slog.Warn("registered agent fence cleanup was not confirmed", "err", err)
	}
}

func agentFenceRegistryTTL(leaseTTL time.Duration) time.Duration {
	if leaseTTL <= 0 {
		leaseTTL = defaultRedisAgentFenceLeaseTTL
	}
	// Cover the token lifetime, complete connection-setup budget, and one Redis
	// command uncertainty window. Logical field expiry is checked inside every
	// grant/renew script, even while another live field refreshes the hash key.
	return leaseTTL + agentConnectSetupBudget + redisAgentFenceCommandTimeout
}

func (s *RedisStateStore) reserveAgentFenceCancelSlot(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case <-s.agentFenceCancelStop:
		return errors.New("redis state store closed")
	case s.agentFenceCancelSlots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	s.agentFenceLifecycleMu.Lock()
	defer s.agentFenceLifecycleMu.Unlock()
	if s.agentFenceClosed {
		<-s.agentFenceCancelSlots
		return errors.New("redis state store closed")
	}
	s.agentFenceCleanupWG.Add(1)
	return nil
}

func (s *RedisStateStore) releaseAgentFenceCancelSlot() {
	<-s.agentFenceCancelSlots
	s.agentFenceCleanupWG.Done()
}

func (s *RedisStateStore) tryReserveAgentFenceCancelSlot() bool {
	select {
	case s.agentFenceCancelSlots <- struct{}{}:
	default:
		return false
	}
	s.agentFenceLifecycleMu.Lock()
	defer s.agentFenceLifecycleMu.Unlock()
	if s.agentFenceClosed {
		<-s.agentFenceCancelSlots
		return false
	}
	s.agentFenceCleanupWG.Add(1)
	return true
}

// cancelAmbiguousAgentFenceAcquire is used by focused tests and any future
// caller that did not reserve cleanup capacity before its acquire command.
func (s *RedisStateStore) cancelAmbiguousAgentFenceAcquire(callerCtx context.Context, key, registryKey, token string, leaseTTL, retryDelay time.Duration) (bool, error) {
	if err := s.reserveAgentFenceCancelSlot(callerCtx); err != nil {
		return false, err
	}
	return s.cancelAmbiguousAgentFenceAcquireReserved(callerCtx, key, registryKey, token, leaseTTL, retryDelay)
}

// cancelAmbiguousAgentFenceAcquireReserved consumes one already-reserved
// cleanup slot. It releases the slot after a confirmed synchronous invalidation,
// or transfers it to the fixed worker pool when confirmation is unavailable.
// The caller must not release the slot after calling this method.
func (s *RedisStateStore) cancelAmbiguousAgentFenceAcquireReserved(callerCtx context.Context, key, registryKey, token string, leaseTTL, retryDelay time.Duration) (bool, error) {
	if retryDelay <= 0 {
		retryDelay = defaultRedisAgentFenceRetryDelay
	}
	registryTTL := agentFenceRegistryTTL(leaseTTL)
	budget := redisAgentFenceCommandTimeout
	if callerCtx != nil {
		if callerCtx.Err() != nil {
			budget = 0
		} else if deadline, ok := callerCtx.Deadline(); ok {
			if remaining := time.Until(deadline); remaining < budget {
				budget = remaining
			}
		}
	}
	var syncErr error = context.DeadlineExceeded
	if budget > 0 {
		cancelParent := callerCtx
		if cancelParent == nil {
			cancelParent = context.Background()
		}
		cancelCtx, cancel := context.WithTimeout(cancelParent, budget)
		confirmed, err := luaCancelAgentFenceAcquire.Run(
			cancelCtx,
			s.agentFenceRDB,
			[]string{key, registryKey},
			token,
		).Int64()
		cancel()
		if err == nil && confirmed == 1 {
			s.releaseAgentFenceCancelSlot()
			return true, nil
		}
		if err == nil {
			err = fmt.Errorf("invalid cancel outcome %d", confirmed)
		}
		syncErr = err
	}
	s.scheduleAgentFenceAcquireCancel(redisAgentFenceCancelTask{
		key:         key,
		registryKey: registryKey,
		token:       token,
		retryDelay:  retryDelay,
		deadline:    time.Now().Add(registryTTL),
	})
	return false, syncErr
}

func (s *RedisStateStore) scheduleAgentFenceAcquireCancel(task redisAgentFenceCancelTask) {
	s.agentFenceLifecycleMu.Lock()
	defer s.agentFenceLifecycleMu.Unlock()
	if s.agentFenceClosed {
		s.releaseAgentFenceCancelSlot()
		return
	}
	s.agentFenceCancelOnce.Do(func() {
		s.agentFenceCancelWG.Add(redisAgentFenceCancelWorkers)
		for range redisAgentFenceCancelWorkers {
			go func() {
				defer s.agentFenceCancelWG.Done()
				s.agentFenceCancelWorker()
			}()
		}
	})
	// Queue capacity equals the cleanup-slot cap. Every queued or executing task
	// owns a slot, so this send cannot exceed the hard bound.
	select {
	case s.agentFenceCancelQueue <- task:
	default:
		// Slot accounting makes this unreachable; fail closed without blocking a
		// setup goroutine if a future change violates that invariant.
		s.releaseAgentFenceCancelSlot()
		slog.Error("agent fence cleanup queue capacity invariant violated")
	}
}

func (s *RedisStateStore) agentFenceCancelWorker() {
	for {
		select {
		case <-s.agentFenceCancelStop:
			s.discardQueuedAgentFenceCancelTasks()
			return
		case task := <-s.agentFenceCancelQueue:
			s.runAgentFenceCancelTask(task)
			s.releaseAgentFenceCancelSlot()
		}
	}
}

func (s *RedisStateStore) discardQueuedAgentFenceCancelTasks() {
	for {
		select {
		case <-s.agentFenceCancelQueue:
			s.releaseAgentFenceCancelSlot()
		default:
			return
		}
	}
}

func (s *RedisStateStore) runAgentFenceCancelTask(task redisAgentFenceCancelTask) {
	delay := task.retryDelay
	if delay <= 0 {
		delay = defaultRedisAgentFenceRetryDelay
	}
	for {
		startedInDrain := false
		select {
		case <-s.agentFenceCancelDrain:
			startedInDrain = true
		default:
		}
		select {
		case <-s.agentFenceCancelStop:
			return
		default:
		}
		if time.Now().After(task.deadline) {
			return
		}
		cancelCtx, cancel := context.WithTimeout(context.Background(), redisAgentFenceCommandTimeout)
		var confirmed int64
		var err error
		if task.intentKey != "" {
			confirmed, err = luaReleaseAgentFenceIntent.Run(
				cancelCtx,
				s.agentFenceRDB,
				[]string{task.intentKey},
				task.intentToken,
			).Int64()
		} else {
			confirmed, err = luaCancelAgentFenceAcquire.Run(
				cancelCtx,
				s.agentFenceRDB,
				[]string{task.key, task.registryKey},
				task.token,
			).Int64()
		}
		cancel()
		if err == nil && (confirmed == 1 || (task.intentKey != "" && !task.waitForIntent && confirmed == 0)) {
			return
		}
		select {
		case <-s.agentFenceCancelStop:
			return
		default:
		}
		if startedInDrain {
			// Close gives each admitted task one bounded no-retry cleanup attempt,
			// then proceeds; it never races the client close with that command.
			return
		}
		select {
		case <-s.agentFenceCancelDrain:
			// The attempt above began before drain mode. Make one immediate final
			// attempt under the shutdown bound.
			continue
		default:
		}
		remaining := time.Until(task.deadline)
		if remaining <= 0 {
			return
		}
		if delay > remaining {
			delay = remaining
		}
		timer := time.NewTimer(delay)
		select {
		case <-s.agentFenceCancelStop:
			if !timer.Stop() {
				<-timer.C
			}
			return
		case <-s.agentFenceCancelDrain:
			if !timer.Stop() {
				<-timer.C
			}
			continue
		case <-timer.C:
		}
		if delay < time.Second {
			delay *= 2
			if delay > time.Second {
				delay = time.Second
			}
		}
	}
}

func (s *RedisStateStore) AcquireAgentOwnershipFence(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID string) (AgentOwnershipFenceLease, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	lease, err := s.acquireRedisAgentFence(ctx, deviceID)
	if err != nil {
		return nil, false, err
	}
	valid, err := lease.checkOwner(ctx, expectedOwnerUID, nodeID, connID)
	if err != nil || !valid {
		_, releaseErr := lease.Release()
		if err != nil {
			return nil, false, err
		}
		if releaseErr != nil {
			return nil, false, releaseErr
		}
		return nil, false, nil
	}
	return lease, true, nil
}

func (s *RedisStateStore) GetAgentOwner(ctx context.Context, deviceID string) (string, string, bool, error) {
	key := rKeyAgentOwner + deviceID
	raw, err := s.rdb.Get(ctx, key).Result()
	if err != nil {
		if err == redis.Nil {
			return "", "", false, nil
		}
		return "", "", false, fmt.Errorf("get agent owner: %w", err)
	}
	parts := strings.SplitN(raw, ":", 2)
	if len(parts) == 2 {
		return parts[0], parts[1], true, nil
	}
	return raw, "", true, nil
}

func (s *RedisStateStore) CheckAgentOwnership(ctx context.Context, deviceID, expectedOwnerUID, nodeID, connID string) (bool, error) {
	const checkScript = `
		local device = redis.call('GET', KEYS[1])
		if not device then return 0 end
		local decoded = cjson.decode(device)
		if ARGV[1] == '' or (decoded.OwnerUID or '') ~= ARGV[1] then return 0 end
		local lease = redis.call('GET', KEYS[2])
		if not lease or lease ~= ARGV[2] then return 0 end
		return 1
	`
	valid, err := s.rdb.Eval(ctx, checkScript,
		[]string{rKeyDevice + deviceID, rKeyAgentOwner + deviceID},
		strings.TrimSpace(expectedOwnerUID), nodeID+":"+connID,
	).Int64()
	if err != nil {
		return false, fmt.Errorf("check agent ownership: %w", err)
	}
	return valid == 1, nil
}

func (s *RedisStateStore) RenewAgentOwnership(ctx context.Context, deviceID, nodeID, connID string, ttl time.Duration) (bool, error) {
	key := rKeyAgentOwner + deviceID
	expected := nodeID + ":" + connID
	// Only renew (extend TTL) if the current value matches the expected owner.
	const renewScript = `
		if redis.call('GET', KEYS[1]) == ARGV[1] then
			redis.call('PEXPIRE', KEYS[1], ARGV[2])
			return 1
		end
		return 0
	`
	ttlMS := ttl.Milliseconds()
	if ttlMS <= 0 {
		ttlMS = 60000
	}
	result, err := s.rdb.Eval(ctx, renewScript, []string{key}, expected, ttlMS).Int64()
	if err != nil {
		return false, fmt.Errorf("renew agent ownership: %w", err)
	}
	return result == 1, nil
}

func (s *RedisStateStore) ReleaseAgentOwnership(ctx context.Context, deviceID, nodeID, connID string) error {
	key := rKeyAgentOwner + deviceID
	expected := nodeID + ":" + connID
	const releaseScript = `
		if redis.call('GET', KEYS[1]) == ARGV[1] then
			redis.call('DEL', KEYS[1])
		end
		return 1
	`
	return s.rdb.Eval(ctx, releaseScript, []string{key}, expected).Err()
}

func (s *RedisStateStore) CountDevicesByOwner(ctx context.Context, ownerUID string) (int, error) {
	n, err := s.rdb.SCard(ctx, rKeyDeviceOwnerIdx+ownerUID).Result()
	return int(n), err
}

func (s *RedisStateStore) CountDevices(ctx context.Context) (int, error) {
	return countExcludingIndex(ctx, s.rdb, rKeyDevice)
}

// updateDeviceFieldOwnedBy is updateDeviceField restricted to the device's
// current owning generation. The owner key is WATCHed alongside the device
// key and re-read inside the transaction, so an ownership change between the
// check and the write aborts the transaction instead of letting a superseded
// generation commit. Missing ownership is a definite refusal: production
// claims the generation before this call, so absence means that lease expired
// or was released and the presence write must not make it look live again.
func (s *RedisStateStore) updateDeviceFieldOwnedBy(
	ctx context.Context,
	deviceID string,
	expectedOwner string,
	fn func(*deviceRecord) bool,
) error {
	key := rKeyDevice + deviceID
	ownerKey := rKeyAgentOwner + deviceID
	for range 3 {
		err := s.rdb.Watch(ctx, func(tx *redis.Tx) error {
			owner, err := tx.Get(ctx, ownerKey).Result()
			switch {
			case errors.Is(err, redis.Nil):
				return ErrAgentOwnershipLost
			case err != nil:
				return err
			case owner != expectedOwner:
				return ErrAgentOwnershipLost
			}
			data, err := tx.Get(ctx, key).Bytes()
			if errors.Is(err, redis.Nil) {
				return ErrAgentOwnershipLost
			}
			if err != nil {
				return err
			}
			var dev deviceRecord
			if err := json.Unmarshal(data, &dev); err != nil {
				return err
			}
			if !fn(&dev) {
				return nil
			}
			out, err := json.Marshal(dev)
			if err != nil {
				return err
			}
			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.Set(ctx, key, out, 0)
				return nil
			})
			return err
		}, key, ownerKey)
		if errors.Is(err, redis.TxFailedErr) {
			continue // device or ownership changed between WATCH and EXEC, retry
		}
		return err
	}
	return fmt.Errorf("update device %s: too much contention", deviceID)
}

// updateDeviceField is a helper that reads-modifies-writes a device record
// using WATCH/MULTI/EXEC for optimistic locking so concurrent mutations
// (e.g. presence heartbeats vs identity-key updates) cannot silently
// overwrite each other.
func (s *RedisStateStore) updateDeviceField(ctx context.Context, deviceID string, fn func(*deviceRecord) bool) error {
	key := rKeyDevice + deviceID
	for range 3 {
		err := s.rdb.Watch(ctx, func(tx *redis.Tx) error {
			data, err := tx.Get(ctx, key).Bytes()
			if errors.Is(err, redis.Nil) {
				return nil
			}
			if err != nil {
				return err
			}
			var dev deviceRecord
			if err := json.Unmarshal(data, &dev); err != nil {
				return err
			}
			if !fn(&dev) {
				return nil
			}
			out, err := json.Marshal(dev)
			if err != nil {
				return err
			}
			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.Set(ctx, key, out, 0)
				return nil
			})
			return err
		}, key)
		if errors.Is(err, redis.TxFailedErr) {
			continue // key changed between WATCH and EXEC, retry
		}
		return err
	}
	return fmt.Errorf("redis: updateDeviceField: too many retries for %s", deviceID)
}

// ── Sessions ─────────────────────────────────────────────────────────

// Lua: create session only if key does not exist. Returns 1 if created, 0 if exists.
var luaCreateSession = redis.NewScript(`
local key = KEYS[1]
if redis.call('EXISTS', key) == 1 then return 0 end
local function keyType(indexKey)
  local value = redis.call('TYPE', indexKey)
  if type(value) == 'table' then return value.ok end
  return value
end
for i=2,3 do
  local indexType = keyType(KEYS[i])
  if indexType ~= 'none' and indexType ~= 'set' then return redis.error_reply('session_index_corrupt') end
end
if ARGV[2] ~= '' and redis.call('SCARD', KEYS[2]) >= (tonumber(ARGV[5]) or 0) then
  return redis.error_reply('device_retained_limit_exceeded')
end
if ARGV[2] ~= '' and ARGV[4] ~= '' and redis.call('SCARD', KEYS[3]) >= (tonumber(ARGV[6]) or 0) then
  return redis.error_reply('requester_retained_limit_exceeded')
end
redis.call('SET', key, ARGV[1])
if ARGV[2] ~= '' then
  redis.call('SADD', KEYS[2], ARGV[3])
end
if ARGV[2] ~= '' and ARGV[4] ~= '' then redis.call('SADD', KEYS[3], ARGV[3]) end
return 1
`)

func (s *RedisStateStore) CreateSession(ctx context.Context, sess *sessionState) (bool, error) {
	if sess == nil || sess.SessionID == "" {
		return false, nil
	}
	next := cloneSessionState(sess)
	if next.Version <= 0 {
		next.Version = 1
	}
	data, err := json.Marshal(next)
	if err != nil {
		return false, err
	}
	devIdxKey := rKeySessionDevIdx + next.DeviceID
	if next.DeviceID == "" {
		devIdxKey = ""
	}
	keys := []string{rKeySession + sess.SessionID}
	if devIdxKey != "" {
		keys = append(keys, devIdxKey)
	} else {
		keys = append(keys, "__noop__")
	}
	keys = append(keys, requesterSessionIndexKey(next.DeviceID, next.RequesterUID))
	result, err := luaCreateSession.Run(ctx, s.rdb, keys, data, next.DeviceID, next.SessionID, next.RequesterUID,
		maxRetainedSessionsPerDevice, maxRetainedSessionsPerRequesterDevice).Int64()
	if err != nil {
		if strings.Contains(err.Error(), "device_retained_limit_exceeded") {
			return false, ErrDeviceRetainedSessionLimitExceeded
		}
		if strings.Contains(err.Error(), "requester_retained_limit_exceeded") {
			return false, ErrRequesterRetainedSessionLimitExceeded
		}
		if strings.Contains(err.Error(), "session_index_corrupt") {
			return false, ErrStateCapacityExceeded
		}
		return false, err
	}
	return result == 1, nil
}

var luaCreateSessionWithRequesterLimit = redis.NewScript(`
local sessionKey = KEYS[1]
local deviceIndexKey = KEYS[2]
local requesterIndexKey = KEYS[3]
local data = ARGV[1]
local deviceID = ARGV[2]
local sessionID = ARGV[3]
local requesterUID = ARGV[4]
local maxActive = tonumber(ARGV[5]) or 0
local maxRetainedDevice = tonumber(ARGV[6]) or 0
local newSessionIsActive = ARGV[7] == '1'
local sessionKeyPrefix = ARGV[8]
local clientInstanceID = ARGV[9] or ''
local maxRetainedRequester = tonumber(ARGV[10]) or 0
local terminalAt = tonumber(ARGV[11]) or 0
local indexesReconciled = ARGV[12] == '1'

if redis.call('EXISTS', sessionKey) == 1 then return {0} end
local function keyType(key)
  local value = redis.call('TYPE', key)
  if type(value) == 'table' then return value.ok end
  return value
end
for _, indexKey in ipairs({deviceIndexKey, requesterIndexKey}) do
  local indexType = keyType(indexKey)
  if indexType ~= 'none' and indexType ~= 'set' then return redis.error_reply('session_index_corrupt') end
end
local function isActive(session)
  if not session or (session.DeviceID or '') == '' or (session.RequesterUID or '') == '' then return false end
  local status = session.Status or ''
  return status ~= 'cancelled' and status ~= 'agent_error' and status ~= 'handshake_failed'
end

-- The common path uses SCARD for the device-wide retained cap and only
-- decodes this requester's bounded retained index. At the device cap (or if
-- the requester index is oversized), Go performs one bounded device repair and
-- retries with indexesReconciled=true; the retry either observes freed orphan
-- slots or returns the corresponding hard limit.
local retainedDevice = 0
if deviceID ~= '' then retainedDevice = redis.call('SCARD', deviceIndexKey) end
if maxRetainedDevice > 0 and retainedDevice >= maxRetainedDevice then
  if not indexesReconciled then return redis.error_reply('device_session_index_reconcile_required') end
  return redis.error_reply('device_retained_limit_exceeded')
end
local retainedCard = 0
if deviceID ~= '' and requesterUID ~= '' then
  retainedCard = redis.call('SCARD', requesterIndexKey)
end
if maxRetainedRequester > 0 and retainedCard > maxRetainedRequester then
  if not indexesReconciled then return redis.error_reply('requester_session_index_reconcile_required') end
  return redis.error_reply('requester_retained_limit_exceeded')
end

local retainedRequester = 0
local activeCount = 0
local exact = {}
local legacy = {}
local seen = {}
local removeRequester = {}
local removeMissing = {}
local valid = {}
local function inspectRequesterSession(indexedSessionID)
  if seen[indexedSessionID] then return nil end
  seen[indexedSessionID] = true
  local indexedRaw = redis.call('GET', sessionKeyPrefix .. indexedSessionID)
  if not indexedRaw then
    table.insert(removeRequester, indexedSessionID)
    table.insert(removeMissing, indexedSessionID)
    return nil
  end
  local ok, indexedSession = pcall(cjson.decode, indexedRaw)
  if not ok or type(indexedSession) ~= 'table' then return 'session_record_corrupt' end
  if (indexedSession.SessionID or '') ~= indexedSessionID then return 'session_record_corrupt' end
  if (indexedSession.DeviceID or '') ~= deviceID or (indexedSession.RequesterUID or '') ~= requesterUID then
    return 'requester_session_index_mismatch'
  end
  if redis.call('SISMEMBER', deviceIndexKey, indexedSessionID) == 0 then
    return 'device_session_index_incomplete'
  end
  table.insert(valid, {id=indexedSessionID, session=indexedSession})
  retainedRequester = retainedRequester + 1
  if isActive(indexedSession) then
    activeCount = activeCount + 1
    local indexedInstance = indexedSession.ClientInstanceID or ''
    if clientInstanceID ~= '' and indexedInstance == clientInstanceID then
      table.insert(exact, {id=indexedSessionID, session=indexedSession})
    elseif clientInstanceID ~= '' and indexedInstance == '' then
      table.insert(legacy, {id=indexedSessionID, session=indexedSession})
    end
  end
  return nil
end
if deviceID ~= '' and requesterUID ~= '' then
  for _, indexedSessionID in ipairs(redis.call('SMEMBERS', requesterIndexKey)) do
    local inspectErr = inspectRequesterSession(indexedSessionID)
    if inspectErr then return redis.error_reply(inspectErr) end
  end
end
if maxRetainedRequester > 0 and deviceID ~= '' and requesterUID ~= '' and retainedRequester >= maxRetainedRequester then
  return redis.error_reply('requester_retained_limit_exceeded')
end

local selected = {}
local selectedIDs = {}
if newSessionIsActive and maxActive > 0 and activeCount >= maxActive and clientInstanceID ~= '' then
  local function older(a, b)
    local au = tonumber(a.session.UpdatedAt) or 0
    local bu = tonumber(b.session.UpdatedAt) or 0
    if au == bu then
      local ac = tonumber(a.session.CreatedAt) or 0
      local bc = tonumber(b.session.CreatedAt) or 0
      if ac == bc then return a.id < b.id end
      return ac < bc
    end
    return au < bu
  end
  -- Multiple tabs from one official-client installation may legitimately
  -- share an instance id. Keep them all below the ceiling; under pressure,
  -- retire only the minimum oldest exact matches needed for this admission.
  table.sort(exact, older)
  local exactIndex = 1
  while activeCount >= maxActive and exactIndex <= #exact do
    local item = exact[exactIndex]
    selected[item.id] = item.session
    table.insert(selectedIDs, item.id)
    activeCount = activeCount - 1
    exactIndex = exactIndex + 1
  end
  -- Pre-client-instance records are a migration-only fallback. They are
  -- considered only after every exact-instance candidate needed by pressure.
  table.sort(legacy, function(a, b)
    return older(a, b)
  end)
  local i = 1
  while activeCount >= maxActive and i <= #legacy do
    local item = legacy[i]
    selected[item.id] = item.session
    table.insert(selectedIDs, item.id)
    activeCount = activeCount - 1
    i = i + 1
  end
end
if newSessionIsActive and maxActive > 0 and activeCount >= maxActive then
  return redis.error_reply('session_limit_exceeded')
end

-- All validation and cap checks precede the first mutation. Redis does not
-- roll prior writes back when a Lua runtime error occurs.
for _, indexedSessionID in ipairs(removeRequester) do
  redis.call('SREM', requesterIndexKey, indexedSessionID)
end
for _, indexedSessionID in ipairs(removeMissing) do redis.call('SREM', deviceIndexKey, indexedSessionID) end
for _, item in ipairs(valid) do
  redis.call('SADD', requesterIndexKey, item.id)
end
for _, selectedID in ipairs(selectedIDs) do
  local old = selected[selectedID]
	local selectedTerminalAt = terminalAt
	local oldUpdatedAt = tonumber(old.UpdatedAt) or 0
	if selectedTerminalAt < oldUpdatedAt then selectedTerminalAt = oldUpdatedAt end
	local oldCancelledAt = tonumber(old.CancelledAt) or 0
	if selectedTerminalAt < oldCancelledAt then selectedTerminalAt = oldCancelledAt end
	local oldConfirmedAt = tonumber(old.CancelConfirmedAt) or 0
	if selectedTerminalAt < oldConfirmedAt then selectedTerminalAt = oldConfirmedAt end
  old.Status = 'cancelled'
  old.LastError = ''
  old.UpdatedAt = selectedTerminalAt
  old.CancelledAt = selectedTerminalAt
  old.SupersededBySessionID = sessionID
  local oldVersion = tonumber(old.Version) or 0
  if oldVersion <= 0 then oldVersion = 1 end
  old.Version = oldVersion + 1
  redis.call('SET', sessionKeyPrefix .. selectedID, cjson.encode(old))
end
local candidate = cjson.decode(data)
if #selectedIDs > 0 then candidate.SupersededSessionIDs = selectedIDs end
data = cjson.encode(candidate)
redis.call('SET', sessionKey, data)
if deviceID ~= '' then
  redis.call('SADD', deviceIndexKey, sessionID)
  if requesterUID ~= '' then redis.call('SADD', requesterIndexKey, sessionID) end
end
local response = {1}
for _, selectedID in ipairs(selectedIDs) do table.insert(response, selectedID) end
return response
`)

func (s *RedisStateStore) CreateSessionWithRequesterLimit(ctx context.Context, sess *sessionState, maxActive int) (bool, error) {
	created, _, err := s.CreateSessionWithRequesterLimitAndSupersession(ctx, sess, maxActive, maxRetainedSessionsPerRequesterDevice)
	return created, err
}

func (s *RedisStateStore) CreateSessionWithRequesterLimitAndSupersession(ctx context.Context, sess *sessionState, maxActive, maxRetainedRequester int) (bool, []string, error) {
	if sess == nil || sess.SessionID == "" {
		return false, nil, nil
	}
	next := cloneSessionState(sess)
	if next.Version <= 0 {
		next.Version = 1
	}
	next.AdmissionAttemptID = randomAttemptNonce()
	data, err := json.Marshal(next)
	if err != nil {
		return false, nil, err
	}
	deviceIndexKey := rKeySessionDevIdx + next.DeviceID
	if next.DeviceID == "" {
		deviceIndexKey = "__noop__"
	}
	activeArg := "0"
	if sessionConsumesRequesterSlot(next) {
		activeArg = "1"
	}
	runAdmission := func(runCtx context.Context, reconciled bool) (any, error) {
		reconciledArg := "0"
		if reconciled {
			reconciledArg = "1"
		}
		return luaCreateSessionWithRequesterLimit.Run(runCtx, s.agentFenceRDB,
			[]string{rKeySession + next.SessionID, deviceIndexKey, requesterSessionIndexKey(next.DeviceID, next.RequesterUID)},
			data, next.DeviceID, next.SessionID, next.RequesterUID, maxActive, maxRetainedSessionsPerDevice, activeArg, rKeySession,
			next.ClientInstanceID, maxRetainedRequester, next.UpdatedAt, reconciledArg,
		).Result()
	}
	result, err := runAdmission(ctx, false)
	if err != nil && sessionAdmissionNeedsIndexRepair(err) {
		// Keep the Lua admission scan bounded. Repair only this device's bounded
		// legacy/orphaned derived sets outside the transaction, then retry the
		// atomic admission once; a request path never performs a global SCAN and
		// canonical records/events are never deleted by reconciliation.
		recoveryCtx, recoveryCancel := context.WithTimeout(context.Background(), redisSessionOutcomeReadTimeout)
		reconcileErr := s.reconcileSessionIndexesForAdmission(recoveryCtx, next.DeviceID, next.RequesterUID, maxRetainedRequester)
		recoveryCancel()
		if reconcileErr == nil {
			result, err = runAdmission(ctx, true)
		} else {
			return false, nil, reconcileErr
		}
	}
	if err != nil {
		if strings.Contains(err.Error(), "requester_retained_limit_exceeded") {
			return false, nil, ErrRequesterRetainedSessionLimitExceeded
		}
		if strings.Contains(err.Error(), "device_retained_limit_exceeded") {
			return false, nil, ErrDeviceRetainedSessionLimitExceeded
		}
		if strings.Contains(err.Error(), "session_limit_exceeded") {
			return false, nil, ErrSessionLimitExceeded
		}
		if strings.Contains(err.Error(), "session_index_corrupt") || strings.Contains(err.Error(), "session_record_corrupt") {
			return false, nil, ErrStateCapacityExceeded
		}
		if sessionAdmissionNeedsIndexRepair(err) {
			return false, nil, ErrStateCapacityExceeded
		}
		// A timeout/lost reply may follow a fully committed Lua transaction.
		// Recover only our exact attempt marker; a concurrent/preexisting record
		// cannot be mistaken for this admission.
		recoveryCtx, recoveryCancel := context.WithTimeout(context.Background(), redisSessionOutcomeReadTimeout)
		recovered, found, readErr := s.GetSession(recoveryCtx, next.SessionID)
		recoveryCancel()
		if readErr == nil && found && recovered != nil && recovered.AdmissionAttemptID == next.AdmissionAttemptID {
			return true, append([]string(nil), recovered.SupersededSessionIDs...), nil
		}
		return false, nil, err
	}
	values, ok := result.([]interface{})
	if !ok || len(values) == 0 {
		return false, nil, fmt.Errorf("redis: unexpected session admission reply: %v", result)
	}
	createdFlag, ok := values[0].(int64)
	if !ok {
		return false, nil, fmt.Errorf("redis: invalid session admission reply: %v", result)
	}
	superseded := make([]string, 0, len(values)-1)
	for _, value := range values[1:] {
		id, ok := value.(string)
		if !ok || id == "" {
			return false, nil, fmt.Errorf("redis: invalid superseded session reply: %v", result)
		}
		superseded = append(superseded, id)
	}
	return createdFlag == 1, superseded, nil
}

func sessionAdmissionNeedsIndexRepair(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.Contains(message, "device_session_index_reconcile_required") ||
		strings.Contains(message, "requester_session_index_reconcile_required") ||
		strings.Contains(message, "requester_session_index_mismatch") ||
		strings.Contains(message, "device_session_index_incomplete") ||
		strings.Contains(message, "session_index_oversized")
}

var luaReconcileRequesterSessionIndexesForAdmission = redis.NewScript(`
local deviceIndexKey = KEYS[1]
local requesterIndexKey = KEYS[2]
local deviceID = ARGV[1]
local requesterUID = ARGV[2]
local maxDevice = tonumber(ARGV[3]) or 0
local maxRequester = tonumber(ARGV[4]) or 0
local requesterScanBound = tonumber(ARGV[5]) or 0
local sessionKeyPrefix = ARGV[6]

local function keyType(key)
  local value = redis.call('TYPE', key)
  if type(value) == 'table' then return value.ok end
  return value
end
for i=1,2 do
  local indexType = keyType(KEYS[i])
  if indexType ~= 'none' and indexType ~= 'set' then return redis.error_reply('session_index_corrupt') end
end
if maxDevice > 0 and redis.call('SCARD', deviceIndexKey) > maxDevice + requesterScanBound then
  return redis.error_reply('session_index_oversized')
end
if requesterScanBound > 0 and redis.call('SCARD', requesterIndexKey) > requesterScanBound * 2 then
  return redis.error_reply('session_index_oversized')
end

local seen = {}
local canonicalDevice = {}
local canonicalRequester = {}
local deviceCount = 0
local requesterCount = 0
local function inspect(indexedSessionID)
  if seen[indexedSessionID] then return nil end
  seen[indexedSessionID] = true
  local raw = redis.call('GET', sessionKeyPrefix .. indexedSessionID)
  if not raw then return nil end
  local ok, session = pcall(cjson.decode, raw)
  if not ok or type(session) ~= 'table' or (session.SessionID or '') ~= indexedSessionID then
    return 'session_record_corrupt'
  end
  if (session.DeviceID or '') == deviceID then
    table.insert(canonicalDevice, indexedSessionID)
    deviceCount = deviceCount + 1
    if (session.RequesterUID or '') == requesterUID then
      table.insert(canonicalRequester, indexedSessionID)
      requesterCount = requesterCount + 1
    end
  end
  return nil
end
for _, indexedSessionID in ipairs(redis.call('SMEMBERS', deviceIndexKey)) do
  local inspectErr = inspect(indexedSessionID)
  if inspectErr then return redis.error_reply(inspectErr) end
end
for _, indexedSessionID in ipairs(redis.call('SMEMBERS', requesterIndexKey)) do
  local inspectErr = inspect(indexedSessionID)
  if inspectErr then return redis.error_reply(inspectErr) end
end
if maxDevice > 0 and deviceCount > maxDevice then return redis.error_reply('device_retained_limit_exceeded') end
if maxRequester > 0 and requesterCount > maxRequester then return redis.error_reply('requester_retained_limit_exceeded') end

-- Every read, decode, type and capacity check precedes the first write.
redis.call('DEL', deviceIndexKey, requesterIndexKey)
for _, indexedSessionID in ipairs(canonicalDevice) do redis.call('SADD', deviceIndexKey, indexedSessionID) end
for _, indexedSessionID in ipairs(canonicalRequester) do redis.call('SADD', requesterIndexKey, indexedSessionID) end
return 1
`)

// reconcileSessionIndexesForAdmission repairs only the bounded device set and
// the exact requester set involved in this admission. It deliberately avoids
// Redis SCAN: MATCH still walks the global keyspace and a request must not pay
// for unrelated devices or requesters. The periodic global reconciler remains
// responsible for records missing from both exact derived sets.
func (s *RedisStateStore) reconcileSessionIndexesForAdmission(ctx context.Context, deviceID, requesterUID string, maxRetainedRequester int) error {
	if deviceID == "" || requesterUID == "" {
		return nil
	}
	deviceIndexKey := rKeySessionDevIdx + deviceID
	requesterKey := requesterSessionIndexKey(deviceID, requesterUID)
	_, reconcileErr := luaReconcileRequesterSessionIndexesForAdmission.Run(ctx, s.agentFenceRDB,
		[]string{deviceIndexKey, requesterKey},
		deviceID, requesterUID, maxRetainedSessionsPerDevice, maxRetainedRequester,
		maxRetainedSessionsPerRequesterDevice, rKeySession,
	).Int64()
	if reconcileErr == nil {
		return nil
	}
	switch {
	case strings.Contains(reconcileErr.Error(), "device_retained_limit_exceeded"):
		return ErrDeviceRetainedSessionLimitExceeded
	case strings.Contains(reconcileErr.Error(), "requester_retained_limit_exceeded"):
		return ErrRequesterRetainedSessionLimitExceeded
	case strings.Contains(reconcileErr.Error(), "session_index_corrupt"),
		strings.Contains(reconcileErr.Error(), "session_index_oversized"),
		strings.Contains(reconcileErr.Error(), "session_record_corrupt"):
		return ErrStateCapacityExceeded
	}
	return reconcileErr
}

// Lua: save session with optimistic version check.
var luaSaveSession = redis.NewScript(`
local key = KEYS[1]
local newData = ARGV[1]
local expectVersion = tonumber(ARGV[2])
local existing = redis.call('GET', key)
local current = nil
local next = cjson.decode(newData)
if existing then
  current = cjson.decode(existing)
  local curVer = tonumber(current.Version) or 0
  if ARGV[3] ~= '1' or expectVersion <= 0 or expectVersion ~= curVer or
     (current.DeviceID or '') ~= ARGV[4] or (current.RequesterUID or '') ~= ARGV[5] then
    return redis.error_reply('version_conflict')
  end
  -- Cancel is terminal: SaveSession may not move a record out of it.
  if current.Status == 'cancelled' and next.Status ~= 'cancelled' then
    return redis.error_reply('session_cancelled')
  end
  local currentUpdatedAt = tonumber(current.UpdatedAt) or 0
  local currentCancelledAt = tonumber(current.CancelledAt) or 0
  local currentConfirmedAt = tonumber(current.CancelConfirmedAt) or 0
  if (tonumber(next.UpdatedAt) or 0) < currentUpdatedAt then next.UpdatedAt = currentUpdatedAt end
  if (tonumber(next.CancelledAt) or 0) < currentCancelledAt then next.CancelledAt = currentCancelledAt end
  if (tonumber(next.CancelConfirmedAt) or 0) < currentConfirmedAt then next.CancelConfirmedAt = currentConfirmedAt end
  if next.Status == 'cancelled' and (tonumber(next.CancelledAt) or 0) < currentUpdatedAt then next.CancelledAt = currentUpdatedAt end
  if (tonumber(next.UpdatedAt) or 0) < (tonumber(next.CancelledAt) or 0) then next.UpdatedAt = next.CancelledAt end
  if (tonumber(next.CancelConfirmedAt) or 0) > 0 and (tonumber(next.CancelConfirmedAt) or 0) < (tonumber(next.CancelledAt) or 0) then next.CancelConfirmedAt = next.CancelledAt end
  if (tonumber(next.UpdatedAt) or 0) < (tonumber(next.CancelConfirmedAt) or 0) then next.UpdatedAt = next.CancelConfirmedAt end
  next.Version = curVer + 1
else
  if ARGV[3] == '1' then return redis.error_reply('version_conflict') end
  if (tonumber(next.Version) or 0) <= 0 then
    next.Version = 1
  end
end

local function isActive(session)
  if not session or (session.DeviceID or '') == '' or (session.RequesterUID or '') == '' then return false end
  local status = session.Status or ''
  return status ~= 'cancelled' and status ~= 'agent_error' and status ~= 'handshake_failed'
end
local function keyType(key)
  local value = redis.call('TYPE', key)
  if type(value) == 'table' then return value.ok end
  return value
end
for i=2,5 do
  local indexType = keyType(KEYS[i])
  if indexType ~= 'none' and indexType ~= 'set' then return redis.error_reply('session_index_corrupt') end
end

local scopeChanged = not current or (current.DeviceID or '') ~= (next.DeviceID or '') or (current.RequesterUID or '') ~= (next.RequesterUID or '')
local becameActive = isActive(next) and (not isActive(current) or scopeChanged)
if scopeChanged or becameActive then
  local maxActive = tonumber(ARGV[8]) or 0
  local maxRetainedDevice = tonumber(ARGV[9]) or 0
  local maxRetainedRequester = tonumber(ARGV[10]) or 0
  if maxRetainedDevice > 0 and redis.call('SCARD', KEYS[5]) > maxRetainedDevice then return redis.error_reply('session_index_corrupt') end
  local retainedDevice = 0
  local retainedRequester = 0
  local activeRequester = 0
  for _, indexedID in ipairs(redis.call('SMEMBERS', KEYS[5])) do
    local indexedRaw = redis.call('GET', ARGV[7] .. indexedID)
    if not indexedRaw then
      redis.call('SREM', KEYS[5], indexedID)
      redis.call('SREM', KEYS[3], indexedID)
    else
      local ok, indexed = pcall(cjson.decode, indexedRaw)
      if not ok or type(indexed) ~= 'table' then return redis.error_reply('session_record_corrupt') end
      if (indexed.DeviceID or '') ~= (next.DeviceID or '') then
        redis.call('SREM', KEYS[5], indexedID)
        redis.call('SREM', KEYS[3], indexedID)
      else
        if indexedID ~= ARGV[6] then retainedDevice = retainedDevice + 1 end
        if (indexed.RequesterUID or '') == (next.RequesterUID or '') then
          if indexedID ~= ARGV[6] then retainedRequester = retainedRequester + 1 end
          redis.call('SADD', KEYS[3], indexedID)
          if isActive(indexed) then
            if indexedID ~= ARGV[6] then activeRequester = activeRequester + 1 end
          end
        else
          redis.call('SREM', KEYS[3], indexedID)
        end
      end
    end
  end
  if (not current or (current.DeviceID or '') ~= (next.DeviceID or '')) and maxRetainedDevice > 0 and retainedDevice >= maxRetainedDevice then
    return redis.error_reply('device_retained_limit_exceeded')
  end
  if scopeChanged and (next.RequesterUID or '') ~= '' and maxRetainedRequester > 0 and retainedRequester >= maxRetainedRequester then
    return redis.error_reply('requester_retained_limit_exceeded')
  end
  if becameActive and maxActive > 0 and activeRequester >= maxActive then
    return redis.error_reply('session_limit_exceeded')
  end
end

local encoded = cjson.encode(next)
redis.call('SET', key, encoded)
if current and (current.DeviceID or '') ~= (next.DeviceID or '') then
  if (current.DeviceID or '') ~= '' then redis.call('SREM', KEYS[4], ARGV[6]) end
end
if (next.DeviceID or '') ~= '' then redis.call('SADD', KEYS[5], ARGV[6]) end
if current and ((current.DeviceID or '') ~= (next.DeviceID or '') or (current.RequesterUID or '') ~= (next.RequesterUID or '')) then
  if (current.RequesterUID or '') ~= '' then redis.call('SREM', KEYS[2], ARGV[6]) end
end
if (next.RequesterUID or '') ~= '' then redis.call('SADD', KEYS[3], ARGV[6]) end
return encoded
`)

func (s *RedisStateStore) SaveSession(ctx context.Context, sess *sessionState) error {
	if sess == nil || sess.SessionID == "" {
		return nil
	}

	// Snapshot the indexed identity. The Lua transaction verifies it alongside
	// Version so requester-slot membership changes with the record atomically.
	var old sessionState
	oldFound := false
	oldData, readErr := s.rdb.Get(ctx, rKeySession+sess.SessionID).Bytes()
	if readErr == nil {
		if err := json.Unmarshal(oldData, &old); err != nil {
			return fmt.Errorf("redis: decode session before save: %w", err)
		}
		oldFound = true
	} else if !errors.Is(readErr, redis.Nil) {
		return readErr
	}

	data, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	oldFoundArg := "0"
	if oldFound {
		oldFoundArg = "1"
	}
	oldDeviceIndexKey := "__noop__"
	if old.DeviceID != "" {
		oldDeviceIndexKey = rKeySessionDevIdx + old.DeviceID
	}
	newDeviceIndexKey := "__noop__"
	if sess.DeviceID != "" {
		newDeviceIndexKey = rKeySessionDevIdx + sess.DeviceID
	}
	result, err := luaSaveSession.Run(ctx, s.rdb, []string{
		rKeySession + sess.SessionID,
		requesterSessionIndexKey(old.DeviceID, old.RequesterUID),
		requesterSessionIndexKey(sess.DeviceID, sess.RequesterUID),
		oldDeviceIndexKey,
		newDeviceIndexKey,
	}, data, sess.Version, oldFoundArg, old.DeviceID, old.RequesterUID, sess.SessionID,
		rKeySession, maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerDevice, maxRetainedSessionsPerRequesterDevice).Text()
	if err != nil {
		if strings.Contains(err.Error(), "version_conflict") {
			return ErrSessionVersionConflict
		}
		if strings.Contains(err.Error(), "session_cancelled") {
			return ErrSessionCancelled
		}
		if strings.Contains(err.Error(), "session_index_corrupt") {
			return ErrStateCapacityExceeded
		}
		if strings.Contains(err.Error(), "session_record_corrupt") {
			return ErrStateCapacityExceeded
		}
		if strings.Contains(err.Error(), "requester_retained_limit_exceeded") {
			return ErrRequesterRetainedSessionLimitExceeded
		}
		if strings.Contains(err.Error(), "device_retained_limit_exceeded") {
			return ErrDeviceRetainedSessionLimitExceeded
		}
		if strings.Contains(err.Error(), "session_limit_exceeded") {
			return ErrSessionLimitExceeded
		}
		return err
	}
	_ = result
	return nil
}

func (s *RedisStateStore) GetSession(ctx context.Context, sessionID string) (*sessionState, bool, error) {
	data, err := s.rdb.Get(ctx, rKeySession+sessionID).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var sess sessionState
	if err := json.Unmarshal(data, &sess); err != nil {
		return nil, false, err
	}
	return &sess, true, nil
}

func (s *RedisStateStore) UpdateSession(ctx context.Context, sessionID string, mutateFn SessionMutator) (*sessionState, error) {
	return s.updateSessionFenced(ctx, sessionID, "", "", "", "", "", mutateFn)
}

func (s *RedisStateStore) UpdateSessionFenced(ctx context.Context, sessionID, deviceID, expectedOwnerUID, nodeID, connID, fenceToken string, mutateFn SessionMutator) (*sessionState, error) {
	if err := validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken); err != nil {
		return nil, err
	}
	return s.updateSessionFenced(ctx, sessionID, deviceID, expectedOwnerUID, nodeID, connID, fenceToken, mutateFn)
}

var luaUpdateSessionFenced = redis.NewScript(`
local sessionKey = KEYS[1]
local oldIndexKey = KEYS[2]
local newIndexKey = KEYS[3]
local deviceKey = KEYS[4]
local ownerKey = KEYS[5]
local fenceKey = KEYS[6]
local outcomeKey = KEYS[7]

local raw = redis.call('GET', sessionKey)
if not raw then return redis.error_reply('session_not_found') end
local sess = cjson.decode(raw)
local version = tonumber(sess.Version) or 0
if version <= 0 then version = 1 end
if version ~= tonumber(ARGV[1]) then return redis.error_reply('session_version_conflict') end

local guarded = ARGV[2] == '1'
if guarded then
  if (sess.DeviceID or '') ~= ARGV[3] then return redis.error_reply('agent_owner_mismatch') end
  if redis.call('GET', fenceKey) ~= ARGV[7] then return redis.error_reply('agent_fence_lost') end
  local deviceRaw = redis.call('GET', deviceKey)
  if not deviceRaw then return redis.error_reply('agent_owner_mismatch') end
  local device = cjson.decode(deviceRaw)
  if (device.OwnerUID or '') ~= ARGV[4] or redis.call('GET', ownerKey) ~= ARGV[5] .. ':' .. ARGV[6] then
    return redis.error_reply('agent_owner_mismatch')
  end
end

if ARGV[8] == '1' then return 0 end

local replacement = cjson.decode(ARGV[9])
if (replacement.DeviceID or '') ~= ARGV[10] or tonumber(replacement.Version or 0) ~= version + 1 then
  return redis.error_reply('invalid_session_replacement')
end

local currentUpdatedAt = tonumber(sess.UpdatedAt) or 0
local currentCancelledAt = tonumber(sess.CancelledAt) or 0
local currentConfirmedAt = tonumber(sess.CancelConfirmedAt) or 0
if (tonumber(replacement.UpdatedAt) or 0) < currentUpdatedAt then replacement.UpdatedAt = currentUpdatedAt end
if (tonumber(replacement.CancelledAt) or 0) < currentCancelledAt then replacement.CancelledAt = currentCancelledAt end
if (tonumber(replacement.CancelConfirmedAt) or 0) < currentConfirmedAt then replacement.CancelConfirmedAt = currentConfirmedAt end
if replacement.Status == 'cancelled' and (tonumber(replacement.CancelledAt) or 0) < currentUpdatedAt then replacement.CancelledAt = currentUpdatedAt end
if (tonumber(replacement.UpdatedAt) or 0) < (tonumber(replacement.CancelledAt) or 0) then replacement.UpdatedAt = replacement.CancelledAt end
if (tonumber(replacement.CancelConfirmedAt) or 0) > 0 and (tonumber(replacement.CancelConfirmedAt) or 0) < (tonumber(replacement.CancelledAt) or 0) then replacement.CancelConfirmedAt = replacement.CancelledAt end
if (tonumber(replacement.UpdatedAt) or 0) < (tonumber(replacement.CancelConfirmedAt) or 0) then replacement.UpdatedAt = replacement.CancelConfirmedAt end

local function keyType(key)
  local value = redis.call('TYPE', key)
  if type(value) == 'table' then return value.ok end
  return value
end
local function isActive(session)
  if not session or (session.DeviceID or '') == '' or (session.RequesterUID or '') == '' then return false end
  local status = session.Status or ''
  return status ~= 'cancelled' and status ~= 'agent_error' and status ~= 'handshake_failed'
end
for _, indexKey in ipairs({oldIndexKey, newIndexKey, KEYS[8], KEYS[9]}) do
  local indexType = keyType(indexKey)
  if indexType ~= 'none' and indexType ~= 'set' then return redis.error_reply('session_index_corrupt') end
end

local scopeChanged = (sess.DeviceID or '') ~= (replacement.DeviceID or '') or (sess.RequesterUID or '') ~= (replacement.RequesterUID or '')
local becameActive = isActive(replacement) and (not isActive(sess) or scopeChanged)
if scopeChanged or becameActive then
  local maxActive = tonumber(ARGV[16]) or 0
  local maxRetainedDevice = tonumber(ARGV[17]) or 0
  local maxRetainedRequester = tonumber(ARGV[18]) or 0
  local newDeviceType = keyType(newIndexKey)
  if newDeviceType ~= 'none' and newDeviceType ~= 'set' then return redis.error_reply('session_index_corrupt') end
  if maxRetainedDevice > 0 and redis.call('SCARD', newIndexKey) > maxRetainedDevice then return redis.error_reply('session_index_corrupt') end
  local retainedDevice = 0
  local retainedRequester = 0
  local activeRequester = 0
  for _, indexedID in ipairs(redis.call('SMEMBERS', newIndexKey)) do
    local indexedRaw = redis.call('GET', ARGV[15] .. indexedID)
    if not indexedRaw then
      redis.call('SREM', newIndexKey, indexedID)
      redis.call('SREM', KEYS[9], indexedID)
    else
      local ok, indexed = pcall(cjson.decode, indexedRaw)
      if not ok or type(indexed) ~= 'table' then return redis.error_reply('session_record_corrupt') end
      if (indexed.DeviceID or '') ~= (replacement.DeviceID or '') then
        redis.call('SREM', newIndexKey, indexedID)
        redis.call('SREM', KEYS[9], indexedID)
      else
        if indexedID ~= ARGV[12] then retainedDevice = retainedDevice + 1 end
        if (indexed.RequesterUID or '') == (replacement.RequesterUID or '') then
          if indexedID ~= ARGV[12] then retainedRequester = retainedRequester + 1 end
          redis.call('SADD', KEYS[9], indexedID)
          if isActive(indexed) then
            if indexedID ~= ARGV[12] then activeRequester = activeRequester + 1 end
          end
        else
          redis.call('SREM', KEYS[9], indexedID)
        end
      end
    end
  end
  if (sess.DeviceID or '') ~= (replacement.DeviceID or '') and maxRetainedDevice > 0 and retainedDevice >= maxRetainedDevice then
    return redis.error_reply('device_retained_limit_exceeded')
  end
  if scopeChanged and (replacement.RequesterUID or '') ~= '' and maxRetainedRequester > 0 and retainedRequester >= maxRetainedRequester then
    return redis.error_reply('requester_retained_limit_exceeded')
  end
  if becameActive and maxActive > 0 and activeRequester >= maxActive then
    return redis.error_reply('session_limit_exceeded')
  end
end

redis.call('SET', sessionKey, cjson.encode(replacement))
if oldIndexKey ~= newIndexKey then
  if ARGV[11] ~= '' then redis.call('SREM', oldIndexKey, ARGV[12]) end
end
if ARGV[10] ~= '' then redis.call('SADD', newIndexKey, ARGV[12]) end
if (sess.DeviceID or '') ~= (replacement.DeviceID or '') or (sess.RequesterUID or '') ~= (replacement.RequesterUID or '') then
  if (sess.RequesterUID or '') ~= '' then redis.call('SREM', KEYS[8], ARGV[12]) end
end
if (replacement.RequesterUID or '') ~= '' then redis.call('SADD', KEYS[9], ARGV[12]) end
redis.call('PSETEX', outcomeKey, ARGV[14], ARGV[13])
return 1
`)

func (s *RedisStateStore) updateSessionFenced(ctx context.Context, sessionID, deviceID, expectedOwnerUID, nodeID, connID, fenceToken string, mutateFn SessionMutator) (*sessionState, error) {
	if mutateFn == nil {
		return nil, nil
	}
	key := rKeySession + sessionID
	guarded := connID != ""
	deviceKey := rKeyDevice + deviceID
	ownerKey := rKeyAgentOwner + deviceID
	fenceKey := rKeyAgentFence + deviceID
	expectedOwnerUID = strings.TrimSpace(expectedOwnerUID)
	if guarded && fenceToken == "" {
		return nil, ErrAgentOwnershipFenceLost
	}

	// Optimistic read-modify-write with retry
	for range 3 {
		data, err := s.rdb.Get(ctx, key).Bytes()
		if errors.Is(err, redis.Nil) {
			return nil, ErrSessionNotFound
		}
		if err != nil {
			return nil, err
		}
		var current sessionState
		if err := json.Unmarshal(data, &current); err != nil {
			return nil, err
		}
		if guarded && (current.DeviceID != deviceID || expectedOwnerUID == "") {
			return nil, ErrAgentOwnershipLost
		}
		baseVersion := current.Version
		if baseVersion <= 0 {
			baseVersion = 1
		}
		working := cloneSessionState(&current)
		working.Version = baseVersion
		mutateErr := mutateFn(working)
		noStateChange := errors.Is(mutateErr, errNoStateChange)
		if mutateErr != nil && !noStateChange {
			return nil, mutateErr
		}

		var newData []byte
		outcomeKey, expectedOutcome := "", ""
		if !noStateChange {
			if err := checkCancelledIsTerminal(&current, working); err != nil {
				return nil, err
			}
			if guarded && working.DeviceID != deviceID {
				return nil, ErrAgentOwnershipLost
			}
			clampSessionLifecycleTimestamps(&current, working)
			working.Version = baseVersion + 1

			newData, err = json.Marshal(working)
			if err != nil {
				return nil, err
			}
			attempt := randomAttemptNonce()
			outcomeKey = rKeySessionMutation + sessionID + ":" + attempt
			digest := sha256.Sum256(newData)
			expectedOutcome = hex.EncodeToString(digest[:])
		}

		noChangeArg := "0"
		if noStateChange {
			noChangeArg = "1"
		}
		guardedArg := "0"
		if guarded {
			guardedArg = "1"
		}
		_, err = luaUpdateSessionFenced.Run(ctx, s.agentFenceRDB,
			[]string{
				key,
				rKeySessionDevIdx + current.DeviceID,
				rKeySessionDevIdx + working.DeviceID,
				deviceKey,
				ownerKey,
				fenceKey,
				outcomeKey,
				requesterSessionIndexKey(current.DeviceID, current.RequesterUID),
				requesterSessionIndexKey(working.DeviceID, working.RequesterUID),
			},
			baseVersion,
			guardedArg,
			deviceID,
			expectedOwnerUID,
			nodeID,
			connID,
			fenceToken,
			noChangeArg,
			string(newData),
			working.DeviceID,
			current.DeviceID,
			sessionID,
			expectedOutcome,
			redisSessionOutcomeRetention.Milliseconds(),
			rKeySession,
			maxActiveSessionsPerRequesterDevice,
			maxRetainedSessionsPerDevice,
			maxRetainedSessionsPerRequesterDevice,
		).Int64()

		if err != nil && strings.Contains(err.Error(), "session_version_conflict") {
			continue
		}
		if err != nil && strings.Contains(err.Error(), "session_not_found") {
			return nil, ErrSessionNotFound
		}
		if err != nil && strings.Contains(err.Error(), "agent_fence_lost") {
			return nil, ErrAgentOwnershipFenceLost
		}
		if err != nil && strings.Contains(err.Error(), "agent_owner_mismatch") {
			return nil, ErrAgentOwnershipLost
		}
		if err != nil && strings.Contains(err.Error(), "session_index_corrupt") {
			return nil, ErrStateCapacityExceeded
		}
		if err != nil && strings.Contains(err.Error(), "session_record_corrupt") {
			return nil, ErrStateCapacityExceeded
		}
		if err != nil && strings.Contains(err.Error(), "requester_retained_limit_exceeded") {
			return nil, ErrRequesterRetainedSessionLimitExceeded
		}
		if err != nil && strings.Contains(err.Error(), "device_retained_limit_exceeded") {
			return nil, ErrDeviceRetainedSessionLimitExceeded
		}
		if err != nil && strings.Contains(err.Error(), "session_limit_exceeded") {
			return nil, ErrSessionLimitExceeded
		}
		if err != nil {
			if !noStateChange {
				recoveryCtx, recoveryCancel := context.WithTimeout(context.Background(), redisSessionOutcomeReadTimeout)
				committed, readErr := s.readExactSessionOutcome(recoveryCtx, outcomeKey, expectedOutcome)
				recoveryCancel()
				if committed {
					s.deleteSessionOutcomeBestEffort(outcomeKey)
					return cloneSessionState(working), nil
				}
				if readErr != nil {
					return nil, errors.Join(err, fmt.Errorf("redis: read session mutation outcome: %w", readErr))
				}
			}
			return nil, err
		}
		if noStateChange {
			return cloneSessionState(&current), nil
		}
		s.deleteSessionOutcomeBestEffort(outcomeKey)
		return cloneSessionState(working), nil
	}
	return nil, ErrSessionVersionConflict
}

// readExactSessionOutcome resolves an ambiguous Redis transaction within the
// caller's admission deadline. A private timeout bounds callers that supplied
// no deadline, but never extends a deadline that has already been spent.
func (s *RedisStateStore) readExactSessionOutcome(ctx context.Context, key, expected string) (bool, error) {
	if s == nil || s.rdb == nil || key == "" || expected == "" {
		return false, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	recoveryCtx, cancel := context.WithTimeout(ctx, redisSessionOutcomeReadTimeout)
	defer cancel()
	actual, err := s.rdb.Get(recoveryCtx, key).Result()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return actual == expected, nil
}

func (s *RedisStateStore) deleteSessionOutcomeBestEffort(key string) {
	if s == nil || s.rdb == nil || key == "" {
		return
	}
	s.agentFenceLifecycleMu.Lock()
	if s.agentFenceClosed {
		s.agentFenceLifecycleMu.Unlock()
		return
	}
	s.sessionOutcomeOnce.Do(func() {
		s.sessionOutcomeWG.Add(1)
		go s.runSessionOutcomeCleanup()
	})
	select {
	case s.sessionOutcomeQueue <- key:
	default:
		// The outcome already has a bounded TTL. A saturated cleanup queue may
		// leave it until expiry, but never creates a goroutine or blocks a request.
	}
	s.agentFenceLifecycleMu.Unlock()
}

func (s *RedisStateStore) runSessionOutcomeCleanup() {
	defer s.sessionOutcomeWG.Done()
	for {
		select {
		case <-s.sessionOutcomeStop:
			return
		default:
		}
		select {
		case <-s.sessionOutcomeStop:
			return
		case key := <-s.sessionOutcomeQueue:
			cleanupCtx, cancel := context.WithTimeout(context.Background(), redisSessionOutcomeReadTimeout)
			_ = s.rdb.Del(cleanupCtx, key).Err()
			cancel()
		}
	}
}

func (s *RedisStateStore) ListSessions(ctx context.Context) ([]*sessionState, error) {
	keys, err := scanKeys(ctx, s.rdb, rKeySession+"*")
	if err != nil {
		return nil, err
	}
	var sessionKeys []string
	for _, k := range keys {
		if !strings.Contains(k, "~idx~") {
			sessionKeys = append(sessionKeys, k)
		}
	}
	return mgetSessions(ctx, s.rdb, sessionKeys)
}

var luaRemoveSessionIndexMemberIfStale = redis.NewScript(`
local raw = redis.call('GET', KEYS[1])
if ARGV[2] == '' then
  if raw then return 0 end
else
  if raw ~= ARGV[2] then return 0 end
end
return redis.call('SREM', KEYS[2], ARGV[1])
`)

var luaRepairSessionIndexesIfCurrent = redis.NewScript(`
local raw = redis.call('GET', KEYS[1])
if raw ~= ARGV[2] then return 0 end
local function keyType(key)
  local value = redis.call('TYPE', key)
  if type(value) == 'table' then return value.ok end
  return value
end
for i=2,3 do
  local indexType = keyType(KEYS[i])
  if indexType ~= 'none' and indexType ~= 'set' then
    return redis.error_reply('session_index_corrupt')
  end
end
redis.call('SADD', KEYS[2], ARGV[1])
if KEYS[3] ~= '__noop__' then
  redis.call('SADD', KEYS[3], ARGV[1])
end
return 1
`)

func (s *RedisStateStore) reconcileSessionIndexMembers(ctx context.Context, indexKey, indexPrefix string) error {
	indexType, err := s.rdb.Type(ctx, indexKey).Result()
	if err != nil {
		return err
	}
	if indexType == "none" {
		return nil
	}
	if indexType != "set" {
		return ErrStateCapacityExceeded
	}
	maxIndexMembers := int64(maxRetainedSessionsPerDevice + maxRetainedSessionsPerRequesterDevice)
	if indexPrefix == rKeySessionReqIdx {
		maxIndexMembers = int64(maxRetainedSessionsPerRequesterDevice * 2)
	}
	cardinality, err := s.rdb.SCard(ctx, indexKey).Result()
	if err != nil {
		return err
	}
	if cardinality > maxIndexMembers {
		return ErrStateCapacityExceeded
	}
	var cursor uint64
	for {
		ids, nextCursor, scanErr := s.rdb.SScan(ctx, indexKey, cursor, "*", 128).Result()
		if scanErr != nil {
			return scanErr
		}
		for _, id := range ids {
			raw, readErr := s.rdb.Get(ctx, rKeySession+id).Bytes()
			if errors.Is(readErr, redis.Nil) {
				if _, removeErr := luaRemoveSessionIndexMemberIfStale.Run(ctx, s.rdb, []string{rKeySession + id, indexKey}, id, "").Result(); removeErr != nil {
					return removeErr
				}
				continue
			}
			if readErr != nil {
				return readErr
			}
			var sess sessionState
			if decodeErr := json.Unmarshal(raw, &sess); decodeErr != nil {
				return fmt.Errorf("redis: reconcile corrupt indexed session %s: %w", id, decodeErr)
			}
			expectedIndex := rKeySessionDevIdx + sess.DeviceID
			if indexPrefix == rKeySessionReqIdx {
				expectedIndex = requesterSessionIndexKey(sess.DeviceID, sess.RequesterUID)
			}
			if sess.SessionID == id && sess.DeviceID != "" {
				// Restore canonical memberships before removing a wrong one. A
				// record present only in a stale requester set must not disappear
				// from retained accounting.
				if _, repairErr := luaRepairSessionIndexesIfCurrent.Run(ctx, s.rdb,
					[]string{rKeySession + id, rKeySessionDevIdx + sess.DeviceID, requesterSessionIndexKey(sess.DeviceID, sess.RequesterUID)},
					id, string(raw),
				).Result(); repairErr != nil {
					return repairErr
				}
			}
			if sess.SessionID != id || expectedIndex != indexKey {
				if _, removeErr := luaRemoveSessionIndexMemberIfStale.Run(ctx, s.rdb, []string{rKeySession + id, indexKey}, id, string(raw)).Result(); removeErr != nil {
					return removeErr
				}
				continue
			}
		}
		cursor = nextCursor
		if cursor == 0 {
			break
		}
	}
	return nil
}

// ReconcileSessionIndexesForDevice is a bounded device-scoped maintenance repair. The
// pre-spec-57 gateway already wrote the retained device index atomically, so
// that at-most-1,000 member set is the admission source of truth. This repair
// removes its orphans/wrong-device members, reconstructs requester-retained
// membership for every retained record, and also walks this device's requester
// indexes to recover a retained member missing from the device set. A record
// missing from both derived indexes is recovered by the nonblocking global
// reconciler, never by making all handshakes wait for a global SCAN.
func (s *RedisStateStore) ReconcileSessionIndexesForDevice(ctx context.Context, deviceID string) error {
	deviceIndexKey := rKeySessionDevIdx + deviceID
	if err := s.reconcileSessionIndexMembers(ctx, deviceIndexKey, rKeySessionDevIdx); err != nil {
		return err
	}
	requesterKeys, err := scanKeys(ctx, s.rdb, rKeySessionReqIdx+deviceID+":*")
	if err != nil {
		return err
	}
	for _, requesterKey := range requesterKeys {
		if err := s.reconcileSessionIndexMembers(ctx, requesterKey, rKeySessionReqIdx); err != nil {
			return err
		}
		retained, countErr := s.rdb.SCard(ctx, requesterKey).Result()
		if countErr != nil {
			return countErr
		}
		if retained > maxRetainedSessionsPerRequesterDevice {
			return ErrRequesterRetainedSessionLimitExceeded
		}
	}
	remaining, err := s.rdb.SCard(ctx, deviceIndexKey).Result()
	if err != nil {
		return err
	}
	if remaining > maxRetainedSessionsPerDevice {
		return ErrDeviceRetainedSessionLimitExceeded
	}
	return nil
}

// ReconcileSessionIndexes treats session records as canonical and repairs the
// two derived indexes. It never deletes a record or event. Per-record WATCH
// and exact-raw conditional removals ensure a concurrent mutation cannot have
// a newly correct membership erased by a stale reconciliation snapshot.
func (s *RedisStateStore) ReconcileSessionIndexes(ctx context.Context) error {
	sessionKeys, err := scanKeys(ctx, s.rdb, rKeySession+"*")
	if err != nil {
		return err
	}
	for _, key := range sessionKeys {
		if strings.Contains(key, "~idx~") {
			continue
		}
		var reconciled bool
		for range 3 {
			raw, readErr := s.rdb.Get(ctx, key).Bytes()
			if errors.Is(readErr, redis.Nil) {
				reconciled = true
				break
			}
			if readErr != nil {
				return readErr
			}
			var sess sessionState
			if decodeErr := json.Unmarshal(raw, &sess); decodeErr != nil {
				return fmt.Errorf("redis: reconcile corrupt session %s: %w", key, decodeErr)
			}
			if sess.SessionID == "" || sess.DeviceID == "" || key != rKeySession+sess.SessionID {
				return fmt.Errorf("redis: reconcile invalid session identity %s", key)
			}
			result, repairErr := luaRepairSessionIndexesIfCurrent.Run(ctx, s.rdb,
				[]string{key, rKeySessionDevIdx + sess.DeviceID, requesterSessionIndexKey(sess.DeviceID, sess.RequesterUID)},
				sess.SessionID, string(raw),
			).Int64()
			if repairErr != nil {
				if strings.Contains(repairErr.Error(), "session_index_corrupt") {
					return ErrStateCapacityExceeded
				}
				return repairErr
			}
			if result == 0 {
				continue
			}
			reconciled = true
			break
		}
		if !reconciled {
			return fmt.Errorf("redis: session index reconciliation contention for %s", key)
		}
	}

	for _, prefix := range []string{rKeySessionDevIdx, rKeySessionReqIdx} {
		indexKeys, scanErr := scanKeys(ctx, s.rdb, prefix+"*")
		if scanErr != nil {
			return scanErr
		}
		for _, indexKey := range indexKeys {
			if err := s.reconcileSessionIndexMembers(ctx, indexKey, prefix); err != nil {
				return err
			}
			remaining, countErr := s.rdb.SCard(ctx, indexKey).Result()
			if countErr != nil {
				return countErr
			}
			limit := int64(maxRetainedSessionsPerDevice)
			if prefix == rKeySessionReqIdx {
				limit = int64(maxRetainedSessionsPerRequesterDevice)
			}
			if remaining > limit {
				return ErrStateCapacityExceeded
			}
		}
	}
	return nil
}

func (s *RedisStateStore) ListStaleSessions(ctx context.Context, updatedBefore int64) ([]*sessionState, error) {
	all, err := s.ListSessions(ctx)
	if err != nil {
		return nil, err
	}
	var out []*sessionState
	for _, sess := range all {
		if sess != nil && sess.UpdatedAt <= updatedBefore {
			out = append(out, sess)
		}
	}
	return out, nil
}

func (s *RedisStateStore) ListSessionsByDevice(ctx context.Context, deviceID string) ([]*sessionState, error) {
	ids, err := s.rdb.SMembers(ctx, rKeySessionDevIdx+deviceID).Result()
	if err != nil {
		return nil, err
	}
	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i] = rKeySession + id
	}
	return mgetSessions(ctx, s.rdb, keys)
}

var luaDeleteSession = redis.NewScript(`
local raw = redis.call('GET', KEYS[1])
if not raw then return 0 end
-- DeleteSession chooses the requester index from a pre-read snapshot. A scope
-- mutation between that read and this script must not let the canonical record
-- disappear while leaving its current requester membership behind.
if raw ~= ARGV[3] then return -1 end
local sess = cjson.decode(raw)
local function keyType(key)
  local value = redis.call('TYPE', key)
  if type(value) == 'table' then return value.ok end
  return value
end
local deviceIndexKey = ARGV[1] .. (sess.DeviceID or '')
local function requireType(key, expected)
  local actual = keyType(key)
  if actual ~= 'none' and actual ~= expected then return false end
  return true
end
if not requireType(KEYS[2], 'stream') or
   not requireType(KEYS[3], 'set') or
   not requireType(deviceIndexKey, 'set') or
   not requireType(KEYS[4], 'string') or
   not requireType(KEYS[5], 'hash') or
   not requireType(KEYS[6], 'string') or
   not requireType(KEYS[7], 'hash') or
   not requireType(KEYS[8], 'zset') then
  return redis.error_reply('session_delete_state_corrupt')
end
local bytesRaw = redis.call('GET', KEYS[4])
local bytes = tonumber(bytesRaw or '0')
if bytesRaw and not bytes then return redis.error_reply('session_delete_counter_corrupt') end
local globalRaw = redis.call('GET', KEYS[6])
if globalRaw and not tonumber(globalRaw) then return redis.error_reply('session_delete_counter_corrupt') end
local deviceCounter = redis.call('HGET', KEYS[5], 'device_counter')
local ownerCounter = redis.call('HGET', KEYS[5], 'owner_counter')
if deviceCounter then
  if not requireType(deviceCounter, 'string') then return redis.error_reply('session_delete_counter_corrupt') end
  local current = redis.call('GET', deviceCounter)
  if current and not tonumber(current) then return redis.error_reply('session_delete_counter_corrupt') end
end
if ownerCounter then
  if not requireType(ownerCounter, 'string') then return redis.error_reply('session_delete_counter_corrupt') end
  local current = redis.call('GET', ownerCounter)
  if current and not tonumber(current) then return redis.error_reply('session_delete_counter_corrupt') end
end
redis.call('DEL', KEYS[1], KEYS[2], KEYS[4], KEYS[5], KEYS[7], KEYS[8])
if (sess.DeviceID or '') ~= '' then redis.call('SREM', deviceIndexKey, ARGV[2]) end
redis.call('SREM', KEYS[3], ARGV[2])
if bytes > 0 then
  local gv = redis.call('INCRBY', KEYS[6], -bytes); if gv <= 0 then redis.call('DEL', KEYS[6]) end
  if deviceCounter then local dv = redis.call('INCRBY', deviceCounter, -bytes); if dv <= 0 then redis.call('DEL', deviceCounter) end end
  if ownerCounter then local ov = redis.call('INCRBY', ownerCounter, -bytes); if ov <= 0 then redis.call('DEL', ownerCounter) end end
end
return 1
`)

func (s *RedisStateStore) DeleteSession(ctx context.Context, sessionID string) error {
	const maxScopeRetries = 4
	for attempt := 0; attempt < maxScopeRetries; attempt++ {
		data, err := s.rdb.Get(ctx, rKeySession+sessionID).Bytes()
		if errors.Is(err, redis.Nil) {
			return nil
		}
		if err != nil {
			return err
		}
		var sess sessionState
		if json.Unmarshal(data, &sess) != nil {
			return fmt.Errorf("redis: decode session for delete")
		}
		deleted, err := luaDeleteSession.Run(ctx, s.rdb, []string{
			rKeySession + sessionID, rKeyEvents + sessionID,
			requesterSessionIndexKey(sess.DeviceID, sess.RequesterUID),
			rKeyEventBytesSession + sessionID, rKeyEventBytesMeta + sessionID, rKeyEventBytesGlobal,
			rKeyLifecycleAttempts + sessionID, rKeyLifecycleAttemptAt + sessionID,
		}, rKeySessionDevIdx, sessionID, string(data)).Int64()
		if err != nil {
			if isSessionDeleteCapacityError(err) {
				return ErrStateCapacityExceeded
			}
			return err
		}
		if deleted >= 0 {
			return nil
		}
		// The record changed scope after the pre-read. Retry from the fresh
		// canonical record so the matching requester index is removed atomically.
	}
	return ErrSessionVersionConflict
}

var luaDeleteSessionIfUnchanged = redis.NewScript(`
local sessionKey = KEYS[1]
local streamKey = KEYS[2]
if redis.call('GET', KEYS[9]) == ARGV[6] then return 1 end
local data = redis.call('GET', sessionKey)
if not data then return 0 end
local sess = cjson.decode(data)
local expectedStatus = ARGV[1]
local expectedVersion = tonumber(ARGV[2]) or 0
local expectedUpdatedAt = tonumber(ARGV[3]) or 0
if sess.Status ~= expectedStatus or (tonumber(sess.Version) or 0) ~= expectedVersion or (tonumber(sess.UpdatedAt) or 0) ~= expectedUpdatedAt then
  return 0
end

local function keyType(key)
  local value = redis.call('TYPE', key)
  if type(value) == 'table' then return value.ok end
  return value
end
local function requireType(key, expected)
  local actual = keyType(key)
  if actual ~= 'none' and actual ~= expected then return false end
  return true
end
local deviceIndexKey = ARGV[4] .. (sess.DeviceID or '')
if not requireType(KEYS[2], 'stream') or
   not requireType(KEYS[3], 'set') or
   not requireType(deviceIndexKey, 'set') or
   not requireType(KEYS[4], 'string') or
   not requireType(KEYS[5], 'hash') or
   not requireType(KEYS[6], 'string') or
   not requireType(KEYS[7], 'hash') or
   not requireType(KEYS[8], 'zset') then
  return redis.error_reply('session_delete_state_corrupt')
end
local bytesRaw = redis.call('GET', KEYS[4])
local bytes = tonumber(bytesRaw or '0')
if bytesRaw and not bytes then return redis.error_reply('session_delete_counter_corrupt') end
local globalRaw = redis.call('GET', KEYS[6])
if globalRaw and not tonumber(globalRaw) then return redis.error_reply('session_delete_counter_corrupt') end
local deviceCounter = redis.call('HGET', KEYS[5], 'device_counter')
local ownerCounter = redis.call('HGET', KEYS[5], 'owner_counter')
if deviceCounter then
  if not requireType(deviceCounter, 'string') then return redis.error_reply('session_delete_counter_corrupt') end
  local raw = redis.call('GET', deviceCounter)
  if raw and not tonumber(raw) then return redis.error_reply('session_delete_counter_corrupt') end
end
if ownerCounter then
  if not requireType(ownerCounter, 'string') then return redis.error_reply('session_delete_counter_corrupt') end
  local raw = redis.call('GET', ownerCounter)
  if raw and not tonumber(raw) then return redis.error_reply('session_delete_counter_corrupt') end
end
redis.call('DEL', sessionKey, streamKey, KEYS[4], KEYS[5], KEYS[7], KEYS[8])
if (sess.DeviceID or '') ~= '' then
  redis.call('SREM', deviceIndexKey, ARGV[5])
  redis.call('SREM', KEYS[3], ARGV[5])
end
if bytes > 0 then
  local gv = redis.call('INCRBY', KEYS[6], -bytes); if gv <= 0 then redis.call('DEL', KEYS[6]) end
  if deviceCounter then local dv = redis.call('INCRBY', deviceCounter, -bytes); if dv <= 0 then redis.call('DEL', deviceCounter) end end
  if ownerCounter then local ov = redis.call('INCRBY', ownerCounter, -bytes); if ov <= 0 then redis.call('DEL', ownerCounter) end end
end
redis.call('SET', KEYS[9], ARGV[6], 'PX', ARGV[7])
return 1
`)

func (s *RedisStateStore) DeleteSessionIfUnchanged(ctx context.Context, sessionID, expectedStatus string, expectedVersion, expectedUpdatedAt int64) (bool, error) {
	state, found, err := s.GetSession(ctx, sessionID)
	if err != nil {
		return false, err
	}
	if !found || state == nil {
		return false, nil
	}
	attempt := randomAttemptNonce()
	outcomeKey := rKeySessionDelete + sessionID + ":" + attempt
	deleted, err := luaDeleteSessionIfUnchanged.Run(ctx, s.agentFenceRDB,
		[]string{rKeySession + sessionID, rKeyEvents + sessionID, requesterSessionIndexKey(state.DeviceID, state.RequesterUID), rKeyEventBytesSession + sessionID, rKeyEventBytesMeta + sessionID, rKeyEventBytesGlobal, rKeyLifecycleAttempts + sessionID, rKeyLifecycleAttemptAt + sessionID, outcomeKey},
		expectedStatus, expectedVersion, expectedUpdatedAt, rKeySessionDevIdx, sessionID, attempt, redisSessionOutcomeRetention.Milliseconds(),
	).Int64()
	if err != nil {
		// These named script errors are definitive: every corresponding type and
		// counter check runs before the first delete/index/counter mutation. Keep
		// their public contract aligned with the other session index/capacity
		// paths rather than treating them as an ambiguous transport failure.
		if isSessionDeleteCapacityError(err) {
			return false, ErrStateCapacityExceeded
		}
		recoveryCtx, recoveryCancel := context.WithTimeout(context.Background(), redisSessionOutcomeReadTimeout)
		committed, readErr := s.readExactSessionOutcome(recoveryCtx, outcomeKey, attempt)
		recoveryCancel()
		if committed {
			s.deleteSessionOutcomeBestEffort(outcomeKey)
			return true, nil
		}
		if readErr != nil {
			return false, errors.Join(fmt.Errorf("redis: conditional session delete: %w", err), fmt.Errorf("redis: read conditional delete outcome: %w", readErr))
		}
		return false, fmt.Errorf("redis: conditional session delete: %w", err)
	}
	if deleted == 1 {
		s.deleteSessionOutcomeBestEffort(outcomeKey)
	}
	return deleted == 1, nil
}

func isSessionDeleteCapacityError(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.Contains(message, "session_delete_state_corrupt") ||
		strings.Contains(message, "session_delete_counter_corrupt")
}

func (s *RedisStateStore) CountSessions(ctx context.Context) (int, error) {
	return countExcludingIndex(ctx, s.rdb, rKeySession)
}

// ── Share Grants ─────────────────────────────────────────────────────

// A concurrent accept or revoke must win over a stale startup scan. Restore
// the invite mapping in the same atomic operation as the grant and indexes.
var luaRestoreShareGrant = redis.NewScript(`
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
redis.call('SET', KEYS[1], ARGV[1])
redis.call('SADD', KEYS[2], ARGV[2])
redis.call('SADD', KEYS[3], ARGV[2])
if ARGV[3] ~= '' then redis.call('SADD', KEYS[4], ARGV[2]) end
if ARGV[4] ~= '' then redis.call('SET', KEYS[5], ARGV[2]) end
return 1
`)

func (s *RedisStateStore) RestoreShareGrant(ctx context.Context, g *shareGrant) error {
	if err := validateShareGrantPersistedIntegers(g); err != nil {
		return err
	}
	data, err := json.Marshal(g)
	if err != nil {
		return err
	}
	invite := ""
	if g.Status == "pending" {
		invite = g.InviteTokenHash
	}
	return luaRestoreShareGrant.Run(ctx, s.rdb, []string{
		rKeyGrant + g.GrantID, rKeyGrantDevIdx + g.DeviceID, rKeyGrantDevAllIdx + g.DeviceID,
		rKeyGrantGranteeIdx + g.GranteeUID, rKeyInviteMap + invite,
	}, data, g.GrantID, g.GranteeUID, invite).Err()
}

// Reconcile a bounded page in one round trip, without materializing old
// tombstones on an empty Redis instance. Also repair an interrupted SREM.
var luaReconcileRevokedGrants = redis.NewScript(`
for i = 1, #KEYS, 2 do
  local raw = redis.call('GET', KEYS[i])
  local id = ARGV[i+1]
  if raw then
    local old = cjson.decode(raw)
    local invite = old.inviteTokenHash or ''
    if invite ~= '' and redis.call('GET', ARGV[1] .. invite) == id then
      redis.call('DEL', ARGV[1] .. invite)
    end
    if old.status ~= 'revoked' or invite ~= '' then redis.call('SET', KEYS[i], ARGV[i+2]) end
  end
  redis.call('SREM', KEYS[i+1], id)
end
return 1
`)

func (s *RedisStateStore) ReconcileRevokedGrants(ctx context.Context, revoked []*shareGrant) error {
	keys := make([]string, 0, len(revoked)*2)
	args := []any{rKeyInviteMap}
	for _, grant := range revoked {
		data, err := json.Marshal(grant)
		if err != nil {
			return err
		}
		keys = append(keys, rKeyGrant+grant.GrantID, rKeyGrantDevIdx+grant.DeviceID)
		args = append(args, grant.GrantID, data)
	}
	return luaReconcileRevokedGrants.Run(ctx, s.rdb, keys, args...).Err()
}

func (s *RedisStateStore) SaveShareGrant(ctx context.Context, grant *shareGrant) error {
	if grant == nil || grant.GrantID == "" {
		return nil
	}
	if err := validateShareGrantPersistedIntegers(grant); err != nil {
		return err
	}
	key := rKeyGrant + grant.GrantID

	// Read old grant to update indexes
	var old *shareGrant
	oldData, err := s.rdb.Get(ctx, key).Bytes()
	if err == nil {
		old = new(shareGrant)
		_ = json.Unmarshal(oldData, old)
	}

	data, err := json.Marshal(grant)
	if err != nil {
		return err
	}

	pipe := s.rdb.TxPipeline()
	pipe.Set(ctx, key, data, 0)

	// Grantee index
	if old != nil && old.GranteeUID != "" && old.GranteeUID != grant.GranteeUID {
		pipe.SRem(ctx, rKeyGrantGranteeIdx+old.GranteeUID, grant.GrantID)
	}
	if grant.GranteeUID != "" {
		pipe.SAdd(ctx, rKeyGrantGranteeIdx+grant.GranteeUID, grant.GrantID)
	}

	// Device index (active grants)
	oldDeviceID := ""
	if old != nil {
		oldDeviceID = old.DeviceID
	}
	if grant.DeviceID == "" {
		if oldDeviceID != "" {
			pipe.SRem(ctx, rKeyGrantDevIdx+oldDeviceID, grant.GrantID)
		}
	} else {
		if oldDeviceID != "" && oldDeviceID != grant.DeviceID {
			pipe.SRem(ctx, rKeyGrantDevIdx+oldDeviceID, grant.GrantID)
			pipe.SRem(ctx, rKeyGrantDevAllIdx+oldDeviceID, grant.GrantID)
		}
		pipe.SAdd(ctx, rKeyGrantDevIdx+grant.DeviceID, grant.GrantID)
		pipe.SAdd(ctx, rKeyGrantDevAllIdx+grant.DeviceID, grant.GrantID)
	}

	_, err = pipe.Exec(ctx)
	return err
}

func (s *RedisStateStore) GetShareGrant(ctx context.Context, grantID string) (*shareGrant, bool, error) {
	data, err := s.rdb.Get(ctx, rKeyGrant+grantID).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var g shareGrant
	if err := json.Unmarshal(data, &g); err != nil {
		return nil, false, err
	}
	return &g, true, nil
}

// GetShareGrantForRevocation keeps authorization reads strict while allowing
// a legacy grant corrupted by Redis cjson's scientific-notation rewrite to be
// retired. Only persisted integer fields are normalized, and the caller must
// immediately make the record terminal before SaveShareGrant accepts it.
func (s *RedisStateStore) GetShareGrantForRevocation(ctx context.Context, grantID string) (*shareGrant, bool, error) {
	data, err := s.rdb.Get(ctx, rKeyGrant+grantID).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	grant, err := decodeShareGrantForRevocation(data)
	if err != nil {
		return nil, false, err
	}
	if grant.GrantID != grantID {
		return nil, false, fmt.Errorf("%w: grant id mismatch", ErrInviteGrantInvalid)
	}
	return grant, true, nil
}

func decodeShareGrantForRevocation(data []byte) (*shareGrant, error) {
	var strict shareGrant
	if err := json.Unmarshal(data, &strict); err == nil {
		return &strict, nil
	}

	// Keep every identity, authorization, and lifecycle field strongly typed.
	// A generic map would collapse duplicate/case-aliased keys and could erase
	// the type error that made the strict decode fail. Only the six integers
	// historically rewritten by Redis cjson are deliberately tolerant here.
	var raw struct {
		GrantID              string          `json:"grantId"`
		DeviceID             string          `json:"deviceId"`
		OwnerUID             string          `json:"ownerUid"`
		OwnerEmail           string          `json:"ownerEmail,omitempty"`
		GranteeUID           string          `json:"granteeUid,omitempty"`
		GranteeEmail         string          `json:"granteeEmail"`
		GranteeDeviceID      string          `json:"granteeDeviceId,omitempty"`
		Role                 string          `json:"role"`
		Status               string          `json:"status"`
		InviteTokenHash      string          `json:"inviteTokenHash"`
		InviteTokenExpiresAt json.RawMessage `json:"inviteTokenExpiresAt"`
		GrantExpiresAt       json.RawMessage `json:"grantExpiresAt"`
		AcceptedAt           json.RawMessage `json:"acceptedAt,omitempty"`
		RevokedAt            json.RawMessage `json:"revokedAt,omitempty"`
		RevokedByUID         string          `json:"revokedByUid,omitempty"`
		CreatedAt            json.RawMessage `json:"createdAt"`
		UpdatedAt            json.RawMessage `json:"updatedAt"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("%w: invalid grant JSON", ErrInviteGrantInvalid)
	}
	integer := func(field string, encoded json.RawMessage) (int64, error) {
		if len(encoded) == 0 || bytes.Equal(encoded, []byte("null")) {
			return 0, nil
		}
		var number json.Number
		if err := json.Unmarshal(encoded, &number); err != nil {
			return 0, fmt.Errorf("%w: %s is not numeric", ErrInviteGrantInvalid, field)
		}
		value, err := strconv.ParseInt(number.String(), 10, 64)
		if err != nil || !validShareGrantCJSONInteger(value) {
			return 0, nil
		}
		return value, nil
	}
	inviteTokenExpiresAt, err := integer("inviteTokenExpiresAt", raw.InviteTokenExpiresAt)
	if err != nil {
		return nil, err
	}
	grantExpiresAt, err := integer("grantExpiresAt", raw.GrantExpiresAt)
	if err != nil {
		return nil, err
	}
	acceptedAt, err := integer("acceptedAt", raw.AcceptedAt)
	if err != nil {
		return nil, err
	}
	revokedAt, err := integer("revokedAt", raw.RevokedAt)
	if err != nil {
		return nil, err
	}
	createdAt, err := integer("createdAt", raw.CreatedAt)
	if err != nil {
		return nil, err
	}
	updatedAt, err := integer("updatedAt", raw.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &shareGrant{
		GrantID:              raw.GrantID,
		DeviceID:             raw.DeviceID,
		OwnerUID:             raw.OwnerUID,
		OwnerEmail:           raw.OwnerEmail,
		GranteeUID:           raw.GranteeUID,
		GranteeEmail:         raw.GranteeEmail,
		GranteeDeviceID:      raw.GranteeDeviceID,
		Role:                 raw.Role,
		Status:               raw.Status,
		InviteTokenHash:      raw.InviteTokenHash,
		InviteTokenExpiresAt: inviteTokenExpiresAt,
		GrantExpiresAt:       grantExpiresAt,
		AcceptedAt:           acceptedAt,
		RevokedAt:            revokedAt,
		RevokedByUID:         raw.RevokedByUID,
		CreatedAt:            createdAt,
		UpdatedAt:            updatedAt,
	}, nil
}

func (s *RedisStateStore) ListShareGrants(ctx context.Context) ([]*shareGrant, error) {
	keys, err := scanKeys(ctx, s.rdb, rKeyGrant+"*")
	if err != nil {
		return nil, err
	}
	var grantKeys []string
	for _, k := range keys {
		if !strings.Contains(k, "~idx~") {
			grantKeys = append(grantKeys, k)
		}
	}
	return mgetGrants(ctx, s.rdb, grantKeys)
}

func (s *RedisStateStore) ListShareGrantsByDevice(ctx context.Context, deviceID string) ([]*shareGrant, error) {
	ids, err := s.rdb.SMembers(ctx, rKeyGrantDevIdx+deviceID).Result()
	if err != nil {
		return nil, err
	}
	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i] = rKeyGrant + id
	}
	return mgetGrants(ctx, s.rdb, keys)
}

func (s *RedisStateStore) ListShareGrantsByGranteeUID(ctx context.Context, granteeUID string) ([]*shareGrant, error) {
	ids, err := s.rdb.SMembers(ctx, rKeyGrantGranteeIdx+granteeUID).Result()
	if err != nil {
		return nil, err
	}
	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i] = rKeyGrant + id
	}
	return mgetGrants(ctx, s.rdb, keys)
}

func (s *RedisStateStore) ListAllShareGrantsByDevice(ctx context.Context, deviceID string) ([]*shareGrant, error) {
	ids, err := s.rdb.SMembers(ctx, rKeyGrantDevAllIdx+deviceID).Result()
	if err != nil {
		return nil, err
	}
	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i] = rKeyGrant + id
	}
	return mgetGrants(ctx, s.rdb, keys)
}

func (s *RedisStateStore) DeleteShareGrantFromDeviceIndex(ctx context.Context, deviceID, grantID string) error {
	return s.rdb.SRem(ctx, rKeyGrantDevIdx+deviceID, grantID).Err()
}

func (s *RedisStateStore) SaveInviteGrantMapping(ctx context.Context, tokenHash, grantID string) error {
	return s.rdb.Set(ctx, rKeyInviteMap+tokenHash, grantID, 0).Err()
}

func (s *RedisStateStore) GetInviteGrantID(ctx context.Context, tokenHash string) (string, bool, error) {
	val, err := s.rdb.Get(ctx, rKeyInviteMap+tokenHash).Result()
	if errors.Is(err, redis.Nil) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

func (s *RedisStateStore) DeleteInviteGrantMapping(ctx context.Context, tokenHash string) error {
	return s.rdb.Del(ctx, rKeyInviteMap+tokenHash).Err()
}

func (s *RedisStateStore) CountShareGrants(ctx context.Context) (int, error) {
	return countExcludingIndex(ctx, s.rdb, rKeyGrant)
}

// Lua: atomic invite acceptance with all validations.
var luaAcceptInvite = redis.NewScript(`
local inviteKey = KEYS[1]
local grantKey = KEYS[2]

local grantID = redis.call('GET', inviteKey)
if not grantID then return redis.error_reply('invite_not_found') end

local grantData = redis.call('GET', grantKey)
if not grantData then
  redis.call('DEL', inviteKey)
  return redis.error_reply('invite_grant_not_found')
end

local grant = cjson.decode(grantData)
local maxExactCJSONInteger = 99999999999999
local function validPersistedInteger(value)
  if value == nil then return true end
  return type(value) == 'number'
    and value >= 0
    and value <= maxExactCJSONInteger
    and value == math.floor(value)
end
local integerFields = {
  'inviteTokenExpiresAt', 'grantExpiresAt', 'acceptedAt',
  'revokedAt', 'createdAt', 'updatedAt'
}
for _, field in ipairs(integerFields) do
  if not validPersistedInteger(grant[field]) then
    return redis.error_reply('invite_grant_invalid_integer:' .. field)
  end
end
local now = tonumber(ARGV[1])
if not validPersistedInteger(now) then
  return redis.error_reply('invite_grant_invalid_integer:now')
end
if grant.status ~= 'pending' then
  redis.call('DEL', inviteKey)
  return redis.error_reply('invite_status:' .. (grant.status or 'unknown'))
end

local expiresAt = tonumber(grant.inviteTokenExpiresAt) or 0
if expiresAt > 0 and now > expiresAt then
  grant.status = 'expired'
  grant.updatedAt = now
  redis.call('SET', grantKey, cjson.encode(grant))
  redis.call('DEL', inviteKey)
  return redis.error_reply('invite_expired')
end

local acceptorEmail = ARGV[2]
if grant.granteeEmail ~= '' and grant.granteeEmail ~= acceptorEmail then
  return redis.error_reply('invite_email_mismatch')
end

grant.status = 'active'
grant.granteeUid = ARGV[3]
grant.acceptedAt = now
grant.updatedAt = now
local granteeDeviceID = ARGV[4]
if granteeDeviceID ~= '' then
  grant.granteeDeviceId = granteeDeviceID
end
redis.call('SET', grantKey, cjson.encode(grant))
redis.call('DEL', inviteKey)

-- Update grantee index
local granteeUID = ARGV[3]
if granteeUID ~= '' then
  redis.call('SADD', KEYS[3], grant.grantId or ARGV[5])
end

return cjson.encode(grant)
`)

func (s *RedisStateStore) AcceptShareInviteAtomic(ctx context.Context, tokenHash, acceptorUID, acceptorEmail, granteeDeviceID string, now int64) (*shareGrant, error) {
	if !validShareGrantCJSONInteger(now) {
		return nil, fmt.Errorf("%w: acceptance time is outside the supported range", ErrInviteGrantInvalid)
	}
	inviteKey := rKeyInviteMap + tokenHash

	// First get grantID to build the grant key
	grantID, err := s.rdb.Get(ctx, inviteKey).Result()
	if errors.Is(err, redis.Nil) {
		return nil, ErrInviteNotFound
	}
	if err != nil {
		return nil, err
	}

	grantKey := rKeyGrant + grantID
	granteeIdxKey := rKeyGrantGranteeIdx + acceptorUID

	result, err := luaAcceptInvite.Run(ctx, s.agentFenceRDB,
		[]string{inviteKey, grantKey, granteeIdxKey},
		now, acceptorEmail, acceptorUID, granteeDeviceID, grantID,
	).Text()
	if err != nil {
		msg := err.Error()
		switch {
		case strings.Contains(msg, "invite_not_found"):
			return nil, ErrInviteNotFound
		case strings.Contains(msg, "invite_grant_not_found"):
			return nil, ErrInviteGrantNotFound
		case strings.Contains(msg, "invite_expired"):
			return nil, ErrInviteExpired
		case strings.Contains(msg, "invite_email_mismatch"):
			return nil, ErrInviteEmailMismatch
		case strings.Contains(msg, "invite_grant_invalid_integer:"):
			return nil, ErrInviteGrantInvalid
		case strings.Contains(msg, "invite_status:"):
			status := strings.TrimPrefix(msg, "invite_status:")
			return nil, &InviteStatusError{Status: status}
		}
		if recovered, ok, readErr := s.recoverAcceptedShareGrant(grantID, acceptorUID, acceptorEmail, granteeDeviceID, now); ok {
			return recovered, nil
		} else if readErr != nil {
			return nil, errors.Join(err, fmt.Errorf("redis: read invite acceptance outcome: %w", readErr))
		}
		return nil, err
	}

	var g shareGrant
	if err := json.Unmarshal([]byte(result), &g); err != nil {
		if recovered, ok, readErr := s.recoverAcceptedShareGrant(grantID, acceptorUID, acceptorEmail, granteeDeviceID, now); ok {
			return recovered, nil
		} else if readErr != nil {
			return nil, errors.Join(err, fmt.Errorf("redis: read invite acceptance outcome: %w", readErr))
		}
		return nil, err
	}
	if err := validateShareGrantPersistedIntegers(&g); err != nil {
		return nil, err
	}
	return &g, nil
}

func (s *RedisStateStore) recoverAcceptedShareGrant(grantID, acceptorUID, acceptorEmail, granteeDeviceID string, now int64) (*shareGrant, bool, error) {
	recoveryCtx, cancel := context.WithTimeout(context.Background(), redisSessionOutcomeReadTimeout)
	defer cancel()
	recovered, found, err := s.GetShareGrant(recoveryCtx, grantID)
	if err != nil || !found || recovered == nil {
		return nil, false, err
	}
	if err := validateShareGrantPersistedIntegers(recovered); err != nil {
		return nil, false, err
	}
	if recovered.Status != "active" || recovered.GranteeUID != acceptorUID ||
		recovered.GranteeEmail != acceptorEmail || recovered.AcceptedAt != now || recovered.UpdatedAt != now {
		return nil, false, nil
	}
	if granteeDeviceID != "" && recovered.GranteeDeviceID != granteeDeviceID {
		return nil, false, nil
	}
	return recovered, true, nil
}

func (s *RedisStateStore) CreateShareGrantIfAbsent(ctx context.Context, grant *shareGrant, now int64) (*shareGrant, bool, error) {
	if grant == nil || grant.GrantID == "" || grant.DeviceID == "" || grant.GranteeEmail == "" {
		return nil, false, fmt.Errorf("invalid grant")
	}
	if err := validateShareGrantPersistedIntegers(grant); err != nil {
		return nil, false, err
	}

	// Read all grants for this device and check for existing pending/active grant
	// with the same grantee email under a WATCH to prevent TOCTOU races.
	grantKey := rKeyGrant + grant.GrantID
	devIdxKey := rKeyGrantDevIdx + grant.DeviceID
	devAllIdxKey := rKeyGrantDevAllIdx + grant.DeviceID

	for range 3 {
		err := s.rdb.Watch(ctx, func(tx *redis.Tx) error {
			// Check existing grants for this device
			grantIDs, err := tx.SMembers(ctx, devIdxKey).Result()
			if err != nil && !errors.Is(err, redis.Nil) {
				return err
			}
			for _, gid := range grantIDs {
				data, err := tx.Get(ctx, rKeyGrant+gid).Result()
				if err != nil {
					continue
				}
				var existing shareGrant
				if err := json.Unmarshal([]byte(data), &existing); err != nil {
					continue
				}
				if existing.GranteeEmail != grant.GranteeEmail {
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
					return fmt.Errorf("duplicate_grant")
				}
			}

			stored := cloneShareGrant(grant)
			data, err := json.Marshal(stored)
			if err != nil {
				return err
			}

			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.Set(ctx, grantKey, data, 0)
				pipe.SAdd(ctx, devIdxKey, grant.GrantID)
				pipe.SAdd(ctx, devAllIdxKey, grant.GrantID)
				return nil
			})
			return err
		}, devIdxKey)

		if err != nil {
			if err.Error() == "duplicate_grant" {
				return nil, false, nil
			}
			if recovered, exact, readErr := s.recoverCreatedShareGrant(grant); exact {
				return recovered, true, nil
			} else if readErr != nil && !errors.Is(err, redis.TxFailedErr) {
				return nil, false, errors.Join(err, fmt.Errorf("redis: read share grant creation outcome: %w", readErr))
			}
			if errors.Is(err, redis.TxFailedErr) {
				continue // retry on WATCH conflict
			}
			return nil, false, err
		}
		return cloneShareGrant(grant), true, nil
	}
	return nil, false, fmt.Errorf("transaction failed after retries")
}

func (s *RedisStateStore) recoverCreatedShareGrant(expected *shareGrant) (*shareGrant, bool, error) {
	if expected == nil || expected.GrantID == "" {
		return nil, false, nil
	}
	recoveryCtx, cancel := context.WithTimeout(context.Background(), redisSessionOutcomeReadTimeout)
	defer cancel()
	recovered, found, err := s.GetShareGrant(recoveryCtx, expected.GrantID)
	if err != nil || !found || recovered == nil {
		return nil, false, err
	}
	want, wantErr := json.Marshal(expected)
	got, gotErr := json.Marshal(recovered)
	if wantErr != nil || gotErr != nil {
		return nil, false, errors.Join(wantErr, gotErr)
	}
	if !bytes.Equal(want, got) {
		return nil, false, nil
	}
	return recovered, true, nil
}

// ── Integration Routes ───────────────────────────────────────────────

// A lookup can finish after another node has committed a delete. Respect
// its short-lived barrier even if the route is now absent from the cache.
var luaRestoreIntegrationRoute = redis.NewScript(`
if redis.call('EXISTS', KEYS[1], KEYS[2]) > 0 then return 0 end
redis.call('SET', KEYS[1], ARGV[1])
redis.call('SADD', KEYS[3], ARGV[2])
return 1
`)

func (s *RedisStateStore) RestoreIntegrationRoute(ctx context.Context, route *integrationRoute) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	stored := cloneIntegrationRoute(route)
	if stored.Version <= 0 {
		stored.Version = 1
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	return luaRestoreIntegrationRoute.Run(ctx, s.rdb, []string{
		rKeyRoute + stored.RouteID, rKeyRouteDeleteBarrier + stored.RouteID, rKeyRouteOwnerIdx + stored.OwnerUID,
	}, data, stored.RouteID).Err()
}

func (s *RedisStateStore) SaveIntegrationRoute(ctx context.Context, route *integrationRoute) error {
	if route == nil || route.RouteID == "" {
		return nil
	}
	key := rKeyRoute + route.RouteID

	for range 3 {
		err := s.rdb.Watch(ctx, func(tx *redis.Tx) error {
			oldData, err := tx.Get(ctx, key).Bytes()
			var old *integrationRoute
			if err == nil {
				old = new(integrationRoute)
				_ = json.Unmarshal(oldData, old)
				if old.Version <= 0 {
					old.Version = 1
				}
			} else if !errors.Is(err, redis.Nil) {
				return err
			}

			stored := cloneIntegrationRoute(route)
			if old != nil {
				if stored.Version <= 0 || stored.Version != old.Version {
					return ErrRouteVersionConflict
				}
				stored.Version = old.Version + 1
			} else if stored.Version <= 0 {
				stored.Version = 1
			}

			data, err := json.Marshal(stored)
			if err != nil {
				return err
			}

			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.Set(ctx, key, data, 0)
				if stored.OwnerUID != "" {
					pipe.SAdd(ctx, rKeyRouteOwnerIdx+stored.OwnerUID, stored.RouteID)
				}
				if old != nil && old.OwnerUID != "" && old.OwnerUID != stored.OwnerUID {
					pipe.SRem(ctx, rKeyRouteOwnerIdx+old.OwnerUID, stored.RouteID)
				}
				return nil
			})
			return err
		}, key)

		if errors.Is(err, redis.TxFailedErr) || errors.Is(err, ErrRouteVersionConflict) {
			continue // retry — key changed between GET and WATCH, or version drifted
		}
		return err
	}
	return ErrRouteVersionConflict
}

// Lua: atomically check owner route count and save a new route if under the limit.
var luaSaveRouteWithOwnerLimit = redis.NewScript(`
local routeKey = KEYS[1]
local ownerIdxKey = KEYS[2]
local data = ARGV[1]
local maxRoutes = tonumber(ARGV[2])
local routeID = ARGV[3]

if redis.call('EXISTS', routeKey) == 1 then
  return redis.error_reply('route_already_exists')
end

local count = redis.call('SCARD', ownerIdxKey)
if count >= maxRoutes then
  return redis.error_reply('route_limit_exceeded')
end

redis.call('SET', routeKey, data)
redis.call('SADD', ownerIdxKey, routeID)
return 1
`)

// SaveIntegrationRouteWithOwnerLimit atomically saves a new integration route
// while enforcing the per-owner route limit via a Lua script to prevent
// TOCTOU races from concurrent route creation requests.
func (s *RedisStateStore) SaveIntegrationRouteWithOwnerLimit(ctx context.Context, route *integrationRoute, maxRoutes int) error {
	if route == nil || route.RouteID == "" {
		return nil
	}
	stored := cloneIntegrationRoute(route)
	if stored.Version <= 0 {
		stored.Version = 1
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return fmt.Errorf("redis: marshal route: %w", err)
	}
	routeKey := rKeyRoute + stored.RouteID
	ownerIdxKey := rKeyRouteOwnerIdx + stored.OwnerUID

	_, err = luaSaveRouteWithOwnerLimit.Run(ctx, s.rdb,
		[]string{routeKey, ownerIdxKey},
		data, maxRoutes, stored.RouteID,
	).Result()
	if err != nil {
		if strings.Contains(err.Error(), "route_limit_exceeded") {
			return fmt.Errorf("route_limit_exceeded")
		}
		if strings.Contains(err.Error(), "route_already_exists") {
			return fmt.Errorf("route_already_exists")
		}
		return err
	}
	return nil
}

func (s *RedisStateStore) GetIntegrationRoute(ctx context.Context, routeID string) (*integrationRoute, bool, error) {
	data, err := s.rdb.Get(ctx, rKeyRoute+routeID).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var r integrationRoute
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, false, err
	}
	if r.Version <= 0 {
		r.Version = 1
	}
	return &r, true, nil
}

func (s *RedisStateStore) UpdateIntegrationRoute(ctx context.Context, routeID string, mutateFn IntegrationRouteMutator) (*integrationRoute, error) {
	if mutateFn == nil {
		return nil, nil
	}
	key := rKeyRoute + routeID

	for range 3 {
		data, err := s.rdb.Get(ctx, key).Bytes()
		if errors.Is(err, redis.Nil) {
			return nil, ErrRouteNotFound
		}
		if err != nil {
			return nil, err
		}
		var current integrationRoute
		if err := json.Unmarshal(data, &current); err != nil {
			return nil, err
		}
		baseVersion := current.Version
		if baseVersion <= 0 {
			baseVersion = 1
		}
		working := cloneIntegrationRoute(&current)
		working.Version = baseVersion
		if err := mutateFn(working); err != nil {
			return nil, err
		}
		working.Version = baseVersion + 1

		newData, err := json.Marshal(working)
		if err != nil {
			return nil, err
		}

		err = s.rdb.Watch(ctx, func(tx *redis.Tx) error {
			curr, err := tx.Get(ctx, key).Bytes()
			if err != nil {
				return err
			}
			var check integrationRoute
			if err := json.Unmarshal(curr, &check); err != nil {
				return err
			}
			checkVer := check.Version
			if checkVer <= 0 {
				checkVer = 1
			}
			if checkVer != baseVersion {
				return ErrRouteVersionConflict
			}
			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.Set(ctx, key, newData, 0)
				if current.OwnerUID != working.OwnerUID {
					if current.OwnerUID != "" {
						pipe.SRem(ctx, rKeyRouteOwnerIdx+current.OwnerUID, routeID)
					}
					if working.OwnerUID != "" {
						pipe.SAdd(ctx, rKeyRouteOwnerIdx+working.OwnerUID, routeID)
					}
				}
				return nil
			})
			return err
		}, key)

		if errors.Is(err, redis.TxFailedErr) || errors.Is(err, ErrRouteVersionConflict) {
			continue // retry — key changed between GET and WATCH, or version drifted
		}
		if err != nil {
			return nil, err
		}
		return cloneIntegrationRoute(working), nil
	}
	return nil, ErrRouteVersionConflict
}

func (s *RedisStateStore) SetIntegrationRouteStatus(ctx context.Context, routeID string, status string, updatedAt string) error {
	return s.updateRouteField(ctx, routeID, func(r *integrationRoute) {
		r.Status = status
		r.UpdatedAt = updatedAt
		r.Version++
	})
}

// Read the owner and remove the route, activation, lease and owner index in
// one atomic operation. A concurrent restore must either lose to the barrier
// or publish its owner before this script runs.
var luaDeleteIntegrationRoutes = redis.NewScript(`
local mode = ARGV[1]
for i = 1, #KEYS, 4 do
  local offset = 4 + ((i-1) / 2)
  local id, priorOwner = ARGV[offset], ARGV[offset+1]
  local raw = redis.call('GET', KEYS[i])
  if raw then
    local owner = cjson.decode(raw).owner_uid or ''
    if owner ~= '' then redis.call('SREM', ARGV[3] .. owner, id) end
  end
  if priorOwner ~= '' then redis.call('SREM', ARGV[3] .. priorOwner, id) end
  if mode == 'barrier' or (mode == 'restore' and raw) then
    redis.call('SET', KEYS[i+3], '1', 'PX', ARGV[2])
  end
  if raw or mode ~= 'delete' then redis.call('DEL', KEYS[i], KEYS[i+1], KEYS[i+2]) end
end
return 1
`)

func (s *RedisStateStore) deleteIntegrationRoutes(ctx context.Context, mode string, routes []*integrationRoute) error {
	keys := make([]string, 0, len(routes)*4)
	args := []any{mode, routeDeletionBarrierTTL.Milliseconds(), rKeyRouteOwnerIdx}
	for _, r := range routes {
		id := r.RouteID
		keys = append(keys, rKeyRoute+id, rKeyActiveRoute+id, rKeyRouteLease+id, rKeyRouteDeleteBarrier+id)
		args = append(args, id, r.OwnerUID)
	}
	return luaDeleteIntegrationRoutes.Run(ctx, s.rdb, keys, args...).Err()
}

func (s *RedisStateStore) DeleteIntegrationRoute(ctx context.Context, routeID string) error {
	return s.deleteIntegrationRoutes(ctx, "delete", []*integrationRoute{{RouteID: routeID}})
}

func (s *RedisStateStore) DeleteIntegrationRouteWithBarrier(ctx context.Context, routeID string) error {
	return s.deleteIntegrationRoutes(ctx, "barrier", []*integrationRoute{{RouteID: routeID}})
}

func (s *RedisStateStore) ReconcileDeletedRoutes(ctx context.Context, deleted []*integrationRoute) error {
	return s.deleteIntegrationRoutes(ctx, "restore", deleted)
}

var luaRollbackRouteCreate = redis.NewScript(`
if redis.call('GET', KEYS[1]) ~= ARGV[1] or redis.call('EXISTS', KEYS[2], KEYS[3]) ~= 0 then return 0 end
redis.call('SET', KEYS[4], '1', 'PX', ARGV[3])
redis.call('SREM', KEYS[5], ARGV[2])
return redis.call('DEL', KEYS[1])
`)

func (s *RedisStateStore) RollbackIntegrationRouteCreate(ctx context.Context, created integrationRoute) (bool, error) {
	raw, err := json.Marshal(created)
	if err != nil {
		return false, err
	}
	id := created.RouteID
	keys := []string{rKeyRoute + id, rKeyActiveRoute + id, rKeyRouteLease + id, rKeyRouteDeleteBarrier + id, rKeyRouteOwnerIdx + created.OwnerUID}
	removed, err := luaRollbackRouteCreate.Run(ctx, s.rdb, keys, raw, id, routeDeletionBarrierTTL.Milliseconds()).Int()
	return removed == 1, err
}

func (s *RedisStateStore) TouchIntegrationRouteLastUsed(ctx context.Context, routeID string, ts string) error {
	return s.updateRouteField(ctx, routeID, func(r *integrationRoute) {
		r.TokenLastUsedAt = ts
		r.UpdatedAt = ts
	})
}

func (s *RedisStateStore) ListIntegrationRoutesByOwner(ctx context.Context, ownerUID string) ([]*integrationRoute, error) {
	ids, err := s.rdb.SMembers(ctx, rKeyRouteOwnerIdx+ownerUID).Result()
	if err != nil {
		return nil, err
	}
	keys := make([]string, len(ids))
	for i, id := range ids {
		keys[i] = rKeyRoute + id
	}
	return mgetRoutes(ctx, s.rdb, keys)
}

func (s *RedisStateStore) SetActiveRouteDevice(ctx context.Context, routeID, deviceID string) error {
	return s.rdb.Set(ctx, rKeyActiveRoute+routeID, deviceID, 0).Err()
}

func (s *RedisStateStore) GetActiveRouteDevice(ctx context.Context, routeID string) (string, bool, error) {
	val, err := s.rdb.Get(ctx, rKeyActiveRoute+routeID).Result()
	if errors.Is(err, redis.Nil) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	var binding activeRouteBinding
	if json.Unmarshal([]byte(val), &binding) == nil && binding.DeviceID != "" {
		return binding.DeviceID, true, nil
	}
	return val, true, nil
}

var luaGetRoutableRouteActivation = redis.NewScript(`
local routeRaw = redis.call('GET', KEYS[1])
local bindingRaw = redis.call('GET', KEYS[2])
local leaseRaw = redis.call('GET', KEYS[3])
if not routeRaw or not bindingRaw or not leaseRaw or redis.call('PTTL', KEYS[3]) <= 0 then
  return ''
end
local okRoute, route = pcall(cjson.decode, routeRaw)
local okBinding, binding = pcall(cjson.decode, bindingRaw)
local okLease, lease = pcall(cjson.decode, leaseRaw)
if not okRoute or not okBinding or not okLease then return '' end
local expected = ARGV[1]
if expected == '' or
   (route.status or '') ~= 'active' or
   (route.activation_status_token or '') ~= expected or
   (binding.owner_token or '') ~= expected or
   (lease.OwnerToken or '') ~= expected or
   (route.device_id or '') ~= (binding.device_id or '') or
   (binding.node_id or '') == '' or
   (binding.node_id or '') ~= (lease.NodeID or '') then
  return ''
end
return binding.device_id or ''
`)

func (s *RedisStateStore) GetRoutableRouteActivation(ctx context.Context, routeID, ownerToken string) (string, bool, error) {
	ownerToken = strings.TrimSpace(ownerToken)
	if ownerToken == "" {
		return "", false, nil
	}
	deviceID, err := luaGetRoutableRouteActivation.Run(ctx, s.rdb,
		[]string{rKeyRoute + routeID, rKeyActiveRoute + routeID, rKeyRouteLease + routeID},
		ownerToken,
	).Text()
	if errors.Is(err, redis.Nil) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	deviceID = strings.TrimSpace(deviceID)
	return deviceID, deviceID != "", nil
}

func (s *RedisStateStore) getRouteActivationBinding(ctx context.Context, routeID string) (activeRouteBinding, bool, error) {
	val, err := s.rdb.Get(ctx, rKeyActiveRoute+routeID).Bytes()
	if errors.Is(err, redis.Nil) {
		return activeRouteBinding{}, false, nil
	}
	if err != nil {
		return activeRouteBinding{}, false, err
	}
	var binding activeRouteBinding
	if err := json.Unmarshal(val, &binding); err != nil {
		return activeRouteBinding{}, false, nil
	}
	return binding, binding.DeviceID != "", nil
}

func (s *RedisStateStore) DeleteActiveRoute(ctx context.Context, routeID string) error {
	return s.rdb.Del(ctx, rKeyActiveRoute+routeID).Err()
}

var luaClaimRouteActivation = redis.NewScript(`
local leaseKey = KEYS[1]
local activeKey = KEYS[2]
local routeKey = KEYS[3]
local nodeID = ARGV[1]
local ownerToken = ARGV[2]
local ttlMs = tonumber(ARGV[3])
local routeID = ARGV[4]
local deviceID = ARGV[5]
local activeJSON = ARGV[6]
local pendingAt = ARGV[7]

local previousDevice = ''
local activeRaw = redis.call('GET', activeKey)
local active = nil
if activeRaw then
  local ok, decoded = pcall(cjson.decode, activeRaw)
  if ok and type(decoded) == 'table' then
    active = decoded
    previousDevice = active.device_id or ''
  else
    previousDevice = activeRaw
  end
end

local t = redis.call('TIME')
local nowMs = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local existing = redis.call('GET', leaseKey)
if existing then
  local lease = cjson.decode(existing)
  local expiresMs = tonumber(lease.ExpiresAtMs) or 0
  if nowMs < expiresMs and lease.NodeID ~= nodeID then
    return cjson.encode({claimed=false, previous_device=previousDevice, lease=lease})
  end
  if nowMs < expiresMs and lease.NodeID == nodeID and (lease.OwnerToken or '') == ownerToken and active and
     (active.device_id or '') == deviceID and (active.node_id or '') == nodeID and (active.owner_token or '') == ownerToken then
	local routeRaw = redis.call('GET', routeKey)
	if routeRaw then
	  local route = cjson.decode(routeRaw)
	  if (route.device_id or '') == deviceID and (route.status or '') ~= 'revoked' and
	     (route.activation_status_token or '') ~= ownerToken then
		route.activation_status_token = ownerToken
		route.deactivation_token = ''
		route.updated_at = pendingAt
		route.version = (tonumber(route.version) or 1) + 1
		redis.call('SET', routeKey, cjson.encode(route))
	  end
	end
    return cjson.encode({claimed=true, previous_device=(active.previous_device_id or ''), lease=lease})
  end
end

local lease = {
  RouteID=routeID,
  NodeID=nodeID,
  OwnerToken=ownerToken,
  ExpiresAtMs=nowMs + ttlMs
}
redis.call('PSETEX', leaseKey, ttlMs, cjson.encode(lease))
local nextActive = cjson.decode(activeJSON)
nextActive.previous_device_id = previousDevice
redis.call('SET', activeKey, cjson.encode(nextActive))
local routeRaw = redis.call('GET', routeKey)
if routeRaw then
  local route = cjson.decode(routeRaw)
	if (route.device_id or '') == deviceID and (route.status or '') ~= 'revoked' then
	local changed = false
	if (route.status or '') == 'active' then
	  route.status = 'provisioned'
	  changed = true
	end
	if (route.activation_status_token or '') ~= ownerToken or (route.deactivation_token or '') ~= '' then
	  route.activation_status_token = ownerToken
    route.deactivation_token = ''
	  changed = true
	end
	if changed then
	  route.updated_at = pendingAt
    route.version = (tonumber(route.version) or 1) + 1
    redis.call('SET', routeKey, cjson.encode(route))
	end
  end
end
return cjson.encode({claimed=true, previous_device=previousDevice, lease=lease})
`)

func (s *RedisStateStore) ClaimRouteActivation(ctx context.Context, routeID, nodeID, deviceID, ownerToken string, ttl time.Duration) (RouteLease, string, bool, error) {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	bindingData, err := json.Marshal(activeRouteBinding{DeviceID: deviceID, NodeID: nodeID, OwnerToken: ownerToken})
	if err != nil {
		return RouteLease{}, "", false, err
	}
	result, err := luaClaimRouteActivation.Run(ctx, s.agentFenceRDB,
		[]string{rKeyRouteLease + routeID, rKeyActiveRoute + routeID, rKeyRoute + routeID},
		nodeID, ownerToken, ttl.Milliseconds(), routeID, deviceID, bindingData, time.Now().UTC().Format(time.RFC3339Nano),
	).Text()
	if err != nil {
		lease, found, readErr := s.GetRouteLease(ctx, routeID)
		binding, bindingFound, bindingErr := s.getRouteActivationBinding(ctx, routeID)
		if readErr == nil && bindingErr == nil && found && bindingFound && lease.NodeID == nodeID && lease.OwnerToken == ownerToken && binding.DeviceID == deviceID && binding.NodeID == nodeID && binding.OwnerToken == ownerToken {
			return lease, binding.PreviousDeviceID, true, nil
		}
		return RouteLease{}, "", false, err
	}
	var raw struct {
		Claimed        bool   `json:"claimed"`
		PreviousDevice string `json:"previous_device"`
		Lease          struct {
			RouteID     string `json:"RouteID"`
			NodeID      string `json:"NodeID"`
			OwnerToken  string `json:"OwnerToken"`
			ExpiresAtMs int64  `json:"ExpiresAtMs"`
		} `json:"lease"`
	}
	if err := json.Unmarshal([]byte(result), &raw); err != nil {
		return RouteLease{}, "", false, err
	}
	return RouteLease{
		RouteID: raw.Lease.RouteID, NodeID: raw.Lease.NodeID, OwnerToken: raw.Lease.OwnerToken,
		ExpiresAt: time.UnixMilli(raw.Lease.ExpiresAtMs).UTC(),
	}, raw.PreviousDevice, raw.Claimed, nil
}

var luaRenewRouteActivationLease = redis.NewScript(`
local key = KEYS[1]
local nodeID = ARGV[1]
local ownerToken = ARGV[2]
local ttlMs = tonumber(ARGV[3])
local renewalAttempt = ARGV[4]

local t = redis.call('TIME')
local nowMs = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local existing = redis.call('GET', key)
if not existing then return '' end
local lease = cjson.decode(existing)
if lease.NodeID ~= nodeID or (lease.OwnerToken or '') ~= ownerToken then return '' end
if (lease.RenewalAttempt or '') == renewalAttempt then return existing end
local expiresMs = tonumber(lease.ExpiresAtMs) or 0
if nowMs > expiresMs then return '' end
lease.ExpiresAtMs = nowMs + ttlMs
lease.RenewalAttempt = renewalAttempt
local encoded = cjson.encode(lease)
redis.call('PSETEX', key, ttlMs, encoded)
return encoded
`)

func (s *RedisStateStore) RenewRouteActivationLease(ctx context.Context, routeID, nodeID, ownerToken string, ttl time.Duration) (RouteLease, bool, error) {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	renewalAttempt := randomAttemptNonce()
	result, err := luaRenewRouteActivationLease.Run(ctx, s.agentFenceRDB,
		[]string{rKeyRouteLease + routeID}, nodeID, ownerToken, ttl.Milliseconds(), renewalAttempt,
	).Text()
	if err != nil {
		// Read back only inside the caller's existing per-route budget. If that
		// deadline is already spent, returning ambiguity is safer than turning a
		// one-second heartbeat slot into three seconds and letting later batches
		// miss the 15-second lease TTL.
		lease, found, readErr := s.GetRouteLease(ctx, routeID)
		if readErr == nil && found && lease.NodeID == nodeID && lease.OwnerToken == ownerToken && lease.RenewalAttempt == renewalAttempt {
			return lease, true, nil
		}
		return RouteLease{}, false, err
	}
	if result == "" {
		return RouteLease{}, false, nil
	}
	var raw struct {
		RouteID        string `json:"RouteID"`
		NodeID         string `json:"NodeID"`
		OwnerToken     string `json:"OwnerToken"`
		RenewalAttempt string `json:"RenewalAttempt"`
		ExpiresAtMs    int64  `json:"ExpiresAtMs"`
	}
	if err := json.Unmarshal([]byte(result), &raw); err != nil {
		return RouteLease{}, false, err
	}
	return RouteLease{
		RouteID: raw.RouteID, NodeID: raw.NodeID, OwnerToken: raw.OwnerToken, RenewalAttempt: raw.RenewalAttempt,
		ExpiresAt: time.UnixMilli(raw.ExpiresAtMs).UTC(),
	}, true, nil
}

var luaSetRouteActivationStatus = redis.NewScript(`
local activeKey = KEYS[1]
local leaseKey = KEYS[2]
local routeKey = KEYS[3]
local outcomeKey = KEYS[4]
local outcomeIndexKey = KEYS[5]
local nodeID = ARGV[1]
local deviceID = ARGV[2]
local ownerToken = ARGV[3]
local status = ARGV[4]
local updatedAt = ARGV[5]
local outcomeTTL = tonumber(ARGV[6])
local outcomeCap = tonumber(ARGV[7])

if redis.call('GET', outcomeKey) == '1' then return 1 end
if not outcomeTTL or outcomeTTL <= 0 or not outcomeCap or outcomeCap <= 0 then
  return redis.error_reply('invalid_route_outcome_limits')
end
local outcomeIndexType = redis.call('TYPE', outcomeIndexKey)['ok']
if outcomeIndexType ~= 'none' and outcomeIndexType ~= 'zset' then
  return redis.error_reply('invalid_route_outcome_index')
end

local activeRaw = redis.call('GET', activeKey)
if not activeRaw then return 0 end
local ok, active = pcall(cjson.decode, activeRaw)
if not ok or type(active) ~= 'table' then return 0 end
if (active.device_id or '') ~= deviceID or (active.node_id or '') ~= nodeID or (active.owner_token or '') ~= ownerToken then return 0 end

local leaseRaw = redis.call('GET', leaseKey)
if not leaseRaw then return 0 end
local lease = cjson.decode(leaseRaw)
if lease.NodeID ~= nodeID or (lease.OwnerToken or '') ~= ownerToken then return 0 end

local routeRaw = redis.call('GET', routeKey)
if not routeRaw then return 0 end
local route = cjson.decode(routeRaw)
if (route.device_id or '') ~= deviceID or (route.status or '') == 'revoked' then return 0 end

local redisNow = redis.call('TIME')
local nowMs = (tonumber(redisNow[1]) * 1000) + math.floor(tonumber(redisNow[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', outcomeIndexKey, '-inf', nowMs)
if not redis.call('ZSCORE', outcomeIndexKey, outcomeKey) and redis.call('ZCARD', outcomeIndexKey) >= outcomeCap then
  return redis.error_reply('route_outcome_capacity_reached')
end
local outcomeExpiresAt = nowMs + (outcomeTTL * 1000)
if (route.activation_status_token or '') == ownerToken and
   (route.status or '') == status and (route.updated_at or '') == updatedAt then
  redis.call('SET', outcomeKey, '1', 'EX', outcomeTTL)
  redis.call('ZADD', outcomeIndexKey, outcomeExpiresAt, outcomeKey)
  return 1
end
route.status = status
route.updated_at = updatedAt
route.activation_status_token = ownerToken
route.deactivation_token = ''
route.version = (tonumber(route.version) or 1) + 1
redis.call('SET', routeKey, cjson.encode(route))
redis.call('SET', outcomeKey, '1', 'EX', outcomeTTL)
redis.call('ZADD', outcomeIndexKey, outcomeExpiresAt, outcomeKey)
return 1
`)

func (s *RedisStateStore) SetRouteActivationStatus(ctx context.Context, routeID, nodeID, deviceID, ownerToken, status, updatedAt string) (bool, error) {
	outcomeID := routeActivationOutcomeID("activate", routeID, nodeID, deviceID, ownerToken, status, updatedAt)
	result, err := luaSetRouteActivationStatus.Run(ctx, s.agentFenceRDB,
		[]string{rKeyActiveRoute + routeID, rKeyRouteLease + routeID, rKeyRoute + routeID, rKeyRouteOutcome + outcomeID, rKeyRouteOutcomeIdx},
		nodeID, deviceID, ownerToken, status, updatedAt, int64(routeActivationOutcomeRetention/time.Second), s.maxRouteOutcomes,
	).Int()
	if err != nil {
		committed, readErr := s.routeActivationOutcomeCommitted(ctx, outcomeID)
		if readErr == nil && committed {
			return true, nil
		}
		return false, err
	}
	return result == 1, nil
}

var luaDeactivateRouteActivation = redis.NewScript(`
local activeKey = KEYS[1]
local leaseKey = KEYS[2]
local routeKey = KEYS[3]
local outcomeKey = KEYS[4]
local outcomeIndexKey = KEYS[5]
local nodeID = ARGV[1]
local deviceID = ARGV[2]
local ownerToken = ARGV[3]
local status = ARGV[4]
local updatedAt = ARGV[5]
local outcomeTTL = tonumber(ARGV[6])
local outcomeCap = tonumber(ARGV[7])

if redis.call('GET', outcomeKey) == '1' then return 1 end
if not outcomeTTL or outcomeTTL <= 0 or not outcomeCap or outcomeCap <= 0 then
  return redis.error_reply('invalid_route_outcome_limits')
end
local outcomeIndexType = redis.call('TYPE', outcomeIndexKey)['ok']
if outcomeIndexType ~= 'none' and outcomeIndexType ~= 'zset' then
  return redis.error_reply('invalid_route_outcome_index')
end

local activeRaw = redis.call('GET', activeKey)
if not activeRaw then return 0 end
local ok, active = pcall(cjson.decode, activeRaw)
if not ok or type(active) ~= 'table' then return 0 end
if (active.device_id or '') ~= deviceID or (active.node_id or '') ~= nodeID or (active.owner_token or '') ~= ownerToken then
  return 0
end

local leaseRaw = redis.call('GET', leaseKey)
if leaseRaw then
  local lease = cjson.decode(leaseRaw)
  if lease.NodeID ~= nodeID or (lease.OwnerToken or '') ~= ownerToken then return 0 end
end

local routeRaw = redis.call('GET', routeKey)
local route = nil
local updateRoute = false
if routeRaw then
  route = cjson.decode(routeRaw)
  if (route.device_id or '') == deviceID and (route.status or '') ~= 'revoked' then
    updateRoute = true
  end
end

local redisNow = redis.call('TIME')
local nowMs = (tonumber(redisNow[1]) * 1000) + math.floor(tonumber(redisNow[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', outcomeIndexKey, '-inf', nowMs)
if not redis.call('ZSCORE', outcomeIndexKey, outcomeKey) and redis.call('ZCARD', outcomeIndexKey) >= outcomeCap then
  return redis.error_reply('route_outcome_capacity_reached')
end
local outcomeExpiresAt = nowMs + (outcomeTTL * 1000)
if updateRoute then
  route.status = status
  route.updated_at = updatedAt
  route.deactivation_token = ownerToken
  route.version = (tonumber(route.version) or 1) + 1
  redis.call('SET', routeKey, cjson.encode(route))
end
redis.call('DEL', activeKey)
redis.call('DEL', leaseKey)
redis.call('SET', outcomeKey, '1', 'EX', outcomeTTL)
redis.call('ZADD', outcomeIndexKey, outcomeExpiresAt, outcomeKey)
return 1
`)

func (s *RedisStateStore) DeactivateRouteActivation(ctx context.Context, routeID, nodeID, deviceID, ownerToken, status, updatedAt string) (bool, error) {
	outcomeID := routeActivationOutcomeID("deactivate", routeID, nodeID, deviceID, ownerToken, status, updatedAt)
	result, err := luaDeactivateRouteActivation.Run(ctx, s.agentFenceRDB,
		[]string{rKeyActiveRoute + routeID, rKeyRouteLease + routeID, rKeyRoute + routeID, rKeyRouteOutcome + outcomeID, rKeyRouteOutcomeIdx},
		nodeID, deviceID, ownerToken, status, updatedAt, int64(routeActivationOutcomeRetention/time.Second), s.maxRouteOutcomes,
	).Int()
	if err != nil {
		committed, readErr := s.routeActivationOutcomeCommitted(ctx, outcomeID)
		if readErr == nil && committed {
			return true, nil
		}
		return false, err
	}
	return result == 1, nil
}

func (s *RedisStateStore) routeActivationOutcomeCommitted(ctx context.Context, outcomeID string) (bool, error) {
	if strings.TrimSpace(outcomeID) == "" {
		return false, nil
	}
	value, err := s.rdb.Get(ctx, rKeyRouteOutcome+outcomeID).Result()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return value == "1", nil
}

var luaAdminDeactivateRouteActivation = redis.NewScript(`
local routeKey = KEYS[1]
local activeKey = KEYS[2]
local leaseKey = KEYS[3]
local outcomeKey = KEYS[4]
local outcomeIndexKey = KEYS[5]
local expectedToken = ARGV[1]
local outcomeTTL = tonumber(ARGV[2])
local outcomeCap = tonumber(ARGV[3])

local prior = redis.call('GET', outcomeKey)
if prior then return prior end
if expectedToken == '' or not outcomeTTL or outcomeTTL <= 0 or not outcomeCap or outcomeCap <= 0 then
  return redis.error_reply('invalid_admin_deactivation')
end
local outcomeIndexType = redis.call('TYPE', outcomeIndexKey)['ok']
if outcomeIndexType ~= 'none' and outcomeIndexType ~= 'zset' then
  return redis.error_reply('invalid_route_outcome_index')
end

local routeRaw = redis.call('GET', routeKey)
if not routeRaw then return '' end
local okRoute, route = pcall(cjson.decode, routeRaw)
if not okRoute or type(route) ~= 'table' then return redis.error_reply('invalid_route_record') end
if (route.activation_status_token or '') ~= expectedToken then return '' end

local activeRaw = redis.call('GET', activeKey)
local leaseRaw = redis.call('GET', leaseKey)
local deviceID = ''
if activeRaw then
  local okActive, active = pcall(cjson.decode, activeRaw)
  if not okActive or type(active) ~= 'table' then return redis.error_reply('invalid_active_route_binding') end
  if (active.owner_token or '') ~= expectedToken then return '' end
  deviceID = active.device_id or ''
end
if leaseRaw then
  local okLease, lease = pcall(cjson.decode, leaseRaw)
  if not okLease or type(lease) ~= 'table' then return redis.error_reply('invalid_route_lease') end
  if (lease.OwnerToken or '') ~= expectedToken then return '' end
end

local redisNow = redis.call('TIME')
local nowMs = (tonumber(redisNow[1]) * 1000) + math.floor(tonumber(redisNow[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', outcomeIndexKey, '-inf', nowMs)
if not redis.call('ZSCORE', outcomeIndexKey, outcomeKey) and redis.call('ZCARD', outcomeIndexKey) >= outcomeCap then
  return redis.error_reply('route_outcome_capacity_reached')
end
local outcomeExpiresAt = nowMs + (outcomeTTL * 1000)
redis.call('DEL', activeKey)
redis.call('DEL', leaseKey)
local outcome = cjson.encode({deactivated=true, device_id=deviceID})
redis.call('SET', outcomeKey, outcome, 'EX', outcomeTTL)
redis.call('ZADD', outcomeIndexKey, outcomeExpiresAt, outcomeKey)
return outcome
`)

func (s *RedisStateStore) AdminDeactivateRouteActivation(ctx context.Context, routeID, expectedOwnerToken string) (string, bool, error) {
	expectedOwnerToken = strings.TrimSpace(expectedOwnerToken)
	if expectedOwnerToken == "" {
		return "", false, nil
	}
	attempt := randomAttemptNonce()
	outcomeKey := rKeyRouteAdminOutcome + attempt
	run := func(runCtx context.Context) (string, error) {
		return luaAdminDeactivateRouteActivation.Run(runCtx, s.agentFenceRDB,
			[]string{rKeyRoute + routeID, rKeyActiveRoute + routeID, rKeyRouteLease + routeID, outcomeKey, rKeyRouteOutcomeIdx},
			expectedOwnerToken, int64(routeActivationOutcomeRetention/time.Second), s.maxRouteOutcomes,
		).Text()
	}
	raw, err := run(ctx)
	if err != nil {
		runErr := err
		var readErr error
		raw, readErr = s.rdb.Get(ctx, outcomeKey).Result()
		if errors.Is(readErr, redis.Nil) {
			return "", false, runErr
		}
		if readErr != nil {
			return "", false, errors.Join(runErr, readErr)
		}
	}
	if strings.TrimSpace(raw) == "" {
		return "", false, nil
	}
	var outcome struct {
		Deactivated bool   `json:"deactivated"`
		DeviceID    string `json:"device_id"`
	}
	if err := json.Unmarshal([]byte(raw), &outcome); err != nil || !outcome.Deactivated {
		if err == nil {
			err = errors.New("invalid admin route deactivation outcome")
		}
		return "", false, err
	}
	return outcome.DeviceID, true, nil
}

func (s *RedisStateStore) CountIntegrationRoutes(ctx context.Context) (int, error) {
	return countExcludingIndex(ctx, s.rdb, rKeyRoute)
}

// updateRouteField atomically reads-modifies-writes a route record using
// WATCH/MULTI/EXEC so concurrent touches (e.g. last-used updates) cannot
// overwrite security-sensitive fields like token hashes.
func (s *RedisStateStore) updateRouteField(ctx context.Context, routeID string, fn func(*integrationRoute)) error {
	key := rKeyRoute + routeID
	for range 3 {
		err := s.rdb.Watch(ctx, func(tx *redis.Tx) error {
			data, err := tx.Get(ctx, key).Bytes()
			if errors.Is(err, redis.Nil) {
				return nil
			}
			if err != nil {
				return err
			}
			var r integrationRoute
			if err := json.Unmarshal(data, &r); err != nil {
				return err
			}
			fn(&r)
			out, err := json.Marshal(r)
			if err != nil {
				return err
			}
			_, err = tx.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
				pipe.Set(ctx, key, out, 0)
				return nil
			})
			return err
		}, key)
		if errors.Is(err, redis.TxFailedErr) {
			continue // key changed between WATCH and EXEC, retry
		}
		return err
	}
	return fmt.Errorf("redis: updateRouteField: too many retries for %s", routeID)
}

// ── Session Events (Redis Streams) ───────────────────────────────────

func (s *RedisStateStore) AppendSessionEvent(ctx context.Context, sessionID string, payload []byte, maxBacklog int) (sessionEvent, error) {
	return s.appendLifecycleSessionEventFenced(ctx, sessionID, "", payload, maxBacklog, "", "", "", "", "")
}

func (s *RedisStateStore) AppendLifecycleSessionEvent(ctx context.Context, sessionID string, payload []byte, maxBacklog int, attemptToken string) (sessionEvent, error) {
	if strings.TrimSpace(attemptToken) == "" {
		return sessionEvent{}, ErrIdempotencyAttemptMismatch
	}
	return s.appendLifecycleSessionEventFenced(ctx, sessionID, "", payload, maxBacklog, "", "", "", "", attemptToken)
}

func (s *RedisStateStore) AppendLifecycleSessionEventFenced(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, expectedOwnerUID, nodeID, connID, fenceToken, attemptToken string) (sessionEvent, error) {
	if err := validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken); err != nil {
		return sessionEvent{}, err
	}
	if strings.TrimSpace(attemptToken) == "" {
		return sessionEvent{}, ErrIdempotencyAttemptMismatch
	}
	return s.appendLifecycleSessionEventFenced(ctx, sessionID, deviceID, payload, maxBacklog, expectedOwnerUID, nodeID, connID, fenceToken, attemptToken)
}

func (s *RedisStateStore) appendLifecycleSessionEventFenced(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, expectedOwnerUID, nodeID, connID, fenceToken, attemptToken string) (sessionEvent, error) {
	streamKey := rKeyEvents + sessionID
	pubSubKey := rKeyEventsPubSub + sessionID
	maxLen := maxBacklog
	if maxLen <= 0 {
		maxLen = eventStreamMaxLen
	}
	state, found, err := s.GetSession(ctx, sessionID)
	if err != nil {
		return sessionEvent{}, err
	}
	if !found || state == nil {
		return sessionEvent{}, ErrSessionNotFound
	}
	if deviceID == "" {
		deviceID = state.DeviceID
	}
	device, deviceFound, err := s.GetDevice(ctx, deviceID)
	if err != nil {
		return sessionEvent{}, err
	}
	ownerUID := strings.TrimSpace(state.OwnerUID)
	if deviceFound && strings.TrimSpace(device.OwnerUID) != "" {
		ownerUID = strings.TrimSpace(device.OwnerUID)
	}
	if ownerUID == "" {
		ownerUID = "__unknown_owner__"
	}
	counters := redisEventCounterKeys(sessionID, deviceID, ownerUID)
	attemptTokenSum := sha256.Sum256([]byte(attemptToken))
	payloadSum := sha256.Sum256(payload)

	// Lifecycle event commits are non-idempotent. Automatic Redis retries can
	// replay XADD after a server-side commit whose reply was lost, duplicating
	// the event and every byte counter. Let the caller observe ambiguity rather
	// than issuing the mutation twice.
	entryID, err := s.eventStoreScript.Run(
		ctx, s.agentFenceRDB,
		[]string{streamKey, pubSubKey, rKeySession + sessionID, counters[0], counters[1], counters[2], counters[3], counters[4], rKeyDevice + deviceID, rKeyAgentOwner + deviceID, rKeyAgentFence + deviceID, rKeyLifecycleAttempts + sessionID, rKeyLifecycleAttemptAt + sessionID},
		strconv.Itoa(maxLen),
		"data",
		string(payload),
		deviceID,
		ownerUID,
		s.maxEventBytesDevice,
		s.maxEventBytesOwner,
		s.maxEventBytesGlobal,
		maxRetainedAgentEventBytes,
		strings.TrimSpace(expectedOwnerUID),
		"",
		nodeID,
		connID,
		fenceToken,
		"",
		"",
		attemptToken,
		fmt.Sprintf("%x", attemptTokenSum[:]),
		fmt.Sprintf("%x", payloadSum[:]),
		lifecycleAttemptRetention.Milliseconds(),
		maxLifecycleAttemptsPerSession,
	).Text()
	if err != nil {
		if strings.Contains(err.Error(), "session_not_found") {
			return sessionEvent{}, ErrSessionNotFound
		}
		if strings.Contains(err.Error(), "event_capacity_exceeded") {
			return sessionEvent{}, ErrEventCapacityExceeded
		}
		if strings.Contains(err.Error(), "lifecycle_event_conflict") {
			return sessionEvent{}, ErrIdempotencyAttemptMismatch
		}
		if strings.Contains(err.Error(), "agent_owner_mismatch") || strings.Contains(err.Error(), "event_scope_changed") {
			return sessionEvent{}, ErrAgentOwnershipLost
		}
		if strings.Contains(err.Error(), "agent_fence_lost") {
			return sessionEvent{}, ErrAgentOwnershipFenceLost
		}
		return sessionEvent{}, fmt.Errorf("redis: append event: %w", err)
	}

	return sessionEvent{ID: entryID, Data: payload}, nil
}

func (s *RedisStateStore) UpdateSessionAndAppendLifecycleEvent(ctx context.Context, sessionID, deviceID, expectedOwnerUID, expectedIdentityKey string, payload []byte, maxBacklog int, mutateFn SessionMutator) (*sessionState, sessionEvent, error) {
	if strings.TrimSpace(expectedOwnerUID) == "" {
		return nil, sessionEvent{}, ErrAgentOwnershipLost
	}
	return s.updateSessionAndAppendLifecycleEvent(ctx, sessionID, deviceID, payload, maxBacklog, expectedOwnerUID, expectedIdentityKey, "", "", "", mutateFn)
}

func (s *RedisStateStore) UpdateSessionAndAppendLifecycleEventFenced(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, expectedOwnerUID, expectedIdentityKey, nodeID, connID, fenceToken string, mutateFn SessionMutator) (*sessionState, sessionEvent, error) {
	if err := validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken); err != nil {
		return nil, sessionEvent{}, err
	}
	return s.updateSessionAndAppendLifecycleEvent(ctx, sessionID, deviceID, payload, maxBacklog, expectedOwnerUID, expectedIdentityKey, nodeID, connID, fenceToken, mutateFn)
}

func (s *RedisStateStore) updateSessionAndAppendLifecycleEvent(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, expectedOwnerUID, expectedIdentityKey, nodeID, connID, fenceToken string, mutateFn SessionMutator) (*sessionState, sessionEvent, error) {
	if maxBacklog <= 0 {
		maxBacklog = eventStreamMaxLen
	}
	current, found, err := s.GetSession(ctx, sessionID)
	if err != nil {
		return nil, sessionEvent{}, err
	}
	if !found || current == nil {
		return nil, sessionEvent{}, ErrSessionNotFound
	}
	if deviceID == "" {
		deviceID = current.DeviceID
	}
	if current.DeviceID != deviceID {
		if expectedOwnerUID != "" {
			return nil, sessionEvent{}, ErrAgentOwnershipLost
		}
		return nil, sessionEvent{}, errSessionNotLive
	}
	baseVersion := current.Version
	if baseVersion <= 0 {
		baseVersion = 1
	}
	working := cloneSessionState(current)
	working.Version = baseVersion
	if mutateFn != nil {
		if err := mutateFn(working); err != nil {
			return nil, sessionEvent{}, err
		}
	}
	if working.DeviceID != deviceID {
		if expectedOwnerUID != "" {
			return nil, sessionEvent{}, ErrAgentOwnershipLost
		}
		return nil, sessionEvent{}, errSessionNotLive
	}
	if err := checkCancelledIsTerminal(current, working); err != nil {
		return nil, sessionEvent{}, err
	}
	clampSessionLifecycleTimestamps(current, working)
	working.Version = baseVersion + 1
	replacement, err := json.Marshal(working)
	if err != nil {
		return nil, sessionEvent{}, err
	}
	device, deviceFound, err := s.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, sessionEvent{}, err
	}
	ownerUID := strings.TrimSpace(current.OwnerUID)
	if deviceFound && strings.TrimSpace(device.OwnerUID) != "" {
		ownerUID = strings.TrimSpace(device.OwnerUID)
	}
	if ownerUID == "" {
		ownerUID = "__unknown_owner__"
	}
	counters := redisEventCounterKeys(sessionID, deviceID, ownerUID)
	// The atomic state+event script must be sent at most once. In particular,
	// retrying a committed handshake hits its event-id short circuit and returns
	// created=0, which would suppress the live publish while reporting success.
	// The handler already performs exact state/event readback after ambiguity.
	result, err := s.eventStoreScript.Run(
		ctx, s.agentFenceRDB,
		[]string{
			rKeyEvents + sessionID, rKeyEventsPubSub + sessionID, rKeySession + sessionID,
			counters[0], counters[1], counters[2], counters[3], counters[4],
			rKeyDevice + deviceID, rKeyAgentOwner + deviceID, rKeyAgentFence + deviceID,
			"__noop__", "__noop__",
			requesterSessionIndexKey(current.DeviceID, current.RequesterUID),
			requesterSessionIndexKey(working.DeviceID, working.RequesterUID),
			rKeySessionDevIdx + deviceID,
		},
		strconv.Itoa(maxBacklog),
		"data",
		string(payload),
		deviceID,
		ownerUID,
		s.maxEventBytesDevice,
		s.maxEventBytesOwner,
		s.maxEventBytesGlobal,
		maxRetainedAgentEventBytes,
		strings.TrimSpace(expectedOwnerUID),
		expectedIdentityKey,
		nodeID,
		connID,
		fenceToken,
		baseVersion,
		string(replacement),
		"",
		"",
		"",
		0,
		0,
		defaultConversationIDForSession(sessionID),
		maxActiveSessionsPerRequesterDevice,
		maxRetainedSessionsPerDevice,
		maxRetainedSessionsPerRequesterDevice,
		rKeySession,
	).Result()
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "session_not_found"):
			return nil, sessionEvent{}, ErrSessionNotFound
		case strings.Contains(err.Error(), "session_version_conflict"):
			return nil, sessionEvent{}, ErrSessionVersionConflict
		case strings.Contains(err.Error(), "handshake_ack_conflict"):
			return nil, sessionEvent{}, ErrHandshakeAckConflict
		case strings.Contains(err.Error(), "session_cancelled"):
			return nil, sessionEvent{}, ErrSessionCancelled
		case strings.Contains(err.Error(), "event_capacity_exceeded"):
			return nil, sessionEvent{}, ErrEventCapacityExceeded
		case strings.Contains(err.Error(), "session_index_corrupt"):
			return nil, sessionEvent{}, ErrStateCapacityExceeded
		case strings.Contains(err.Error(), "session_record_corrupt"):
			return nil, sessionEvent{}, ErrStateCapacityExceeded
		case strings.Contains(err.Error(), "session_limit_exceeded"):
			return nil, sessionEvent{}, ErrSessionLimitExceeded
		case strings.Contains(err.Error(), "requester_retained_limit_exceeded"):
			return nil, sessionEvent{}, ErrRequesterRetainedSessionLimitExceeded
		case strings.Contains(err.Error(), "device_retained_limit_exceeded"):
			return nil, sessionEvent{}, ErrDeviceRetainedSessionLimitExceeded
		case strings.Contains(err.Error(), "agent_fence_lost"):
			return nil, sessionEvent{}, ErrAgentOwnershipFenceLost
		case strings.Contains(err.Error(), "device_identity_mismatch"):
			return nil, sessionEvent{}, ErrDeviceIdentityMismatch
		case strings.Contains(err.Error(), "agent_owner_mismatch"), strings.Contains(err.Error(), "event_scope_changed"):
			if strings.TrimSpace(expectedOwnerUID) == "" {
				return nil, sessionEvent{}, errSessionNotLive
			}
			return nil, sessionEvent{}, ErrAgentOwnershipLost
		default:
			return nil, sessionEvent{}, fmt.Errorf("redis: update session and append lifecycle event: %w", err)
		}
	}
	values, ok := result.([]interface{})
	if !ok || len(values) != 3 {
		return nil, sessionEvent{}, fmt.Errorf("redis: unexpected atomic session+lifecycle reply: %v", result)
	}
	entryID, _ := values[0].(string)
	rawState, _ := values[1].(string)
	created, _ := values[2].(int64)
	if entryID == "" || rawState == "" {
		return nil, sessionEvent{}, fmt.Errorf("redis: incomplete atomic session+lifecycle reply: %v", result)
	}
	var persisted sessionState
	if err := json.Unmarshal([]byte(rawState), &persisted); err != nil {
		return nil, sessionEvent{}, fmt.Errorf("redis: decode atomic session+lifecycle state: %w", err)
	}
	event := sessionEvent{ID: entryID}
	if created == 1 {
		event.Data = payload
	}
	return &persisted, event, nil
}

var luaAppendSessionEventAndAdvanceAgentSeq = redis.NewScript(`
local sessionKey = KEYS[1]
local streamKey = KEYS[2]
local pubSubKey = KEYS[3]
local deviceID = ARGV[1]
local handshakeID = ARGV[2]
local seq = tonumber(ARGV[3])
local payload = ARGV[4]
local ttl = tonumber(ARGV[5])
local maxLen = tonumber(ARGV[6])
local updatedAt = tonumber(ARGV[7])
local ownerUID = ARGV[8]

local raw = redis.call('GET', sessionKey)
if not raw then return redis.error_reply('session_not_found') end
local sess = cjson.decode(raw)
if sess.DeviceID ~= deviceID or sess.HandshakeID ~= handshakeID then
  return redis.error_reply('session_not_live')
end
if sess.Status == 'cancelled' then return redis.error_reply('session_cancelled') end
if sess.Status ~= 'agent_acknowledged' then return redis.error_reply('session_not_live') end
local scopeDeviceRaw = redis.call('GET', KEYS[9])
local actualOwner = sess.OwnerUID or ''
if scopeDeviceRaw then local scopeDevice = cjson.decode(scopeDeviceRaw); actualOwner = scopeDevice.OwnerUID or actualOwner end
if actualOwner == '' then actualOwner = '__unknown_owner__' end
if actualOwner ~= ownerUID then return redis.error_reply('event_scope_changed') end
if ARGV[13] ~= '' then
  if ARGV[16] == '' or redis.call('GET', KEYS[11]) ~= ARGV[16] then
    return redis.error_reply('agent_fence_lost')
  end
  local deviceRaw = redis.call('GET', KEYS[9])
  local lease = redis.call('GET', KEYS[10])
  if not deviceRaw or not lease then return redis.error_reply('agent_owner_mismatch') end
  local device = cjson.decode(deviceRaw)
  if (device.OwnerUID or '') ~= ARGV[13] or lease ~= ARGV[14] .. ':' .. ARGV[15] then
    return redis.error_reply('agent_owner_mismatch')
  end
end
local currentSeq = tonumber(sess.SeqAgentToClient) or 0
if currentSeq == seq and tonumber(sess.LastAgentEventSeq or 0) == seq and (sess.LastAgentEventID or '') ~= '' then
  local rows = redis.call('XRANGE', streamKey, sess.LastAgentEventID, sess.LastAgentEventID, 'COUNT', 1)
  if #rows ~= 1 then return redis.error_reply('agent_event_missing') end
  local values = rows[1][2]
  local storedPayload = ''
  for i = 1, #values, 2 do
    if values[i] == 'data' then storedPayload = values[i + 1] end
  end
	if storedPayload ~= payload then return redis.error_reply('seq_payload_conflict') end
  return {sess.LastAgentEventID, storedPayload, raw}
end
if seq <= currentSeq then return redis.error_reply('replay_detected') end
if seq ~= currentSeq + 1 then return redis.error_reply('unexpected_seq') end

local dropBytes = 0
local currentLen = redis.call('XLEN', streamKey)
local sessionCounterRaw = redis.call('GET', KEYS[7])
local oldOwnerCounter = redis.call('HGET', KEYS[8], 'owner_counter')
local oldDeviceCounter = redis.call('HGET', KEYS[8], 'device_counter')
local bootstrapBytes = 0
if not sessionCounterRaw and currentLen > 0 then
  if oldOwnerCounter or oldDeviceCounter then return redis.error_reply('event_accounting_corrupt') end
  local existingRows = redis.call('XRANGE', streamKey, '-', '+')
  for _, row in ipairs(existingRows) do
    local values = row[2]
    for i=1,#values,2 do if values[i] == 'data' then bootstrapBytes = bootstrapBytes + string.len(values[i+1]) end end
  end
end
if sessionCounterRaw and (not oldOwnerCounter or not oldDeviceCounter or oldDeviceCounter ~= KEYS[5]) then
  return redis.error_reply('event_accounting_corrupt')
end
local dropCount = math.max(0, currentLen - maxLen + 1)
if dropCount > 0 then
  local rows = redis.call('XRANGE', streamKey, '-', '+', 'COUNT', dropCount)
  for _, row in ipairs(rows) do
    local values = row[2]
    for i=1,#values,2 do if values[i] == 'data' then dropBytes = dropBytes + string.len(values[i+1]) end end
  end
end
local delta = bootstrapBytes + string.len(payload) - dropBytes
local g = tonumber(redis.call('GET', KEYS[4]) or '0')
local d = tonumber(redis.call('GET', KEYS[5]) or '0')
local o = tonumber(redis.call('GET', KEYS[6]) or '0')
local sb = tonumber(sessionCounterRaw or '0')
local ownerMove = 0
if oldOwnerCounter and oldOwnerCounter ~= KEYS[6] then ownerMove = sb end
if d < 0 or o < 0 or g < 0 or sb < 0 or d + delta < 0 or o + ownerMove + delta < 0 or g + delta < 0 or sb + delta < 0 then
  return redis.error_reply('event_accounting_corrupt')
end
if delta > 0 and (d + delta > tonumber(ARGV[9]) or g + delta > tonumber(ARGV[11]) or sb + delta > tonumber(ARGV[12])) then
  return redis.error_reply('event_capacity_exceeded')
end
if ownerMove + delta > 0 and o + ownerMove + delta > tonumber(ARGV[10]) then
  return redis.error_reply('event_capacity_exceeded')
end
if ownerMove > 0 then
  local old = redis.call('INCRBY', oldOwnerCounter, -ownerMove); if old <= 0 then redis.call('DEL', oldOwnerCounter) end
  redis.call('INCRBY', KEYS[6], ownerMove)
end
local eventID = redis.call('XADD', streamKey, 'MAXLEN', maxLen, '*', 'data', payload)
for i=4,7 do local v = redis.call('INCRBY', KEYS[i], delta); if v <= 0 then redis.call('DEL', KEYS[i]) end end
redis.call('HSET', KEYS[8], 'device_counter', KEYS[5], 'owner_counter', KEYS[6])
sess.SeqAgentToClient = seq
sess.LastAgentEventSeq = seq
sess.LastAgentEventID = eventID
if updatedAt > (tonumber(sess.UpdatedAt) or 0) then sess.UpdatedAt = updatedAt end
local version = tonumber(sess.Version) or 0
if version <= 0 then version = 1 end
sess.Version = version + 1
local encoded = cjson.encode(sess)
redis.call('SET', sessionKey, encoded)
redis.call('PUBLISH', pubSubKey, eventID)
return {eventID, payload, encoded}
`)

func (s *RedisStateStore) AppendSessionEventAndAdvanceAgentSeq(ctx context.Context, sessionID, deviceID, handshakeID string, seq int, payload []byte, maxBacklog int, updatedAt int64) (sessionEvent, *sessionState, error) {
	return s.appendSessionEventAndAdvanceAgentSeqFenced(ctx, sessionID, deviceID, handshakeID, seq, payload, maxBacklog, updatedAt, "", "", "", "")
}

func (s *RedisStateStore) AppendSessionEventAndAdvanceAgentSeqFenced(ctx context.Context, sessionID, deviceID, handshakeID string, seq int, payload []byte, maxBacklog int, updatedAt int64, expectedOwnerUID, nodeID, connID, fenceToken string) (sessionEvent, *sessionState, error) {
	if err := validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken); err != nil {
		return sessionEvent{}, nil, err
	}
	return s.appendSessionEventAndAdvanceAgentSeqFenced(ctx, sessionID, deviceID, handshakeID, seq, payload, maxBacklog, updatedAt, expectedOwnerUID, nodeID, connID, fenceToken)
}

func (s *RedisStateStore) appendSessionEventAndAdvanceAgentSeqFenced(ctx context.Context, sessionID, deviceID, handshakeID string, seq int, payload []byte, maxBacklog int, updatedAt int64, expectedOwnerUID, nodeID, connID, fenceToken string) (sessionEvent, *sessionState, error) {
	if maxBacklog <= 0 {
		maxBacklog = eventStreamMaxLen
	}
	snapshot, found, err := s.GetSession(ctx, sessionID)
	if err != nil {
		return sessionEvent{}, nil, err
	}
	if !found || snapshot == nil {
		return sessionEvent{}, nil, ErrSessionNotFound
	}
	device, deviceFound, err := s.GetDevice(ctx, snapshot.DeviceID)
	if err != nil {
		return sessionEvent{}, nil, err
	}
	ownerUID := strings.TrimSpace(snapshot.OwnerUID)
	if deviceFound && strings.TrimSpace(device.OwnerUID) != "" {
		ownerUID = strings.TrimSpace(device.OwnerUID)
	}
	if ownerUID == "" {
		ownerUID = "__unknown_owner__"
	}
	counters := redisEventCounterKeys(sessionID, snapshot.DeviceID, ownerUID)
	result, err := luaAppendSessionEventAndAdvanceAgentSeq.Run(ctx, s.rdb,
		[]string{rKeySession + sessionID, rKeyEvents + sessionID, rKeyEventsPubSub + sessionID, counters[0], counters[1], counters[2], counters[3], counters[4], rKeyDevice + deviceID, rKeyAgentOwner + deviceID, rKeyAgentFence + deviceID},
		deviceID, handshakeID, seq, string(payload), eventStreamTTLSeconds, maxBacklog, updatedAt, ownerUID,
		s.maxEventBytesDevice, s.maxEventBytesOwner, s.maxEventBytesGlobal, maxRetainedAgentEventBytes,
		expectedOwnerUID, nodeID, connID, fenceToken,
	).Result()
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "session_not_found"):
			return sessionEvent{}, nil, ErrSessionNotFound
		case strings.Contains(err.Error(), "session_cancelled"):
			return sessionEvent{}, nil, ErrSessionCancelled
		case strings.Contains(err.Error(), "session_not_live"):
			return sessionEvent{}, nil, errSessionNotLive
		case strings.Contains(err.Error(), "replay_detected"):
			return sessionEvent{}, nil, errSeqReplay
		case strings.Contains(err.Error(), "seq_payload_conflict"):
			return sessionEvent{}, nil, errSeqConflict
		case strings.Contains(err.Error(), "unexpected_seq"):
			return sessionEvent{}, nil, errSeqGap
		case strings.Contains(err.Error(), "event_capacity_exceeded"):
			return sessionEvent{}, nil, ErrEventCapacityExceeded
		case strings.Contains(err.Error(), "agent_fence_lost"):
			return sessionEvent{}, nil, ErrAgentOwnershipFenceLost
		case strings.Contains(err.Error(), "agent_owner_mismatch"), strings.Contains(err.Error(), "event_scope_changed"):
			return sessionEvent{}, nil, errSessionNotLive
		default:
			return sessionEvent{}, nil, fmt.Errorf("redis: append agent event: %w", err)
		}
	}
	values, ok := result.([]interface{})
	if !ok || len(values) != 3 {
		return sessionEvent{}, nil, fmt.Errorf("redis: unexpected append agent event reply: %v", result)
	}
	eventID, _ := values[0].(string)
	storedPayload, _ := values[1].(string)
	rawState, _ := values[2].(string)
	if eventID == "" || rawState == "" {
		return sessionEvent{}, nil, fmt.Errorf("redis: incomplete append agent event reply: %v", result)
	}
	var state sessionState
	if err := json.Unmarshal([]byte(rawState), &state); err != nil {
		return sessionEvent{}, nil, fmt.Errorf("redis: decode append agent state: %w", err)
	}
	return sessionEvent{ID: eventID, Data: []byte(storedPayload)}, &state, nil
}

// luaAppendSessionCancelEvent atomically appends a terminal cancel event and
// stamps the cancelled session record with its event id. The event id in the
// record is the idempotency marker for retries after a lost Redis reply.
var luaAppendSessionCancelEvent = redis.NewScript(`
local sessionKey = KEYS[1]
local streamKey = KEYS[2]
local pubSubKey = KEYS[3]
local deviceID = ARGV[1]
local payload = ARGV[2]
local ttl = tonumber(ARGV[3])
local maxLen = tonumber(ARGV[4])
local confirmedAt = tonumber(ARGV[5])
local ownerUID = ARGV[6]

local data = redis.call('GET', sessionKey)
if not data then return redis.error_reply('session_not_found') end
local sess = cjson.decode(data)
if sess.DeviceID ~= deviceID then
  return redis.error_reply('session_not_live')
end
local scopeDeviceRaw = redis.call('GET', KEYS[9])
local actualOwner = sess.OwnerUID or ''
if scopeDeviceRaw then local scopeDevice = cjson.decode(scopeDeviceRaw); actualOwner = scopeDevice.OwnerUID or actualOwner end
if actualOwner == '' then actualOwner = '__unknown_owner__' end
if actualOwner ~= ownerUID then return redis.error_reply('event_scope_changed') end
if ARGV[11] ~= '' then
  if ARGV[14] == '' or redis.call('GET', KEYS[11]) ~= ARGV[14] then
    return redis.error_reply('agent_fence_lost')
  end
  local deviceRaw = redis.call('GET', KEYS[9])
  local lease = redis.call('GET', KEYS[10])
  if not deviceRaw or not lease then return redis.error_reply('agent_owner_mismatch') end
  local device = cjson.decode(deviceRaw)
  if (device.OwnerUID or '') ~= ARGV[11] or lease ~= ARGV[12] .. ':' .. ARGV[13] then
    return redis.error_reply('agent_owner_mismatch')
  end
end
if sess.CancelEventID and sess.CancelEventID ~= '' and tonumber(sess.CancelConfirmedAt or 0) > 0 then
  return {sess.CancelEventID, data, 0}
end
if (sess.RequesterUID or '') ~= ARGV[15] then return redis.error_reply('event_scope_changed') end
local function keyType(key)
  local value = redis.call('TYPE', key)
  if type(value) == 'table' then return value.ok end
  return value
end
local requesterIndexType = keyType(KEYS[12])
local deviceIndexType = keyType(KEYS[13])
if (requesterIndexType ~= 'none' and requesterIndexType ~= 'set') or
   (deviceIndexType ~= 'none' and deviceIndexType ~= 'set') then
  return redis.error_reply('session_index_corrupt')
end

local dropBytes = 0
local currentLen = redis.call('XLEN', streamKey)
local sessionCounterRaw = redis.call('GET', KEYS[7])
local oldOwnerCounter = redis.call('HGET', KEYS[8], 'owner_counter')
local oldDeviceCounter = redis.call('HGET', KEYS[8], 'device_counter')
local bootstrapBytes = 0
if not sessionCounterRaw and currentLen > 0 then
  if oldOwnerCounter or oldDeviceCounter then return redis.error_reply('event_accounting_corrupt') end
  local existingRows = redis.call('XRANGE', streamKey, '-', '+')
  for _, row in ipairs(existingRows) do
    local values = row[2]
    for i=1,#values,2 do if values[i] == 'data' then bootstrapBytes = bootstrapBytes + string.len(values[i+1]) end end
  end
end
if sessionCounterRaw and (not oldOwnerCounter or not oldDeviceCounter or oldDeviceCounter ~= KEYS[5]) then
  return redis.error_reply('event_accounting_corrupt')
end
local dropCount = math.max(0, currentLen - maxLen + 1)
if dropCount > 0 then
  local rows = redis.call('XRANGE', streamKey, '-', '+', 'COUNT', dropCount)
  for _, row in ipairs(rows) do
    local values = row[2]
    for i=1,#values,2 do if values[i] == 'data' then dropBytes = dropBytes + string.len(values[i+1]) end end
  end
end
local delta = bootstrapBytes + string.len(payload) - dropBytes
local g = tonumber(redis.call('GET', KEYS[4]) or '0')
local d = tonumber(redis.call('GET', KEYS[5]) or '0')
local o = tonumber(redis.call('GET', KEYS[6]) or '0')
local sb = tonumber(sessionCounterRaw or '0')
local ownerMove = 0
if oldOwnerCounter and oldOwnerCounter ~= KEYS[6] then ownerMove = sb end
if d < 0 or o < 0 or g < 0 or sb < 0 or d + delta < 0 or o + ownerMove + delta < 0 or g + delta < 0 or sb + delta < 0 then
  return redis.error_reply('event_accounting_corrupt')
end
if delta > 0 and (d + delta > tonumber(ARGV[7]) or g + delta > tonumber(ARGV[9]) or sb + delta > tonumber(ARGV[10])) then
  return redis.error_reply('event_capacity_exceeded')
end
if ownerMove + delta > 0 and o + ownerMove + delta > tonumber(ARGV[8]) then
  return redis.error_reply('event_capacity_exceeded')
end
if ownerMove > 0 then
  local old = redis.call('INCRBY', oldOwnerCounter, -ownerMove); if old <= 0 then redis.call('DEL', oldOwnerCounter) end
  redis.call('INCRBY', KEYS[6], ownerMove)
end
local eventID = redis.call('XADD', streamKey, 'MAXLEN', maxLen, '*', 'data', payload)
for i=4,7 do local v = redis.call('INCRBY', KEYS[i], delta); if v <= 0 then redis.call('DEL', KEYS[i]) end end
redis.call('HSET', KEYS[8], 'device_counter', KEYS[5], 'owner_counter', KEYS[6])
local currentUpdatedAt = tonumber(sess.UpdatedAt) or 0
local cancelledAt = tonumber(sess.CancelledAt) or 0
local priorConfirmedAt = tonumber(sess.CancelConfirmedAt) or 0
if confirmedAt < currentUpdatedAt then confirmedAt = currentUpdatedAt end
if confirmedAt < cancelledAt then confirmedAt = cancelledAt end
if confirmedAt < priorConfirmedAt then confirmedAt = priorConfirmedAt end
sess.Status = 'cancelled'
sess.LastError = ''
if cancelledAt <= 0 then sess.CancelledAt = confirmedAt end
sess.CancelConfirmedAt = confirmedAt
sess.CancelEventID = eventID
sess.UpdatedAt = confirmedAt
local version = tonumber(sess.Version) or 0
if version <= 0 then version = 1 end
sess.Version = version + 1
local encoded = cjson.encode(sess)
redis.call('SET', sessionKey, encoded)
if ARGV[15] ~= '' then redis.call('SADD', KEYS[12], ARGV[16]) end
redis.call('SADD', KEYS[13], ARGV[16])
redis.call('PUBLISH', pubSubKey, eventID)
return {eventID, encoded, 1}
`)

func (s *RedisStateStore) AppendSessionCancelEvent(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, confirmedAt int64) (sessionEvent, *sessionState, error) {
	return s.appendSessionCancelEventFenced(ctx, sessionID, deviceID, payload, maxBacklog, confirmedAt, "", "", "", "")
}

func (s *RedisStateStore) AppendSessionCancelEventFenced(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, confirmedAt int64, expectedOwnerUID, nodeID, connID, fenceToken string) (sessionEvent, *sessionState, error) {
	if err := validateFencedGeneration(deviceID, expectedOwnerUID, nodeID, connID, fenceToken); err != nil {
		return sessionEvent{}, nil, err
	}
	return s.appendSessionCancelEventFenced(ctx, sessionID, deviceID, payload, maxBacklog, confirmedAt, expectedOwnerUID, nodeID, connID, fenceToken)
}

func (s *RedisStateStore) appendSessionCancelEventFenced(ctx context.Context, sessionID, deviceID string, payload []byte, maxBacklog int, confirmedAt int64, expectedOwnerUID, nodeID, connID, fenceToken string) (sessionEvent, *sessionState, error) {
	if confirmedAt <= 0 {
		confirmedAt = time.Now().UTC().Unix()
	}
	if maxBacklog <= 0 {
		maxBacklog = eventStreamMaxLen
	}
	snapshot, found, err := s.GetSession(ctx, sessionID)
	if err != nil {
		return sessionEvent{}, nil, err
	}
	if !found || snapshot == nil {
		return sessionEvent{}, nil, ErrSessionNotFound
	}
	device, deviceFound, err := s.GetDevice(ctx, snapshot.DeviceID)
	if err != nil {
		return sessionEvent{}, nil, err
	}
	ownerUID := strings.TrimSpace(snapshot.OwnerUID)
	if deviceFound && strings.TrimSpace(device.OwnerUID) != "" {
		ownerUID = strings.TrimSpace(device.OwnerUID)
	}
	if ownerUID == "" {
		ownerUID = "__unknown_owner__"
	}
	counters := redisEventCounterKeys(sessionID, snapshot.DeviceID, ownerUID)
	result, err := luaAppendSessionCancelEvent.Run(ctx, s.rdb,
		[]string{rKeySession + sessionID, rKeyEvents + sessionID, rKeyEventsPubSub + sessionID, counters[0], counters[1], counters[2], counters[3], counters[4], rKeyDevice + deviceID, rKeyAgentOwner + deviceID, rKeyAgentFence + deviceID,
			requesterSessionIndexKey(snapshot.DeviceID, snapshot.RequesterUID), rKeySessionDevIdx + snapshot.DeviceID},
		deviceID, string(payload), eventStreamTTLSeconds, maxBacklog, confirmedAt, ownerUID,
		s.maxEventBytesDevice, s.maxEventBytesOwner, s.maxEventBytesGlobal, maxRetainedAgentEventBytes,
		expectedOwnerUID, nodeID, connID, fenceToken, snapshot.RequesterUID, sessionID,
	).Result()
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "session_not_found"):
			return sessionEvent{}, nil, ErrSessionNotFound
		case strings.Contains(err.Error(), "session_not_live"):
			return sessionEvent{}, nil, errSessionNotLive
		case strings.Contains(err.Error(), "event_capacity_exceeded"):
			return sessionEvent{}, nil, ErrEventCapacityExceeded
		case strings.Contains(err.Error(), "session_index_corrupt"):
			return sessionEvent{}, nil, ErrStateCapacityExceeded
		case strings.Contains(err.Error(), "agent_fence_lost"):
			return sessionEvent{}, nil, ErrAgentOwnershipFenceLost
		case strings.Contains(err.Error(), "agent_owner_mismatch"), strings.Contains(err.Error(), "event_scope_changed"):
			return sessionEvent{}, nil, errSessionNotLive
		default:
			return sessionEvent{}, nil, fmt.Errorf("redis: append cancel event: %w", err)
		}
	}
	values, ok := result.([]interface{})
	if !ok || len(values) != 3 {
		return sessionEvent{}, nil, fmt.Errorf("redis: unexpected append cancel reply: %v", result)
	}
	eventID, _ := values[0].(string)
	rawState, _ := values[1].(string)
	created, _ := values[2].(int64)
	if eventID == "" || rawState == "" {
		return sessionEvent{}, nil, fmt.Errorf("redis: incomplete append cancel reply: %v", result)
	}
	var state sessionState
	if err := json.Unmarshal([]byte(rawState), &state); err != nil {
		return sessionEvent{}, nil, fmt.Errorf("redis: decode append cancel state: %w", err)
	}
	if created == 0 {
		return sessionEvent{ID: eventID}, &state, nil
	}
	return sessionEvent{ID: eventID, Data: payload}, &state, nil
}

func (s *RedisStateStore) ListSessionEvents(ctx context.Context, sessionID string) ([]sessionEvent, error) {
	return s.listSessionEventsAfter(ctx, sessionID, "")
}

func (s *RedisStateStore) listSessionEventsAfter(ctx context.Context, sessionID, cursor string) ([]sessionEvent, error) {
	start := "-"
	if ms, seq, ok := parseStreamID(cursor); ok && ms >= 0 && seq >= 0 {
		// Inclusive XRANGE works with older Redis. Start at the next
		// sequence number so catch-up never reloads the last payload.
		start = fmt.Sprintf("%d-%d", ms, uint64(seq)+1)
	}
	messages, err := s.rdb.XRange(ctx, rKeyEvents+sessionID, start, "+").Result()
	if err != nil {
		return nil, err
	}
	out := make([]sessionEvent, 0, len(messages))
	for _, msg := range messages {
		data, _ := msg.Values["data"].(string)
		if data != "" {
			out = append(out, sessionEvent{ID: msg.ID, Data: []byte(data)})
		}
	}
	return out, nil
}

var luaDeleteSessionEvents = redis.NewScript(`
local bytes = tonumber(redis.call('GET', KEYS[2]) or '0')
local deviceCounter = redis.call('HGET', KEYS[3], 'device_counter')
local ownerCounter = redis.call('HGET', KEYS[3], 'owner_counter')
redis.call('DEL', KEYS[1], KEYS[2], KEYS[3], KEYS[5], KEYS[6])
if bytes > 0 then
  local gv = redis.call('INCRBY', KEYS[4], -bytes); if gv <= 0 then redis.call('DEL', KEYS[4]) end
  if deviceCounter then local dv = redis.call('INCRBY', deviceCounter, -bytes); if dv <= 0 then redis.call('DEL', deviceCounter) end end
  if ownerCounter then local ov = redis.call('INCRBY', ownerCounter, -bytes); if ov <= 0 then redis.call('DEL', ownerCounter) end end
end
return 1
`)

func (s *RedisStateStore) DeleteSessionEvents(ctx context.Context, sessionID string) error {
	return luaDeleteSessionEvents.Run(ctx, s.rdb, []string{
		rKeyEvents + sessionID, rKeyEventBytesSession + sessionID,
		rKeyEventBytesMeta + sessionID, rKeyEventBytesGlobal,
		rKeyLifecycleAttempts + sessionID, rKeyLifecycleAttemptAt + sessionID,
	}).Err()
}

func (s *RedisStateStore) CountSessionEventBacklogs(ctx context.Context) (int, error) {
	keys, err := scanKeys(ctx, s.rdb, rKeyEvents+"*")
	if err != nil {
		return 0, err
	}
	// Filter out pubsub keys (evt~ps~ prefix)
	count := 0
	for _, k := range keys {
		if !strings.Contains(k, "~ps~") {
			count++
		}
	}
	return count, nil
}

// ── Route Leases ─────────────────────────────────────────────────────

// Lua: claim or take over an expired/same-node lease atomically.
// Uses Redis server time to avoid clock-skew issues across gateway nodes.
var luaClaimLease = redis.NewScript(`
local key = KEYS[1]
local nodeID = ARGV[1]
local ttlMs = tonumber(ARGV[2])
local routeID = ARGV[3]

local t = redis.call('TIME')
local nowMs = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)

local existing = redis.call('GET', key)
if existing then
  local lease = cjson.decode(existing)
  local expiresMs = tonumber(lease.ExpiresAtMs) or 0
  if nowMs < expiresMs and (lease.NodeID ~= nodeID or (lease.OwnerToken or '') ~= '') then
    return existing  -- someone else holds it
  end
end

local expiresAtMs = nowMs + ttlMs
local lease = {RouteID=routeID, NodeID=nodeID, ExpiresAtMs=expiresAtMs}
local encoded = cjson.encode(lease)
redis.call('PSETEX', key, ttlMs, encoded)
return '!' .. encoded
`)

func (s *RedisStateStore) ClaimRouteLease(ctx context.Context, routeID, nodeID string, ttl time.Duration) (RouteLease, bool, error) {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	ttlMs := ttl.Milliseconds()

	result, err := luaClaimLease.Run(ctx, s.rdb,
		[]string{rKeyRouteLease + routeID},
		nodeID, ttlMs, routeID,
	).Text()
	if err != nil {
		return RouteLease{}, false, err
	}

	claimed := strings.HasPrefix(result, "!")
	if claimed {
		result = result[1:]
	}
	var raw struct {
		RouteID        string `json:"RouteID"`
		NodeID         string `json:"NodeID"`
		OwnerToken     string `json:"OwnerToken"`
		RenewalAttempt string `json:"RenewalAttempt"`
		ExpiresAtMs    int64  `json:"ExpiresAtMs"`
	}
	if err := json.Unmarshal([]byte(result), &raw); err != nil {
		return RouteLease{}, false, err
	}
	lease := RouteLease{
		RouteID: raw.RouteID, NodeID: raw.NodeID, OwnerToken: raw.OwnerToken, RenewalAttempt: raw.RenewalAttempt,
		ExpiresAt: time.UnixMilli(raw.ExpiresAtMs).UTC(),
	}
	return lease, claimed, nil
}

// Lua: renew lease only if we own it and it hasn't expired.
// Uses Redis server time to avoid clock-skew issues across gateway nodes.
var luaRenewLease = redis.NewScript(`
local key = KEYS[1]
local nodeID = ARGV[1]
local ttlMs = tonumber(ARGV[2])

local t = redis.call('TIME')
local nowMs = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)

local existing = redis.call('GET', key)
if not existing then return '' end

local lease = cjson.decode(existing)
if lease.NodeID ~= nodeID or (lease.OwnerToken or '') ~= '' then return '' end
local expiresMs = tonumber(lease.ExpiresAtMs) or 0
if nowMs > expiresMs then return '' end

lease.ExpiresAtMs = nowMs + ttlMs
local encoded = cjson.encode(lease)
redis.call('PSETEX', key, ttlMs, encoded)
return encoded
`)

func (s *RedisStateStore) RenewRouteLease(ctx context.Context, routeID, nodeID string, ttl time.Duration) (RouteLease, bool, error) {
	if ttl <= 0 {
		ttl = 15 * time.Second
	}
	result, err := luaRenewLease.Run(ctx, s.rdb,
		[]string{rKeyRouteLease + routeID},
		nodeID, ttl.Milliseconds(),
	).Text()
	if err != nil {
		return RouteLease{}, false, err
	}
	if result == "" {
		return RouteLease{}, false, nil
	}
	var raw struct {
		RouteID        string `json:"RouteID"`
		NodeID         string `json:"NodeID"`
		OwnerToken     string `json:"OwnerToken"`
		RenewalAttempt string `json:"RenewalAttempt"`
		ExpiresAtMs    int64  `json:"ExpiresAtMs"`
	}
	if err := json.Unmarshal([]byte(result), &raw); err != nil {
		return RouteLease{}, false, err
	}
	return RouteLease{
		RouteID: raw.RouteID, NodeID: raw.NodeID, OwnerToken: raw.OwnerToken,
		ExpiresAt: time.UnixMilli(raw.ExpiresAtMs).UTC(),
	}, true, nil
}

func (s *RedisStateStore) GetRouteLease(ctx context.Context, routeID string) (RouteLease, bool, error) {
	key := rKeyRouteLease + routeID
	data, err := s.rdb.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return RouteLease{}, false, nil
	}
	if err != nil {
		return RouteLease{}, false, err
	}
	// Rely on Redis TTL as the authoritative expiration check rather than
	// comparing ExpiresAtMs against local wall-clock, which can diverge
	// across gateway nodes.
	pttl, err := s.rdb.PTTL(ctx, key).Result()
	if err != nil {
		return RouteLease{}, false, err
	}
	if pttl <= 0 {
		// Key has expired or has no TTL — treat as absent.
		return RouteLease{}, false, nil
	}
	var raw struct {
		RouteID        string `json:"RouteID"`
		NodeID         string `json:"NodeID"`
		OwnerToken     string `json:"OwnerToken"`
		RenewalAttempt string `json:"RenewalAttempt"`
		ExpiresAtMs    int64  `json:"ExpiresAtMs"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return RouteLease{}, false, err
	}
	lease := RouteLease{
		RouteID: raw.RouteID, NodeID: raw.NodeID, OwnerToken: raw.OwnerToken, RenewalAttempt: raw.RenewalAttempt,
		ExpiresAt: time.Now().UTC().Add(pttl),
	}
	return lease, true, nil
}

// Lua: release lease only if we own it.
var luaReleaseLease = redis.NewScript(`
local key = KEYS[1]
local nodeID = ARGV[1]
local existing = redis.call('GET', key)
if not existing then return 0 end
local lease = cjson.decode(existing)
if lease.NodeID == nodeID and (lease.OwnerToken or '') == '' then
  redis.call('DEL', key)
  return 1
end
return 0
`)

func (s *RedisStateStore) ReleaseRouteLease(ctx context.Context, routeID, nodeID string) error {
	_, err := luaReleaseLease.Run(ctx, s.rdb,
		[]string{rKeyRouteLease + routeID},
		nodeID,
	).Result()
	return err
}

// ForceReleaseRouteLease unconditionally deletes the lease for a route,
// regardless of which node owns it. Used for administrative route updates
// and deactivations where the requesting node may differ from the lease owner.
func (s *RedisStateStore) ForceReleaseRouteLease(ctx context.Context, routeID string) error {
	return s.rdb.Del(ctx, rKeyRouteLease+routeID).Err()
}

// ── Idempotency Keys ────────────────────────────────────────────────

var luaCheckAndReserveIdempotencyKey = redis.NewScript(`
if redis.call('SET', KEYS[1], '1', 'NX', 'EX', tonumber(ARGV[1])) then
  return 1
end
return 0
`)

func (s *RedisStateStore) CheckAndReserveIdempotencyKey(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	// The legacy boolean API has no attempt nonce with which to resolve an
	// ambiguous replay. Execute once: the exact-retry contract is provided by
	// ReserveIdempotencyAttempt, which is what message delivery uses.
	result, err := luaCheckAndReserveIdempotencyKey.Run(ctx, s.agentFenceRDB,
		[]string{rKeyIdempotency + key}, int64(ttl/time.Second),
	).Int()
	if err != nil {
		return false, err
	}
	return result == 1, nil
}

// Lua: reserve an idempotency key with the attempt nonce as its value;
// returns {1, attempt} when reserved, {0, holder} when already held.
var luaReserveIdempotencyAttempt = redis.NewScript(`
local key = KEYS[1]
local attempt = ARGV[1]
local ttl = tonumber(ARGV[2])
if redis.call('SET', key, attempt, 'NX', 'EX', ttl) then
  return {1, attempt}
end
local holder = redis.call('GET', key)
if not holder then
  -- Expired between the SET NX and the GET: take it.
  redis.call('SET', key, attempt, 'EX', ttl)
  return {1, attempt}
end
if holder == attempt then
  -- The first SET may have committed before its reply was lost. The attempt
  -- nonce is gateway-minted per reservation, so an exact replay still owns
  -- this reservation and must recover success.
  return {1, holder}
end
return {0, holder}
`)

func (s *RedisStateStore) ReserveIdempotencyAttempt(ctx context.Context, key, attempt string, ttl time.Duration) (bool, string, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	if attempt == "" {
		attempt = "1"
	}
	redisKey := rKeyIdempotency + key
	result, err := luaReserveIdempotencyAttempt.Run(ctx, s.agentFenceRDB, []string{redisKey}, attempt, int64(ttl/time.Second)).Result()
	if err != nil {
		return s.resolveIdempotencyReservationError(redisKey, attempt, err)
	}
	values, ok := result.([]interface{})
	if !ok || len(values) != 2 {
		return s.resolveIdempotencyReservationError(redisKey, attempt, fmt.Errorf("redis: unexpected reserve idempotency reply: %v", result))
	}
	code, err := parseLuaInt(values[0])
	if err != nil {
		return s.resolveIdempotencyReservationError(redisKey, attempt, err)
	}
	recorded, _ := values[1].(string)
	if recorded == "" || (code != 0 && code != 1) {
		return s.resolveIdempotencyReservationError(redisKey, attempt, fmt.Errorf("redis: invalid reserve idempotency reply: %v", result))
	}
	return code == 1, recorded, nil
}

func (s *RedisStateStore) resolveIdempotencyReservationError(redisKey, attempt string, cause error) (bool, string, error) {
	recoveryCtx, cancel := context.WithTimeout(context.Background(), redisSessionOutcomeReadTimeout)
	defer cancel()
	holder, err := s.rdb.Get(recoveryCtx, redisKey).Result()
	if err == nil {
		if holder == attempt {
			return true, holder, nil
		}
		if holder != "" {
			return false, holder, nil
		}
	}
	if errors.Is(err, redis.Nil) {
		return false, "", fmt.Errorf("redis: reserve idempotency outcome unavailable: %w", cause)
	}
	if err != nil {
		return false, "", errors.Join(cause, fmt.Errorf("redis: read idempotency reservation outcome: %w", err))
	}
	return false, "", fmt.Errorf("redis: reserve idempotency outcome unavailable: %w", cause)
}

func (s *RedisStateStore) ReserveIdempotencyAttemptScoped(ctx context.Context, key, attempt, sessionID, requesterUID string, ttl time.Duration) (bool, string, error) {
	return s.ReserveIdempotencyAttempt(ctx, key, attempt, ttl)
}

var luaReleaseIdempotencyAttempt = redis.NewScript(`
local holder = redis.call('GET', KEYS[1])
if holder and holder == ARGV[1] then
  redis.call('DEL', KEYS[1])
  return 1
end
return 0
`)

func (s *RedisStateStore) ReleaseIdempotencyKey(ctx context.Context, key, expectedAttempt string) (bool, error) {
	result, err := luaReleaseIdempotencyAttempt.Run(ctx, s.rdb, []string{rKeyIdempotency + key}, expectedAttempt).Int64()
	return result == 1, err
}

// Lua: extend an idempotency key to a long TTL, keeping the attempt nonce it
// records (creating it when absent).
var luaPoisonIdempotencyKey = redis.NewScript(`
local key = KEYS[1]
local expected = ARGV[1]
local ttl = tonumber(ARGV[2])
local holder = redis.call('GET', key)
if holder and holder ~= expected then return 0 end
redis.call('SET', key, expected, 'EX', ttl)
return 1
`)

func (s *RedisStateStore) PoisonIdempotencyKey(ctx context.Context, key, expectedAttempt string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	result, err := luaPoisonIdempotencyKey.Run(ctx, s.rdb, []string{rKeyIdempotency + key}, expectedAttempt, int64(ttl/time.Second)).Int64()
	return result == 1, err
}

func (s *RedisStateStore) PoisonIdempotencyKeyScoped(ctx context.Context, key, expectedAttempt, sessionID, requesterUID string, ttl time.Duration) (bool, error) {
	return s.PoisonIdempotencyKey(ctx, key, expectedAttempt, ttl)
}

func redisPoisonSeqKey(sessionID string, seq int) string {
	return rKeyPoisonSeq + sessionID + ":" + strconv.Itoa(seq)
}

// Lua: retain a guard and roll the seq back atomically (review hardening
// round 5, P1 #5 + #6). Attempt ownership is validated before the first
// write. Poison writes come before the single record SET; any later script
// error therefore leaves the seq consumed, while the seq is rolled back only
// by the same script that already retained its guards.
//
// KEYS[1] = sess~{sessionID}
// KEYS[2] = poisonseq~{sessionID}:{seq}
// KEYS[3] = idemp~{key} or "__noop__"
// ARGV[1] = seq, ARGV[2] = previousSeq, ARGV[3] = ttl seconds,
// ARGV[4] = max poisoned seqs per session,
// ARGV[5] = expected idempotency attempt nonce
// Returns {rolledBack, capped, found}.
var luaPoisonSeqAndRollback = redis.NewScript(`
local seq = tonumber(ARGV[1])
local prev = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
local maxPoisoned = tonumber(ARGV[4])

-- Validate ownership before the first write. A stale request must not poison
-- or roll back a sequence after the client key expired and a newer attempt
-- reacquired it (ABA).
if KEYS[3] ~= '__noop__' then
  local holder = redis.call('GET', KEYS[3])
  local expected = ARGV[5]
  if holder and holder ~= expected then
    return {0, 0, -1}
  end
end

redis.call('SET', KEYS[2], '1', 'EX', ttl)
if KEYS[3] ~= '__noop__' then
	redis.call('SET', KEYS[3], ARGV[5], 'EX', ttl)
end

local data = redis.call('GET', KEYS[1])
if not data then
  return {0, 0, 0}
end
local sess = cjson.decode(data)
local list = sess.PoisonedSeqs
if type(list) ~= 'table' then list = {} end
local present = false
for _, p in ipairs(list) do
  if tonumber(p) == seq then present = true break end
end
local capped = 0
if not present then
  table.insert(list, seq)
  while #list > maxPoisoned do
    table.remove(list, 1)
    capped = 1
  end
end
sess.PoisonedSeqs = list
local rolled = 0
if tonumber(sess.SeqClientToAgent) == seq then
  sess.SeqClientToAgent = prev
  rolled = 1
end
local v = tonumber(sess.Version) or 0
if v <= 0 then v = 1 end
sess.Version = v + 1
redis.call('SET', KEYS[1], cjson.encode(sess))
return {rolled, capped, 1}
`)

func (s *RedisStateStore) PoisonSeqAndRollback(ctx context.Context, sessionID string, seq, previousSeq int, idempotencyKey, expectedAttempt string, ttl time.Duration) (bool, error) {
	if sessionID == "" || seq <= 0 {
		return false, nil
	}
	if previousSeq < 0 {
		previousSeq = 0
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	idemKey := "__noop__"
	if idempotencyKey != "" {
		idemKey = rKeyIdempotency + idempotencyKey
	}
	result, err := luaPoisonSeqAndRollback.Run(ctx, s.rdb,
		[]string{rKeySession + sessionID, redisPoisonSeqKey(sessionID, seq), idemKey},
		seq, previousSeq, int64(ttl/time.Second), maxPoisonedSeqsPerSession, expectedAttempt,
	).Result()
	if err != nil {
		return false, err
	}
	values, ok := result.([]interface{})
	if !ok || len(values) < 3 {
		return false, fmt.Errorf("redis: unexpected poison-and-rollback reply: %v", result)
	}
	found, err := parseLuaInt(values[2])
	if err != nil {
		return false, err
	}
	if found == -1 {
		return false, ErrIdempotencyAttemptMismatch
	}
	rolled, err := parseLuaInt(values[0])
	if err != nil {
		return false, err
	}
	if capped, _ := parseLuaInt(values[1]); capped == 1 {
		slog.Warn("poisoned seq set capped; oldest guard evicted", "session", sessionID, "cap", maxPoisonedSeqsPerSession)
	}
	return rolled == 1, nil
}

func (s *RedisStateStore) PoisonSeq(ctx context.Context, sessionID string, seq int, ttl time.Duration) error {
	if sessionID == "" || seq <= 0 {
		return nil
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return s.rdb.Set(ctx, redisPoisonSeqKey(sessionID, seq), "1", ttl).Err()
}

func (s *RedisStateStore) IsSeqPoisoned(ctx context.Context, sessionID string, seq int) (bool, error) {
	if sessionID == "" || seq <= 0 {
		return false, nil
	}
	n, err := s.rdb.Exists(ctx, redisPoisonSeqKey(sessionID, seq)).Result()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// Redis TTL handles expiry natively — no sweep needed.

// ── Helpers ──────────────────────────────────────────────────────────

// scanKeys returns all keys matching a pattern using SCAN (cursor-based, production safe).
func scanKeys(ctx context.Context, rdb *redis.Client, pattern string) ([]string, error) {
	var all []string
	var cursor uint64
	for {
		keys, next, err := rdb.Scan(ctx, cursor, pattern, 200).Result()
		if err != nil {
			return nil, err
		}
		all = append(all, keys...)
		cursor = next
		if cursor == 0 {
			break
		}
	}
	return all, nil
}

// countExcludingIndex counts entity keys matching a prefix, excluding indexes and delete barriers.
func countExcludingIndex(ctx context.Context, rdb *redis.Client, prefix string) (int, error) {
	keys, err := scanKeys(ctx, rdb, prefix+"*")
	if err != nil {
		return 0, err
	}
	count := 0
	for _, k := range keys {
		if !strings.Contains(k, "~idx~") && !strings.HasPrefix(k, rKeyRouteDeleteBarrier) {
			count++
		}
	}
	return count, nil
}

// mgetBatchSize controls how many keys are fetched per MGET call to avoid
// blocking Redis with a single huge command.
const mgetBatchSize = 200

func mgetDevices(ctx context.Context, rdb *redis.Client, keys []string) ([]deviceRecord, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	out := make([]deviceRecord, 0, len(keys))
	for i := 0; i < len(keys); i += mgetBatchSize {
		end := i + mgetBatchSize
		if end > len(keys) {
			end = len(keys)
		}
		vals, err := rdb.MGet(ctx, keys[i:end]...).Result()
		if err != nil {
			return nil, err
		}
		for _, v := range vals {
			if v == nil {
				continue
			}
			s, ok := v.(string)
			if !ok {
				continue
			}
			var dev deviceRecord
			if json.Unmarshal([]byte(s), &dev) == nil {
				out = append(out, dev)
			}
		}
	}
	return out, nil
}

func mgetSessions(ctx context.Context, rdb *redis.Client, keys []string) ([]*sessionState, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	out := make([]*sessionState, 0, len(keys))
	for i := 0; i < len(keys); i += mgetBatchSize {
		end := i + mgetBatchSize
		if end > len(keys) {
			end = len(keys)
		}
		vals, err := rdb.MGet(ctx, keys[i:end]...).Result()
		if err != nil {
			return nil, err
		}
		for _, v := range vals {
			if v == nil {
				continue
			}
			s, ok := v.(string)
			if !ok {
				continue
			}
			var sess sessionState
			if json.Unmarshal([]byte(s), &sess) == nil {
				out = append(out, &sess)
			}
		}
	}
	return out, nil
}

func mgetGrants(ctx context.Context, rdb *redis.Client, keys []string) ([]*shareGrant, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	out := make([]*shareGrant, 0, len(keys))
	for i := 0; i < len(keys); i += mgetBatchSize {
		end := i + mgetBatchSize
		if end > len(keys) {
			end = len(keys)
		}
		vals, err := rdb.MGet(ctx, keys[i:end]...).Result()
		if err != nil {
			return nil, err
		}
		for _, v := range vals {
			if v == nil {
				continue
			}
			s, ok := v.(string)
			if !ok {
				continue
			}
			var g shareGrant
			if json.Unmarshal([]byte(s), &g) == nil {
				out = append(out, &g)
			}
		}
	}
	return out, nil
}

func mgetRoutes(ctx context.Context, rdb *redis.Client, keys []string) ([]*integrationRoute, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	out := make([]*integrationRoute, 0, len(keys))
	for i := 0; i < len(keys); i += mgetBatchSize {
		end := i + mgetBatchSize
		if end > len(keys) {
			end = len(keys)
		}
		vals, err := rdb.MGet(ctx, keys[i:end]...).Result()
		if err != nil {
			return nil, err
		}
		for _, v := range vals {
			if v == nil {
				continue
			}
			s, ok := v.(string)
			if !ok {
				continue
			}
			var r integrationRoute
			if json.Unmarshal([]byte(s), &r) == nil {
				if r.Version <= 0 {
					r.Version = 1
				}
				out = append(out, &r)
			}
		}
	}
	return out, nil
}
