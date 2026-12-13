package gateway

import (
	"context"
	"crypto/sha256"
	"fmt"
	"sync"
	"time"
)

type agentInboundWindow struct {
	second int64
	frames int
	bytes  int64
}

type agentInboundLimiter struct {
	mu        sync.Mutex
	maxScopes int
	devices   map[string]agentInboundWindow
	owners    map[string]agentInboundWindow
	global    agentInboundWindow
}

func newAgentInboundLimiter(maxScopes int) *agentInboundLimiter {
	return &agentInboundLimiter{maxScopes: maxScopes, devices: make(map[string]agentInboundWindow), owners: make(map[string]agentInboundWindow)}
}

func (l *agentInboundLimiter) allow(deviceID, ownerUID string, payloadBytes int64, now time.Time) bool {
	if l == nil || deviceID == "" || ownerUID == "" || payloadBytes < 0 {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	sec := now.Unix()
	// Scope maps are hard-bounded, but they must not turn that bound into a
	// permanent outage after enough one-off devices have connected. Expired
	// fixed windows carry no useful state, so opportunistically prune them
	// before admitting a new scope (and always when at capacity).
	if _, ok := l.devices[deviceID]; !ok || len(l.devices)+len(l.owners) >= l.maxScopes {
		for key, window := range l.devices {
			if window.second < sec {
				delete(l.devices, key)
			}
		}
	}
	if _, ok := l.owners[ownerUID]; !ok || len(l.devices)+len(l.owners) >= l.maxScopes {
		for key, window := range l.owners {
			if window.second < sec {
				delete(l.owners, key)
			}
		}
	}
	device, deviceExists := l.devices[deviceID]
	owner, ownerExists := l.owners[ownerUID]
	global := l.global
	if device.second != sec {
		device = agentInboundWindow{second: sec}
	}
	if owner.second != sec {
		owner = agentInboundWindow{second: sec}
	}
	if global.second != sec {
		global = agentInboundWindow{second: sec}
	}
	newScopes := 0
	if !deviceExists {
		newScopes++
	}
	if !ownerExists {
		newScopes++
	}
	if newScopes > 0 && len(l.devices)+len(l.owners)+newScopes > l.maxScopes {
		return false
	}
	if device.frames+1 > agentInboundFramesPerDevice || device.bytes+payloadBytes > agentInboundBytesPerDevice ||
		owner.frames+1 > agentInboundFramesPerOwner || owner.bytes+payloadBytes > agentInboundBytesPerOwner ||
		global.frames+1 > agentInboundFramesGlobal || global.bytes+payloadBytes > agentInboundBytesGlobal {
		return false
	}
	device.frames++
	device.bytes += payloadBytes
	owner.frames++
	owner.bytes += payloadBytes
	global.frames++
	global.bytes += payloadBytes
	l.devices[deviceID] = device
	l.owners[ownerUID] = owner
	l.global = global
	return true
}

const agentInboundRateLua = `
local t = redis.call('TIME')
local sec = tonumber(t[1])
local bytes = tonumber(ARGV[1])
local limits = {
  {tonumber(ARGV[2]), tonumber(ARGV[3])},
  {tonumber(ARGV[4]), tonumber(ARGV[5])},
  {tonumber(ARGV[6]), tonumber(ARGV[7])}
}
local values = {}
for i=1,3 do
  local storedSec = tonumber(redis.call('HGET', KEYS[i], 's') or '-1')
  local frames = tonumber(redis.call('HGET', KEYS[i], 'f') or '0')
  local usedBytes = tonumber(redis.call('HGET', KEYS[i], 'b') or '0')
  if storedSec ~= sec then frames = 0; usedBytes = 0 end
  if frames + 1 > limits[i][1] or usedBytes + bytes > limits[i][2] then return 0 end
  values[i] = {frames + 1, usedBytes + bytes}
end
for i=1,3 do
  redis.call('HSET', KEYS[i], 's', sec, 'f', values[i][1], 'b', values[i][2])
  redis.call('EXPIRE', KEYS[i], 2)
end
return 1
`

func (h *Handler) allowAgentInboundFrame(ctx context.Context, deviceID, ownerUID string, payloadBytes int64) bool {
	if payloadBytes < 0 {
		return false
	}
	if h.rateLimitRedis == nil {
		return h.agentInboundRate.allow(deviceID, ownerUID, payloadBytes, time.Now().UTC())
	}
	ownerHash := sha256.Sum256([]byte(ownerUID))
	result, err := h.rateLimitRedis.Eval(ctx, agentInboundRateLua, []string{
		"agentin~dev~" + deviceID,
		fmt.Sprintf("agentin~owner~%x", ownerHash[:]),
		"agentin~global",
	}, payloadBytes,
		agentInboundFramesPerDevice, agentInboundBytesPerDevice,
		agentInboundFramesPerOwner, agentInboundBytesPerOwner,
		agentInboundFramesGlobal, agentInboundBytesGlobal,
	).Int64()
	// A shared limiter failure is security-sensitive: do not silently fall
	// back to a node-local window and multiply the configured allowance.
	return err == nil && result == 1
}
