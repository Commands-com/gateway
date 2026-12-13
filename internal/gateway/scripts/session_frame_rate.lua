-- session_frame_rate.lua
-- Cross-node per-session frame rate limiter: a sliding one-second window
-- kept as a sorted set of admitted frames (Spec 57 hardening round 2).
--
-- KEYS[1] = window key (per session + frame class)
-- ARGV[1] = limit (frames per window; > 0)
-- ARGV[2] = window length in milliseconds
-- ARGV[3] = member id for this request, derived from the request's
--           idempotency identity (review hardening round 3). A member that
--           is already in the window was admitted by an earlier attempt of
--           the same request (client retry of a timed-out EVALSHA, or a
--           re-POST of the same idempotency key), so it is admitted again
--           WITHOUT being counted twice and without moving its timestamp.
--
-- Returns 1 when the frame is admitted, 0 when the window is full.
-- Server time is used so nodes with skewed clocks share one window.

-- TIME is non-deterministic: opt into effects replication on Redis < 5
-- (a no-op on newer servers, where it is the default).
pcall(function() redis.replicate_commands() end)

local key = KEYS[1]
local limit = tonumber(ARGV[1] or "0")
local window = tonumber(ARGV[2] or "1000")
local member = ARGV[3] or ""

local t = redis.call("TIME")
local nowMs = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)

redis.call("ZREMRANGEBYSCORE", key, 0, nowMs - window)
if member ~= "" and redis.call("ZSCORE", key, member) then
  -- Retry of an already-admitted request: idempotent.
  redis.call("PEXPIRE", key, window)
  return 1
end
local count = redis.call("ZCARD", key)
if count >= limit then
  redis.call("PEXPIRE", key, window)
  return 0
end
redis.call("ZADD", key, nowMs, member)
redis.call("PEXPIRE", key, window)
return 1
