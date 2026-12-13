-- adjust_attachment_bytes.lua
-- Atomically reserves (delta > 0) or refunds (delta < 0) attachment bytes
-- against a per-user daily meter (Spec 57 follow-up 2).
--
-- KEYS[1] = daily attachment-bytes key
-- ARGV[1] = delta (bytes; positive reserves, negative refunds)
-- ARGV[2] = daily byte limit (0 = unlimited; only consulted on reserve)
-- ARGV[3] = key TTL seconds
-- ARGV[4] = reservation token (optional). On a RESERVE the script records its
--           outcome under a readable key BEFORE returning (review hardening
--           round 4, P1 #3) so a caller whose reply was lost reads the
--           recorded outcome instead of assuming the reserve landed and
--           relaying past a hard byte limit. On a REFUND it names the charge
--           being refunded and its recorded outcome is DELETED (round 5,
--           P1 #4) so a later attempt can never read a stale outcome back.
-- ARGV[5] = reservation-token TTL seconds (only consulted on reserve with a
--           token). Must be >= the idempotency window.
--
-- Returns {code, bytesToday}:
--   code  1 = applied
--   code -1 = not applied, reserve would exceed the limit (bytesToday = current)
--
-- Phase discipline (round 5, P1 #7): all reads and validation first; the
-- write phase is one SET, and the outcome token is written LAST so a token
-- present means the meter write landed.

local key = KEYS[1]
local delta = tonumber(ARGV[1] or "0")
local limit = tonumber(ARGV[2] or "0")
local ttl = tonumber(ARGV[3] or "172800")
local resToken = ARGV[4] or ""
local resTTL = tonumber(ARGV[5] or "0")

-- fmtInt renders an integer without scientific notation (tostring() of a
-- large Lua number yields e.g. "1.75e+15", which the Go parser rejects).
local function fmtInt(n)
  return string.format("%d", n)
end

local function recordOutcome(code, bytesToday)
  if resToken ~= "" and resTTL > 0 then
    local resKey = "gateway:usage:res:" .. resToken
    redis.call("SET", resKey, fmtInt(code) .. ":" .. fmtInt(bytesToday), "EX", resTTL)
  end
  return {code, bytesToday}
end

-- ── Read phase ──
local raw = redis.call("GET", key)
local current = tonumber(raw or "0")
if delta == 0 then
  return {1, current}
end
if delta < 0 then
  -- Refund: only a day that still has a meter can be credited. A refund
  -- that arrives after the charged day's key expired is a no-op, and it
  -- never creates a key for (or extends the TTL of) another day.
  local updated = 0
  if raw then
    updated = current + delta
    if updated < 0 then
      updated = 0
    end
  end
  -- ── Write phase ──
  if raw then
    redis.call("SET", key, updated, "KEEPTTL")
  end
  if resToken ~= "" then
    redis.call("DEL", "gateway:usage:res:" .. resToken)
  end
  return {1, updated}
end
if limit > 0 and current + delta > limit then
  return recordOutcome(-1, current)
end

-- ── Write phase (token LAST) ──
local updated = current + delta
redis.call("SET", key, updated, "EX", ttl)
return recordOutcome(1, updated)
