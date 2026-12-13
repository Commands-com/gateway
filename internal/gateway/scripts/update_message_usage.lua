-- update_message_usage.lua
-- Atomically updates per-user gateway message usage counters.
--
-- ARGV[1] = userID
-- ARGV[2] = day (YYYY-MM-DD)
-- ARGV[3] = delta
-- ARGV[4] = messageIDHash (optional)
-- ARGV[5] = updatedAt RFC3339
-- ARGV[6] = daily TTL seconds
-- ARGV[7] = dedupe TTL seconds
-- ARGV[8] = updated_at TTL seconds
-- ARGV[9] = daily limit (optional; 0 or absent = unlimited). When set, the
--           increment is applied only if the resulting daily count stays
--           within the limit, so check-and-increment is a single atomic step.
-- ARGV[10] = reservation token (optional). When set, the script records its
--            outcome under a readable key BEFORE returning (review hardening
--            round 4, P1 #3): a caller whose reply was lost (ambiguous round
--            trip) reads the token back and acts on the recorded outcome
--            instead of assuming the charge landed, so a lost LIMITED reply
--            can no longer bypass a hard usage limit.
-- ARGV[11] = reservation-token TTL seconds (only consulted when a token is
--            given). Must be >= the idempotency window.
-- ARGV[12] = durable bootstrap ready ("1" only after a strongly consistent
--            DynamoDB read; a confirmed missing item supplies zeroes)
-- ARGV[13] = durable daily-count floor
-- ARGV[14] = durable total-count floor
-- ARGV[15] = durable mutation-version floor
--
-- Returns {code, dailyCount, totalCount, version}:
--   code -2 = Redis counters are missing and a durable bootstrap is required
--   code  1 = charged
--   code  0 = not charged (invalid args or duplicate messageIDHash)
--   code -1 = not charged, daily limit would be exceeded
--   version = a strictly increasing per-owner mutation version derived from a
--             monotonic Redis counter (review hardening round 4, P2): scripts
--             run serially, so INCR yields a strictly increasing value even
--             for two mutations in the same microsecond or across a backward
--             clock step (unlike the old redis.call("TIME") value). The
--             counter is seeded once from the wall clock so new versions
--             start above any legacy microsecond-based snapshot already in
--             DynamoDB. The DynamoDB snapshot writer uses it as a
--             compare-and-set guard so a slow (e.g. refund) snapshot can
--             never overwrite a newer one. Non-charging outcomes (0 / -1)
--             return version 0: they mutate nothing and need no snapshot.
--
-- Phase discipline (review hardening round 5, P1 #7): Redis does NOT roll
-- back the commands a failing script already executed, so this script does
-- ALL reads and validation first, keeps the write phase as small as possible,
-- and writes the reservation token LAST. A token present therefore means
-- every write landed; a token absent after an error means the caller cannot
-- know which writes landed and must fail closed (the Go side classifies any
-- script error reply as AMBIGUOUS and reads the token back).

-- Writes below are non-deterministic (seeded from TIME once): opt into
-- effects replication on Redis < 5 (a no-op on newer servers, the default).
pcall(function() redis.replicate_commands() end)

local userID = ARGV[1]
local day = ARGV[2]
local delta = tonumber(ARGV[3] or "0")
local messageIDHash = ARGV[4] or ""
local updatedAt = ARGV[5] or ""
local dailyTTL = tonumber(ARGV[6] or "172800")
local dedupeTTL = tonumber(ARGV[7] or "604800")
local updatedTTL = tonumber(ARGV[8] or "3888000")
local limit = tonumber(ARGV[9] or "0")
local resToken = ARGV[10] or ""
local resTTL = tonumber(ARGV[11] or "0")
local bootstrapReady = (ARGV[12] or "0") == "1"
local seedDaily = tonumber(ARGV[13] or "0")
local seedTotal = tonumber(ARGV[14] or "0")
local seedVersion = tonumber(ARGV[15] or "0")

-- versionTTL keeps the monotonic per-owner counter alive at least as long as
-- the usage counters it versions (45 days, matching the updated_at TTL). If
-- it ever expires and resets it is re-seeded above any legacy snapshot.
local versionTTL = 3888000
local maxSafeCounter = 9007199254740990

-- fmtInt renders an integer without scientific notation (tostring() of a
-- large Lua number yields e.g. "1.75e+15", which INCR and the Go parser
-- reject).
local function fmtInt(n)
  return string.format("%d", n)
end

local function recordOutcome(code, dailyCount, totalCount, version)
  if resToken ~= "" and resTTL > 0 then
    local resKey = "gateway:usage:res:" .. resToken
    redis.call("SET", resKey,
      fmtInt(code) .. ":" .. fmtInt(dailyCount) .. ":" .. fmtInt(totalCount) .. ":" .. fmtInt(version),
      "EX", resTTL)
  end
  return {code, dailyCount, totalCount, version}
end

-- ── Validation ──
if userID == "" or day == "" or not delta or delta <= 0 or delta ~= math.floor(delta) or delta > maxSafeCounter then
  return {0, 0, 0, 0}
end
if not dailyTTL or not dedupeTTL or not updatedTTL or not limit or not resTTL
    or dailyTTL <= 0 or dedupeTTL <= 0 or updatedTTL <= 0 or limit < 0 or resTTL < 0
    or dailyTTL ~= math.floor(dailyTTL) or dedupeTTL ~= math.floor(dedupeTTL)
    or updatedTTL ~= math.floor(updatedTTL) or limit ~= math.floor(limit) or resTTL ~= math.floor(resTTL) then
  return redis.error_reply("invalid usage ttl/limit")
end
if not seedDaily or not seedTotal or not seedVersion
    or seedDaily < 0 or seedTotal < 0 or seedVersion < 0
    or seedDaily ~= math.floor(seedDaily) or seedTotal ~= math.floor(seedTotal) or seedVersion ~= math.floor(seedVersion)
    or seedDaily > maxSafeCounter or seedTotal > maxSafeCounter or seedVersion > maxSafeCounter then
  return redis.error_reply("invalid durable usage bootstrap")
end

local dailyKey = "gateway:usage:user:" .. userID .. ":messages:daily:" .. day
local totalKey = "gateway:usage:user:" .. userID .. ":messages:total"
local updatedKey = "gateway:usage:user:" .. userID .. ":messages:updated_at"
local versionKey = "gateway:usage:user:" .. userID .. ":messages:version"
local bootstrapKey = "gateway:usage:user:" .. userID .. ":messages:bootstrapped:" .. day
local dedupeKey = ""

-- ── Read phase (no writes) ──
local dailyRaw = redis.call("GET", dailyKey)
local totalRaw = redis.call("GET", totalKey)
local versionRaw = redis.call("GET", versionKey)
local currentDaily = tonumber(dailyRaw or "0")
local currentTotal = tonumber(totalRaw or "0")
local currentVersion = tonumber(versionRaw or "0")
if dailyRaw and (not currentDaily or currentDaily < 0 or currentDaily ~= math.floor(currentDaily) or currentDaily > maxSafeCounter) then
  return redis.error_reply("invalid daily usage counter")
end
if totalRaw and (not currentTotal or currentTotal < 0 or currentTotal ~= math.floor(currentTotal) or currentTotal > maxSafeCounter) then
  return redis.error_reply("invalid total usage counter")
end
if versionRaw and (not currentVersion or currentVersion < 0 or currentVersion ~= math.floor(currentVersion) or currentVersion > maxSafeCounter) then
  return redis.error_reply("invalid usage version counter")
end
local needsBootstrap = redis.call("EXISTS", bootstrapKey) == 0
  or redis.call("EXISTS", dailyKey) == 0
  or redis.call("EXISTS", totalKey) == 0
  or redis.call("EXISTS", versionKey) == 0

if needsBootstrap and not bootstrapReady then
  -- This outcome is deliberately not recorded under the reservation token:
  -- no charge was attempted, and the caller must first obtain a consistent
  -- durable floor before invoking the script again.
  return {-2, currentDaily, currentTotal, currentVersion}
end

if needsBootstrap then
  currentDaily = math.max(currentDaily, seedDaily)
  -- Total usage can never be lower than today's usage. This also preserves a
  -- surviving Redis counter when DynamoDB contains an older sampled value.
  currentTotal = math.max(currentTotal, seedTotal, currentDaily)
  local t = redis.call("TIME")
  local wallVersion = tonumber(t[1]) * 1000000 + tonumber(t[2])
  currentVersion = math.max(currentVersion, seedVersion, wallVersion)
end

-- Prove every later INCR/INCRBY is representable before the first write.
-- Redis does not roll back earlier commands when a Lua script errors.
if currentDaily > maxSafeCounter - delta or currentTotal > maxSafeCounter - delta or currentVersion >= maxSafeCounter then
  return redis.error_reply("usage counter exhausted")
end

if messageIDHash ~= "" then
  dedupeKey = "gateway:usage:user:" .. userID .. ":message:" .. messageIDHash
  if redis.call("EXISTS", dedupeKey) == 1 then
    dedupeKey = ""
  end
end

local limited = limit > 0 and currentDaily + delta > limit

-- Bootstrap/reconciliation is part of the write phase and happens before an
-- admission decision is returned. Lua serialization makes concurrent first
-- users safe: the first caller installs the durable floor, and later callers
-- observe (and preserve) its incremented values.
if needsBootstrap then
  redis.call("SET", dailyKey, fmtInt(currentDaily), "EX", dailyTTL)
  redis.call("SET", totalKey, fmtInt(currentTotal))
  redis.call("SET", versionKey, fmtInt(currentVersion), "EX", versionTTL)
  redis.call("SET", bootstrapKey, "1", "EX", updatedTTL)
end

if messageIDHash ~= "" and dedupeKey == "" then
  return recordOutcome(0, currentDaily, currentTotal, 0)
end

if limited then
  return recordOutcome(-1, currentDaily, currentTotal, 0)
end

-- ── Write phase (as small as possible; token LAST) ──
if dedupeKey ~= "" then
  redis.call("SET", dedupeKey, day, "EX", dedupeTTL)
end

local dailyCount = redis.call("INCRBY", dailyKey, delta)
redis.call("EXPIRE", dailyKey, dailyTTL)

local totalCount = redis.call("INCRBY", totalKey, delta)

if updatedAt ~= "" then
  redis.call("SET", updatedKey, updatedAt, "EX", updatedTTL)
end

if redis.call("EXISTS", versionKey) == 0 then
  local t = redis.call("TIME")
  redis.call("SET", versionKey, fmtInt(tonumber(t[1]) * 1000000 + tonumber(t[2])))
end
local version = redis.call("INCR", versionKey)
redis.call("EXPIRE", versionKey, versionTTL)

return recordOutcome(1, dailyCount, totalCount, version)
