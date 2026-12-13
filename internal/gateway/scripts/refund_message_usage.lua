-- refund_message_usage.lua
-- Atomically reverses the message and encrypted-payload-byte reservations of
-- one POST after a relay that definitely did not reach the device. Bundling
-- both meters removes the process-crash window between two independent
-- refunds.
--
-- ARGV[1] = userID
-- ARGV[2] = charged day (YYYY-MM-DD)
-- ARGV[3] = message delta to refund (>= 0)
-- ARGV[4] = message reservation token (optional)
-- ARGV[5] = "1" when a DynamoDB corrective snapshot is required
-- ARGV[6] = payload-byte delta to refund (>= 0)
-- ARGV[7] = payload-byte reservation token (optional)
-- ARGV[8] = stable exact refund outcome id
-- ARGV[9] = refund outcome TTL seconds
--
-- Returns {dailyMessages, totalMessages, version, dailyBytes}.
--
-- The script has a strict read/validation phase. It validates every value
-- and computes the monotonic version before its first mutation. The durable
-- Dynamo correction intent is written first in the write phase; only then
-- are the counters replaced with their absolute post-refund values. Thus no
-- validation/runtime arithmetic can fail after a counter changes but before
-- the correction is recoverable. Reservation tokens are then deleted and the
-- exact refund tombstone is written last as the bundle commit marker.

pcall(function() redis.replicate_commands() end)

local userID = ARGV[1] or ""
local day = ARGV[2] or ""
local messageDelta = tonumber(ARGV[3] or "0")
local messageToken = ARGV[4] or ""
local persistSnapshot = ARGV[5] == "1"
local byteDelta = tonumber(ARGV[6] or "0")
local byteToken = ARGV[7] or ""
local refundID = ARGV[8] or ""
local refundTTL = tonumber(ARGV[9] or "0")
local refundOutcomeKey = "gateway:usage:refund:" .. refundID

local versionTTL = 3888000
local maxSafeVersion = 9007199254740990

local function fmtInt(n)
  return string.format("%d", n)
end

if userID == "" or day == "" or refundID == "" or not refundTTL or refundTTL <= 0
    or not messageDelta or not byteDelta
    or messageDelta < 0 or byteDelta < 0
    or (messageDelta == 0 and byteDelta == 0) then
  return {0, 0, 0, 0}
end

-- An exact retry returns the first refund's committed outcome and never
-- subtracts the same immutable reservation bundle twice.
local priorOutcome = redis.call("GET", refundOutcomeKey)
if priorOutcome then
  local ok, decoded = pcall(cjson.decode, priorOutcome)
  if not ok or type(decoded) ~= "table" or #decoded ~= 4 then
    return redis.error_reply("invalid_refund_outcome")
  end
  return decoded
end

-- Every active receipt must still have its CHARGED marker. Absence is not
-- success: reservation markers can expire or be evicted independently.
if messageDelta > 0 then
  if messageToken == "" then return redis.error_reply("message_refund_token_missing") end
  local token = redis.call("GET", "gateway:usage:res:" .. messageToken)
  if not token or string.sub(token, 1, 2) ~= "1:" then
    return redis.error_reply("message_refund_token_missing")
  end
end
if byteDelta > 0 then
  if byteToken == "" then return redis.error_reply("byte_refund_token_missing") end
  local token = redis.call("GET", "gateway:usage:res:" .. byteToken)
  if not token or string.sub(token, 1, 2) ~= "1:" then
    return redis.error_reply("byte_refund_token_missing")
  end
end

local dailyKey = "gateway:usage:user:" .. userID .. ":messages:daily:" .. day
local totalKey = "gateway:usage:user:" .. userID .. ":messages:total"
local versionKey = "gateway:usage:user:" .. userID .. ":messages:version"
local bytesKey = "gateway:usage:user:" .. userID .. ":attachment_bytes:daily:" .. day

-- Read and validate every key before the first write. GET also proves that
-- none of these keys has an incompatible Redis type.
local dailyRaw = redis.call("GET", dailyKey)
local totalRaw = redis.call("GET", totalKey)
local versionRaw = redis.call("GET", versionKey)
local bytesRaw = redis.call("GET", bytesKey)
local currentDaily = tonumber(dailyRaw or "0")
local currentTotal = tonumber(totalRaw or "0")
local currentVersion = tonumber(versionRaw or "0")
local currentBytes = tonumber(bytesRaw or "0")
if dailyRaw and not currentDaily then return redis.error_reply("invalid_daily_counter") end
if totalRaw and not currentTotal then return redis.error_reply("invalid_total_counter") end
if versionRaw and not currentVersion then return redis.error_reply("invalid_version_counter") end
if bytesRaw and not currentBytes then return redis.error_reply("invalid_bytes_counter") end

local dailyCount = currentDaily
local totalCount = currentTotal
local bytesCount = currentBytes
local version = currentVersion

if messageDelta > 0 then
  dailyCount = currentDaily - messageDelta
  if dailyCount < 0 then dailyCount = 0 end
  totalCount = currentTotal - messageDelta
  if totalCount < 0 then totalCount = 0 end
  if not versionRaw then
    local t = redis.call("TIME")
    currentVersion = tonumber(t[1]) * 1000000 + tonumber(t[2])
  end
  if currentVersion >= maxSafeVersion then
    return redis.error_reply("version_counter_exhausted")
  end
  version = currentVersion + 1
end

if byteDelta > 0 then
  bytesCount = currentBytes - byteDelta
  if bytesCount < 0 then bytesCount = 0 end
end

-- Build the complete write-ahead snapshot before changing any key. cjson and
-- string construction are deliberately outside the write phase.
local pendingKey = ""
local intent = ""
if persistSnapshot and messageDelta > 0 then
  pendingKey = "gateway:usage:snapshot:pending:" .. userID .. ":" .. day
  intent = '{"user_id":' .. cjson.encode(userID)
    .. ',"day":' .. cjson.encode(day)
    .. ',"messages_today":' .. fmtInt(dailyCount)
    .. ',"total_messages":' .. fmtInt(totalCount)
    .. ',"version":' .. fmtInt(version) .. '}'
end

-- Write phase. The correction intent is durable before either billable
-- counter changes. All remaining values and commands were validated above.
if pendingKey ~= "" then
  redis.call("SET", pendingKey, intent)
end

if messageDelta > 0 then
  if dailyRaw then redis.call("SET", dailyKey, dailyCount, "KEEPTTL") end
  if totalRaw then redis.call("SET", totalKey, totalCount) end
  redis.call("SET", versionKey, fmtInt(version), "EX", versionTTL)
end

if byteDelta > 0 and bytesRaw then
  redis.call("SET", bytesKey, bytesCount, "KEEPTTL")
end

-- Remove the charged markers only after every counter write succeeds.
if messageToken ~= "" then
  redis.call("DEL", "gateway:usage:res:" .. messageToken)
end
if byteToken ~= "" then
  redis.call("DEL", "gateway:usage:res:" .. byteToken)
end

-- This exact bundle tombstone is the final commit marker. It outlives the
-- reservation/idempotency window and is the only valid lost-reply proof.
--
-- The array is built with fmtInt rather than cjson.encode: cjson serializes
-- numbers with %.14g, and `version` is seeded from microsecond wall time, so
-- it carries 16 significant digits. cjson.encode would silently round it to
-- the nearest 100, and a lost-reply retry would then hand that corrupted
-- version to the DynamoDB snapshot compare-and-set. Rounding up rejects every
-- later legitimate snapshot until the real counter catches up. Rounding down
-- rejects the immediate corrective snapshot and delays durability until the
-- exact pending intent is swept. Decoding stays exact because every value is
-- bounded by maxUsageCounter (< 2^53).
redis.call("SET", refundOutcomeKey,
  "[" .. fmtInt(dailyCount) .. "," .. fmtInt(totalCount) .. "," .. fmtInt(version) .. "," .. fmtInt(bytesCount) .. "]",
  "EX", refundTTL)

return {dailyCount, totalCount, version, bytesCount}
