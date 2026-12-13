-- Atomically append one retained event while enforcing shared byte ceilings.
-- KEYS: stream, pubsub, session, global counter, device counter,
--       owner counter, session counter, session metadata hash, device,
--       agent owner, short ownership fence, lifecycle-attempt hash,
--       lifecycle-attempt expiry zset, current requester-retained index,
--       replacement requester-retained index, session device-retained index.
-- ARGV: maxLen, field, payload, deviceID, ownerUID,
--       deviceLimit, ownerLimit, globalLimit, sessionLimit,
--       expectedOwnerUID, expectedIdentityKey, expectedNodeID,
--       expectedConnID, fenceToken,
--       expectedSessionVersion (optional), replacementSessionJSON (optional),
--       lifecycleAttemptToken (optional), lifecycleAttemptTokenHash,
--       lifecyclePayloadHash, lifecycleAttemptRetentionMS,
--       lifecycleAttemptMaxFields, defaultConversationID (replacement only),
--       maxActive, maxRetainedDevice, maxRetainedRequester, sessionKeyPrefix.

local streamKey = KEYS[1]
local pubSubKey = KEYS[2]
local raw = redis.call('GET', KEYS[3])
if not raw then return redis.error_reply('session_not_found') end
local sess = cjson.decode(raw)
local deviceRaw = redis.call('GET', KEYS[9])
local actualOwner = sess.OwnerUID or ''
if deviceRaw then local device = cjson.decode(deviceRaw); actualOwner = device.OwnerUID or actualOwner end
if actualOwner == '' then actualOwner = '__unknown_owner__' end
if (sess.DeviceID or '') ~= ARGV[4] or actualOwner ~= ARGV[5] then
  return redis.error_reply('event_scope_changed')
end
if ARGV[10] ~= '' then
  if not deviceRaw then return redis.error_reply('agent_owner_mismatch') end
  local device = cjson.decode(deviceRaw)
  if (device.OwnerUID or '') ~= ARGV[10] then
    return redis.error_reply('agent_owner_mismatch')
  end
  local identityToken = device.IdentityKey or ''
  if string.sub(ARGV[11], 1, 13) == 'handshake-v2:' then
    identityToken = 'handshake-v2:' .. identityToken .. ':' .. (device.PQIdentityAlgorithm or '') .. ':' .. (device.PQIdentityKey or '')
  end
  if ARGV[11] ~= '' and identityToken ~= ARGV[11] then
    return redis.error_reply('device_identity_mismatch')
  end
  if ARGV[14] ~= '' then
    if redis.call('GET', KEYS[11]) ~= ARGV[14] then
      return redis.error_reply('agent_fence_lost')
    end
    local agentOwner = redis.call('GET', KEYS[10])
    if not agentOwner or agentOwner ~= ARGV[12] .. ':' .. ARGV[13] then
      return redis.error_reply('agent_owner_mismatch')
    end
  end
end
local lifecycleAttemptToken = ARGV[17] or ''
if lifecycleAttemptToken ~= '' then
	local tokenHash = ARGV[18] or ''
	local payloadHash = ARGV[19] or ''
	local retentionMS = tonumber(ARGV[20]) or 0
	local maxAttemptFields = tonumber(ARGV[21]) or 0
	if tokenHash == '' or payloadHash == '' or retentionMS <= 0 or maxAttemptFields <= 0 then
		return redis.error_reply('lifecycle_event_conflict')
	end
	local redisTime = redis.call('TIME')
	local nowMS = tonumber(redisTime[1]) * 1000 + math.floor(tonumber(redisTime[2]) / 1000)
	local expired = redis.call('ZRANGEBYSCORE', KEYS[13], '-inf', nowMS - retentionMS)
	for _, expiredToken in ipairs(expired) do redis.call('HDEL', KEYS[12], expiredToken) end
	redis.call('ZREMRANGEBYSCORE', KEYS[13], '-inf', nowMS - retentionMS)
	local marker = redis.call('HGET', KEYS[12], tokenHash)
	if marker then
		if string.sub(marker, 1, 64) ~= payloadHash or string.sub(marker, 65, 65) ~= ':' then
			return redis.error_reply('lifecycle_event_conflict')
		end
		return string.sub(marker, 66)
	end
  local existingRows = redis.call('XRANGE', streamKey, '-', '+')
  for _, row in ipairs(existingRows) do
    local values = row[2]
    local rowToken = ''
    local rowPayload = ''
    for i=1,#values,2 do
      if values[i] == 'attempt_token' then rowToken = values[i+1] end
      if values[i] == ARGV[2] then rowPayload = values[i+1] end
    end
    if rowToken == lifecycleAttemptToken then
      if rowPayload ~= ARGV[3] then return redis.error_reply('lifecycle_event_conflict') end
		if redis.call('HLEN', KEYS[12]) >= maxAttemptFields then return redis.error_reply('event_capacity_exceeded') end
		redis.call('HSET', KEYS[12], tokenHash, payloadHash .. ':' .. row[1])
		redis.call('ZADD', KEYS[13], nowMS, tokenHash)
		redis.call('PEXPIRE', KEYS[12], retentionMS * 2)
		redis.call('PEXPIRE', KEYS[13], retentionMS * 2)
      return row[1]
    end
  end
	if redis.call('HLEN', KEYS[12]) >= maxAttemptFields then return redis.error_reply('event_capacity_exceeded') end
end
local replacementSession = nil
local function handshakeVersion(session)
  local version = tonumber(session.ProtocolVersion) or 0
  if version == 0 then return 1 end
  return version
end
local function isRequesterActive(session)
  if not session or (session.DeviceID or '') == '' or (session.RequesterUID or '') == '' then return false end
  local status = session.Status or ''
  return status ~= 'cancelled' and status ~= 'agent_error' and status ~= 'handshake_failed'
end
local function keyType(key)
  local value = redis.call('TYPE', key)
  if type(value) == 'table' then return value.ok end
  return value
end
if ARGV[15] ~= '' then
  if sess.Status == 'cancelled' then return redis.error_reply('session_cancelled') end
  replacementSession = cjson.decode(ARGV[16])
  if (sess.HandshakeAckEventID or '') ~= '' then
	local currentConversationID = sess.ConversationID or ''
	local replacementConversationID = replacementSession.ConversationID or ''
	local defaultConversationID = ARGV[22] or ''
	if currentConversationID == '' then currentConversationID = defaultConversationID end
	if replacementConversationID == '' then replacementConversationID = defaultConversationID end
    if (replacementSession.SessionID or '') ~= (sess.SessionID or '') or
       (replacementSession.HandshakeID or '') ~= (sess.HandshakeID or '') or
       (replacementSession.DeviceID or '') ~= (sess.DeviceID or '') or
       replacementConversationID ~= currentConversationID or
       handshakeVersion(replacementSession) ~= handshakeVersion(sess) or
       (replacementSession.CryptoSuite or '') ~= (sess.CryptoSuite or '') or
       (replacementSession.AgentKEMCiphertext or '') ~= (sess.AgentKEMCiphertext or '') or
       (replacementSession.AgentPQIdentitySignature or '') ~= (sess.AgentPQIdentitySignature or '') or
       (replacementSession.AgentEphemeralPublicKey or '') ~= (sess.AgentEphemeralPublicKey or '') or
       (replacementSession.AgentIdentitySignature or '') ~= (sess.AgentIdentitySignature or '') or
       (replacementSession.TranscriptHash or '') ~= (sess.TranscriptHash or '') or
       (replacementSession.Status or '') ~= (sess.Status or '') or
       (replacementSession.LastError or '') ~= (sess.LastError or '') then
      return redis.error_reply('handshake_ack_conflict')
    end
    return {sess.HandshakeAckEventID, raw, 0}
  end
  local currentVersion = tonumber(sess.Version) or 0
  if currentVersion <= 0 then currentVersion = 1 end
  if currentVersion ~= tonumber(ARGV[15]) then return redis.error_reply('session_version_conflict') end
  if (replacementSession.SessionID or '') ~= (sess.SessionID or '') or
     (replacementSession.DeviceID or '') ~= ARGV[4] or
     tonumber(replacementSession.Version or 0) ~= currentVersion + 1 then
    return redis.error_reply('invalid_session_replacement')
  end
  -- Every replacement path mutates all three indexes after the event/state
  -- commit. Redis Lua runtime errors do not roll earlier writes back, so type
  -- validation must be unconditional and precede XADD/counter mutations.
  for _, indexKey in ipairs({KEYS[14], KEYS[15], KEYS[16]}) do
    local indexType = keyType(indexKey)
    if indexType ~= 'none' and indexType ~= 'set' then
      return redis.error_reply('session_index_corrupt')
    end
  end
  local scopeChanged = (sess.RequesterUID or '') ~= (replacementSession.RequesterUID or '')
  local becameActive = isRequesterActive(replacementSession) and (not isRequesterActive(sess) or scopeChanged)
  if scopeChanged or becameActive then
    local maxActive = tonumber(ARGV[23]) or 0
    local maxRetainedDevice = tonumber(ARGV[24]) or 0
    local maxRetainedRequester = tonumber(ARGV[25]) or 0
    if maxRetainedDevice > 0 and redis.call('SCARD', KEYS[16]) > maxRetainedDevice then return redis.error_reply('session_index_corrupt') end
    local retainedRequester = 0
    local activeRequester = 0
    for _, indexedID in ipairs(redis.call('SMEMBERS', KEYS[16])) do
      local indexedRaw = redis.call('GET', ARGV[26] .. indexedID)
      if not indexedRaw then
        redis.call('SREM', KEYS[16], indexedID)
        redis.call('SREM', KEYS[15], indexedID)
      else
        local ok, indexed = pcall(cjson.decode, indexedRaw)
        if not ok or type(indexed) ~= 'table' then return redis.error_reply('session_record_corrupt') end
        if (indexed.DeviceID or '') ~= ARGV[4] then
          redis.call('SREM', KEYS[16], indexedID)
          redis.call('SREM', KEYS[15], indexedID)
        elseif (indexed.RequesterUID or '') == (replacementSession.RequesterUID or '') then
          if indexedID ~= (sess.SessionID or '') then retainedRequester = retainedRequester + 1 end
          redis.call('SADD', KEYS[15], indexedID)
          if isRequesterActive(indexed) then
            if indexedID ~= (sess.SessionID or '') then activeRequester = activeRequester + 1 end
          end
        else
          redis.call('SREM', KEYS[15], indexedID)
        end
      end
    end
    if scopeChanged and (replacementSession.RequesterUID or '') ~= '' and maxRetainedRequester > 0 and retainedRequester >= maxRetainedRequester then
      return redis.error_reply('requester_retained_limit_exceeded')
    end
    if becameActive and maxActive > 0 and activeRequester >= maxActive then
      return redis.error_reply('session_limit_exceeded')
    end
  end
end
local maxLen = tonumber(ARGV[1])
local payload = ARGV[3]
local dropBytes = 0
local currentLen = redis.call('XLEN', streamKey)
local sessionCounterRaw = redis.call('GET', KEYS[7])
local oldOwnerCounter = redis.call('HGET', KEYS[8], 'owner_counter')
local oldDeviceCounter = redis.call('HGET', KEYS[8], 'device_counter')
local bootstrapBytes = 0
-- Streams created by an older gateway predate aggregate accounting. Adopt
-- their retained bytes exactly once before appending so they cannot bypass
-- the new shared ceilings during a rolling deployment.
if not sessionCounterRaw and currentLen > 0 then
  if oldOwnerCounter or oldDeviceCounter then return redis.error_reply('event_accounting_corrupt') end
  local existingRows = redis.call('XRANGE', streamKey, '-', '+')
  for _, row in ipairs(existingRows) do
    local values = row[2]
    for i=1,#values,2 do
      if values[i] == ARGV[2] then bootstrapBytes = bootstrapBytes + string.len(values[i+1]) end
    end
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
    for i=1,#values,2 do
      if values[i] == ARGV[2] then dropBytes = dropBytes + string.len(values[i+1]) end
    end
  end
end
local delta = bootstrapBytes + string.len(payload) - dropBytes
local g = tonumber(redis.call('GET', KEYS[4]) or '0')
local d = tonumber(redis.call('GET', KEYS[5]) or '0')
local o = tonumber(redis.call('GET', KEYS[6]) or '0')
local s = tonumber(sessionCounterRaw or '0')
local ownerMove = 0
if oldOwnerCounter and oldOwnerCounter ~= KEYS[6] then ownerMove = s end
if g < 0 or d < 0 or o < 0 or s < 0 or g + delta < 0 or d + delta < 0 or o + ownerMove + delta < 0 or s + delta < 0 then
  return redis.error_reply('event_accounting_corrupt')
end
if delta > 0 and (g + delta > tonumber(ARGV[8]) or d + delta > tonumber(ARGV[6]) or s + delta > tonumber(ARGV[9])) then
  return redis.error_reply('event_capacity_exceeded')
end
if ownerMove + delta > 0 and o + ownerMove + delta > tonumber(ARGV[7]) then
  return redis.error_reply('event_capacity_exceeded')
end
if ownerMove > 0 then
  local old = redis.call('INCRBY', oldOwnerCounter, -ownerMove)
  if old <= 0 then redis.call('DEL', oldOwnerCounter) end
  redis.call('INCRBY', KEYS[6], ownerMove)
end
local entryID
if lifecycleAttemptToken ~= '' then
  entryID = redis.call('XADD', streamKey, 'MAXLEN', maxLen, '*', ARGV[2], payload, 'attempt_token', lifecycleAttemptToken)
	local redisTime = redis.call('TIME')
	local nowMS = tonumber(redisTime[1]) * 1000 + math.floor(tonumber(redisTime[2]) / 1000)
	local retentionMS = tonumber(ARGV[20])
	redis.call('HSET', KEYS[12], ARGV[18], ARGV[19] .. ':' .. entryID)
	redis.call('ZADD', KEYS[13], nowMS, ARGV[18])
	redis.call('PEXPIRE', KEYS[12], retentionMS * 2)
	redis.call('PEXPIRE', KEYS[13], retentionMS * 2)
else
  entryID = redis.call('XADD', streamKey, 'MAXLEN', maxLen, '*', ARGV[2], payload)
end
for i=4,7 do
  local value = redis.call('INCRBY', KEYS[i], delta)
  if value <= 0 then redis.call('DEL', KEYS[i]) end
end
redis.call('HSET', KEYS[8], 'device_counter', KEYS[5], 'owner_counter', KEYS[6])
local replacementEncoded = nil
if replacementSession then
  replacementSession.HandshakeAckEventID = entryID
  replacementEncoded = cjson.encode(replacementSession)
  redis.call('SET', KEYS[3], replacementEncoded)
  if (sess.DeviceID or '') ~= (replacementSession.DeviceID or '') or (sess.RequesterUID or '') ~= (replacementSession.RequesterUID or '') then
    if (sess.RequesterUID or '') ~= '' then redis.call('SREM', KEYS[14], sess.SessionID) end
  end
  if (replacementSession.RequesterUID or '') ~= '' then redis.call('SADD', KEYS[15], replacementSession.SessionID) end
  redis.call('SADD', KEYS[16], replacementSession.SessionID)
end
redis.call('PUBLISH', pubSubKey, entryID)
if replacementSession then return {entryID, replacementEncoded, 1} end
return entryID
