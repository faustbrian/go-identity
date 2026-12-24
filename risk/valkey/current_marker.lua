-- Shared current admission authority: exact retained marker and server time.
-- No writes, repair, debit, TTL renewal or caller clock.
local function currentPublication(key, marker)
  if type(key) ~= 'string' or #key > 256 then return nil end
  local expected = publicationFields(marker, 'confirmed')
  if not expected then return nil end
  if redis.call('TYPE', key).ok ~= 'string' or redis.call('STRLEN', key) > 384 then return nil end
  if redis.call('GET', key) ~= marker then return nil end
  local clock = redis.call('TIME')
  local seconds, micros = publicationInteger(clock[1]), publicationInteger(clock[2])
  if not seconds or not micros or micros > 999999 or seconds > math.floor((9007199254740991-3600000000-999999)/1000000) then return nil end
  local now = seconds*1000000+micros
  if now >= tonumber(expected[5]) or now+stampLead < tonumber(expected[9]) then return nil end
  return expected
end
