-- Read only the original complete terminal replay; never invoke debit/restore.
local function unavailable() return {'unavailable', ''} end
if #KEYS ~= 2 or #ARGV ~= 3 or #KEYS[2] > 256 then return unavailable() end
local fingerprint, dimensions = ARGV[2], publicationInteger(ARGV[3])
if #fingerprint ~= 64 or not string.match(fingerprint, '^[0-9a-f]+$') or not dimensions or dimensions < 1 or dimensions > 4 then return unavailable() end
if not currentPublication(KEYS[1], ARGV[1]) then return unavailable() end
if redis.call('TYPE', KEYS[2]).ok ~= 'string' or redis.call('STRLEN', KEYS[2]) > 2508 then return unavailable() end
local stored = redis.call('GET', KEYS[2])
if not stored then return unavailable() end
local fields = {}
for part in string.gmatch(stored .. '|', '(.-)|') do
  if #fields >= 5+dimensions*4 or #part > 128 then return unavailable() end
  fields[#fields+1] = part
end
if #fields ~= 5+dimensions*4 or fields[1] ~= fingerprint or fields[2] ~= 'committed' or fields[3] ~= 'committed' or fields[4] ~= fingerprint then return unavailable() end
local reply = {}
for i = 3, #fields do reply[#reply+1] = fields[i] end
return reply
