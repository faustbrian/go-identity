-- Current exact-marker check only: no writes, repair, debit or TTL renewal.
local function unavailable() return {'unavailable', ''} end
if #KEYS ~= 1 or #ARGV ~= 1 then return unavailable() end
local expected = currentPublication(KEYS[1], ARGV[1])
if not expected then return unavailable() end
return {'current', expected[6]}
