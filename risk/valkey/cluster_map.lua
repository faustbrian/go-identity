-- Read-only page of a healthy cluster's nodes for the frozen slot map.
-- ARGV[1] is the 1-based node index in node-ID order and ARGV[2] the 0-based
-- page of that node's slot text, eight 128-byte parts per page. Every page
-- returns the digest of the same normalized snapshot (node ID, address,
-- flags, master, config epoch, link state and slots, never the gossip ping
-- and pong times), so the owner can refuse a map assembled from pages of
-- different snapshots without failing on routine gossip.
if #KEYS ~= 0 or #ARGV ~= 2 or not string.match(ARGV[1],'^[1-9]%d?%d?$') or tonumber(ARGV[1]) > 128 or not string.match(ARGV[2],'^%d$') then return {'unavailable',''} end
local index,page = tonumber(ARGV[1]),tonumber(ARGV[2])
local info = redis.call('CLUSTER','INFO')
if type(info) ~= 'string' or #info > 2048 then return {'unavailable',''} end
local wanted = {cluster_state=true,cluster_slots_assigned=true,cluster_slots_ok=true,cluster_slots_pfail=true,cluster_slots_fail=true,cluster_known_nodes=true,cluster_size=true,cluster_current_epoch=true}
local facts = {}
for line in string.gmatch(info,'[^\r\n]+') do
  local key,value = string.match(line,'^([%w_]+):([^\r\n]+)$')
  if key and wanted[key] then
    if facts[key] then return {'unavailable',''} end
    facts[key] = value
  end
end
if facts.cluster_state ~= 'ok' or facts.cluster_slots_assigned ~= '16384' or facts.cluster_slots_ok ~= '16384' or facts.cluster_slots_pfail ~= '0' or facts.cluster_slots_fail ~= '0' then return {'unavailable',''} end
local current = facts.cluster_current_epoch
if not current or #current < 1 or #current > 20 or not string.match(current,'^%d+$') or (#current > 1 and string.sub(current,1,1) == '0') or (#current == 20 and current > '18446744073709551615') then return {'unavailable',''} end
local nodes = redis.call('CLUSTER','NODES')
if type(nodes) ~= 'string' or #nodes > 65536 then return {'unavailable',''} end
local lines = {}
for line in string.gmatch(nodes,'[^\r\n]+') do
  if #lines == 128 then return {'unavailable',''} end
  local words = {}
  for word in string.gmatch(line,'%S+') do
    if #words == 1024 then return {'unavailable',''} end
    words[#words+1] = word
  end
  if #words < 8 then return {'unavailable',''} end
  lines[#lines+1] = words
end
if tostring(#lines) ~= facts.cluster_known_nodes or index > #lines then return {'unavailable',''} end
table.sort(lines,function(a,b) return a[1] < b[1] end)
local normalized = {current}
for _,w in ipairs(lines) do
  normalized[#normalized+1] = table.concat({w[1],w[2],w[3],w[4],w[7],w[8],table.concat(w,' ',9)},' ')
end
local digest = redis.sha1hex(table.concat(normalized,'\n'))
local words = lines[index]
local slots = table.concat(words,' ',9)
for i = 1,8 do
  if #words[i] > 128 then return {'unavailable',''} end
end
if #slots > 4096 then return {'unavailable',''} end
local parts = math.max(1,math.ceil(#slots/128))
if page*8 >= parts then return {'unavailable',''} end
local reply = {digest,current,tostring(#lines),words[1],words[2],words[3],words[4],words[7],words[8],tostring(parts)}
for part = page*8+1,math.min(parts,page*8+8) do
  reply[#reply+1] = string.sub(slots,(part-1)*128+1,part*128)
end
return reply
