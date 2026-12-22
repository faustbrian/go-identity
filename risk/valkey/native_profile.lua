-- Read-only server facts; not primary health or whole-counter continuity.
if #KEYS ~= 0 or #ARGV > 1 or (#ARGV == 1 and ARGV[1] ~= 'replicated-primary' and ARGV[1] ~= 'cluster-single-shard') then return {'unavailable',''} end
local replicated = ARGV[1] == 'replicated-primary'
local cluster = ARGV[1] == 'cluster-single-shard'
local info = redis.call('INFO','server','memory','replication','stats')
if type(info) ~= 'string' or #info > 16384 then return {'unavailable',''} end
local wanted = {run_id=true,maxmemory_policy=true,role=true,connected_slaves=true,evicted_keys=true,master_replid=true,master_repl_offset=true,master_failover_state=true,slave0=true}
local fields = {}
for line in string.gmatch(info,'[^\r\n]+') do
  local key,value = string.match(line,'^([%w_]+):([^\r\n]+)$')
  if key and wanted[key] then
    if fields[key] then return {'unavailable',''} end
    fields[key] = value
  end
end
local boot,evictions = fields.run_id,fields.evicted_keys
if not boot or #boot ~= 40 or not string.match(boot,'^[0-9a-f]+$') or boot == string.rep('0',40) or fields.maxmemory_policy ~= 'noeviction' or fields.role ~= 'master' then return {'unavailable',''} end
if not evictions or #evictions > 20 or not string.match(evictions,'^%d+$') or (#evictions > 1 and string.sub(evictions,1,1) == '0') or (#evictions == 20 and evictions > '18446744073709551615') then return {'unavailable',''} end
if replicated then
  if fields.connected_slaves ~= '1' or fields.master_failover_state ~= 'no-failover' or not fields.slave0 then return {'unavailable',''} end
  local lineage = fields.master_replid
  if not lineage or #lineage ~= 40 or not string.match(lineage,'^[0-9a-f]+$') or lineage == string.rep('0',40) then return {'unavailable',''} end
  local function offset(v)
    return v and #v >= 1 and #v <= 19 and string.match(v,'^%d+$') and not (#v > 1 and string.sub(v,1,1) == '0') and (#v < 19 or v <= '9223372036854775807')
  end
  local replica = {}
  for field in string.gmatch(fields.slave0..',','(.-),') do
    local key,value = string.match(field,'^([%w_]+)=([^,]+)$')
    if not key or replica[key] then return {'unavailable',''} end
    replica[key] = value
  end
  -- INFO lag is seconds since acknowledgement; WAIT below the effect owns the
  -- actual causal write acknowledgement, not offset proximity or this sample.
  if replica.state ~= 'online' or replica.type ~= 'replica' or (replica.lag ~= '0' and replica.lag ~= '1') or not offset(replica.offset) or not offset(fields.master_repl_offset) then return {'unavailable',''} end
  if #replica.offset > #fields.master_repl_offset or (#replica.offset == #fields.master_repl_offset and replica.offset > fields.master_repl_offset) then return {'unavailable',''} end
  return {boot,evictions,lineage}
end
if fields.connected_slaves ~= '0' then return {'unavailable',''} end
if cluster then
  local info = redis.call('CLUSTER','INFO')
  if type(info) ~= 'string' or #info > 2048 then return {'unavailable',''} end
  local wanted = {cluster_state=true,cluster_slots_assigned=true,cluster_slots_ok=true,cluster_slots_pfail=true,cluster_slots_fail=true,cluster_known_nodes=true,cluster_size=true,cluster_current_epoch=true,cluster_my_epoch=true}
  local facts = {}
  for line in string.gmatch(info,'[^\r\n]+') do
    local key,value = string.match(line,'^([%w_]+):([^\r\n]+)$')
    if key and wanted[key] then
      if facts[key] then return {'unavailable',''} end
      facts[key] = value
    end
  end
  if facts.cluster_state ~= 'ok' or facts.cluster_slots_assigned ~= '16384' or facts.cluster_slots_ok ~= '16384' or facts.cluster_slots_pfail ~= '0' or facts.cluster_slots_fail ~= '0' or facts.cluster_size ~= '1' or (facts.cluster_known_nodes ~= '1' and facts.cluster_known_nodes ~= '2') then return {'unavailable',''} end
  local function epoch(v)
    return v and #v >= 1 and #v <= 20 and string.match(v,'^%d+$') and not (#v > 1 and string.sub(v,1,1) == '0') and (#v < 20 or v <= '18446744073709551615')
  end
  local current,own = facts.cluster_current_epoch,facts.cluster_my_epoch
  if not epoch(current) or not epoch(own) or #own > #current or (#own == #current and own > current) then return {'unavailable',''} end
  local id = redis.call('CLUSTER','MYID')
  if type(id) ~= 'string' or #id ~= 40 or not string.match(id,'^[0-9a-f]+$') or id == string.rep('0',40) then return {'unavailable',''} end
  -- The global slot counts do not prove this configured node owns them.
  -- Membership is bounded before requesting the at-most-two-node view.
  local nodes = redis.call('CLUSTER','NODES')
  if type(nodes) ~= 'string' or #nodes > 2048 then return {'unavailable',''} end
  local count,found = 0,false
  for line in string.gmatch(nodes,'[^\r\n]+') do
    count = count+1
    if count > 2 then return {'unavailable',''} end
    local words = {}
    for word in string.gmatch(line,'%S+') do
      if #words == 9 then return {'unavailable',''} end
      words[#words+1] = word
    end
    if words[1] == id then
      if found or #words ~= 9 or (words[3] ~= 'myself,master' and words[3] ~= 'master,myself') or words[4] ~= '-' or words[7] ~= own or words[8] ~= 'connected' or words[9] ~= '0-16383' then return {'unavailable',''} end
      found = true
    elseif #words ~= 8 or words[3] ~= 'master' or words[4] ~= '-' or words[8] ~= 'connected' then
      return {'unavailable',''}
    end
  end
  if not found or tostring(count) ~= facts.cluster_known_nodes then return {'unavailable',''} end
  return {boot,evictions,id,current,own}
end
return {boot,evictions}
