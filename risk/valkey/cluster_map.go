package valkey

import (
	"slices"
	"strconv"
	"strings"
)

// TopologyCluster selects a multi-shard cluster of primaries without replicas.
// Each decision runs as one EVAL on the primary that owns the decision's one
// hash slot, under a slot map frozen at the last full topology check. It is
// not a seed-following or redirecting client: MOVED, ASK, TRYAGAIN and
// CLUSTERDOWN deny as unknown and retire that shard; only the next full
// CheckTopology may build a new map.
const TopologyCluster = "cluster"

// TopologyClusterReplicated is TopologyCluster with exactly one online replica
// per primary. Each shard keeps the replicated-primary contract on its own
// connections: the replica's lineage, offset and lag are profiled, a write
// waits for WAIT 1 on the exact connection, and a role or lineage change
// retires only that shard.
const TopologyClusterReplicated = "cluster-replicated"

// routedClusterTopology reports a topology whose transport routes by slot.
func routedClusterTopology(topology string) bool {
	return topology == TopologyCluster || topology == TopologyClusterReplicated
}

// clusterMaximumShards bounds the frozen slot map and its owner connections.
const clusterMaximumShards = 64

// clusterSlotRange is an inclusive span of hash slots.
type clusterSlotRange struct{ first, last int }

// clusterShard is one primary of a frozen slot map: its node identity, its
// announced DNS hostname and client port, its config epoch and the exact
// slot ranges it owns.
type clusterShard struct {
	nodeID, host, port, configEpoch string
	ranges                          []clusterSlotRange
}

// clusterMap is a complete slot map: every slot owned by exactly one shard.
type clusterMap struct {
	shards []clusterShard
	// replicaHosts are the replicas' announced hostnames, which a failover
	// can promote to shard hosts.
	replicaHosts []string
	owner        [clusterSlotCount]uint8
	currentEpoch uint64
}

// slotsText is the shard's exact ownership in CLUSTER NODES order, the form
// the native profile compares against the node's own view.
func (s clusterShard) slotsText() string {
	parts := make([]string, len(s.ranges))
	for i, r := range s.ranges {
		if r.first == r.last {
			parts[i] = strconv.Itoa(r.first)
		} else {
			parts[i] = strconv.Itoa(r.first) + "-" + strconv.Itoa(r.last)
		}
	}
	return strings.Join(parts, " ")
}

// parseClusterMap reads a bounded CLUSTER NODES reply into a complete slot
// map of primaries. It refuses replicas, failing, handshaking or address-less
// nodes, migrating or importing slots, IP-only or non-canonical hostnames,
// overlapping or missing slots and more than clusterMaximumShards shards.
// With replicas, every primary must have exactly one connected replica, which
// owns no slots; without them any replica refuses the map.
func parseClusterMap(nodes string, currentEpoch uint64, replicas bool) (clusterMap, bool) {
	var m clusterMap
	if len(nodes) == 0 || len(nodes) > 65536 {
		return m, false
	}
	var covered [clusterSlotCount]bool
	seen := map[string]bool{}
	followers := map[string]int{}
	for line := range strings.SplitSeq(strings.TrimRight(nodes, "\n"), "\n") {
		words := strings.Fields(line)
		if len(words) < 8 || len(seen) == 2*clusterMaximumShards {
			return clusterMap{}, false
		}
		id, address, flags, master, epoch, link := words[0], words[1], words[2], words[3], words[6], words[7]
		if !lowerHex(id, 40) || id == strings.Repeat("0", 40) || seen[id] || link != "connected" {
			return clusterMap{}, false
		}
		seen[id] = true
		role := ""
		for flag := range strings.SplitSeq(flags, ",") {
			switch flag {
			case "myself":
			case "master", "slave":
				if role != "" {
					return clusterMap{}, false
				}
				role = flag
			default:
				return clusterMap{}, false
			}
		}
		if role == "slave" {
			// A replica follows one primary, owns no slots and is never a shard.
			if !replicas || len(words) != 8 || !lowerHex(master, 40) || master == id {
				return clusterMap{}, false
			}
			host, _, ok := clusterAnnouncedEndpoint(address)
			if !ok {
				return clusterMap{}, false
			}
			m.replicaHosts = append(m.replicaHosts, host)
			followers[master]++
			continue
		}
		if role != "master" || master != "-" || len(words) < 9 || len(m.shards) == clusterMaximumShards {
			return clusterMap{}, false
		}
		host, port, ok := clusterAnnouncedEndpoint(address)
		own, err := strconv.ParseUint(epoch, 10, 64)
		if !ok || err != nil || strconv.FormatUint(own, 10) != epoch || own > currentEpoch {
			return clusterMap{}, false
		}
		shard := clusterShard{nodeID: id, host: host, port: port, configEpoch: epoch}
		for _, span := range words[8:] {
			r, ok := parseClusterSlotRange(span)
			if !ok {
				return clusterMap{}, false
			}
			for slot := r.first; slot <= r.last; slot++ {
				if covered[slot] {
					return clusterMap{}, false
				}
				covered[slot] = true
				m.owner[slot] = uint8(len(m.shards))
			}
			shard.ranges = append(shard.ranges, r)
		}
		m.shards = append(m.shards, shard)
	}
	for _, ok := range covered {
		if !ok {
			return clusterMap{}, false
		}
	}
	for _, shard := range m.shards {
		if replicas && followers[shard.nodeID] != 1 {
			return clusterMap{}, false
		}
		delete(followers, shard.nodeID)
	}
	if len(followers) != 0 {
		// A replica of a node that is not a primary of this map.
		return clusterMap{}, false
	}
	m.currentEpoch = currentEpoch
	return m, len(m.shards) > 0
}

// hostsListed reports whether every shard and every replica announces one of
// the configured hosts. The credential reaches only configured hosts, never a
// hostname a cluster member merely announces. Replica hosts must be listed
// too, so a failover can rebuild onto the promoted replica; an unlisted one
// refuses the map now rather than at the first failover.
func (m clusterMap) hostsListed(configured []string) bool {
	for _, shard := range m.shards {
		if !slices.Contains(configured, shard.host) {
			return false
		}
	}
	for _, host := range m.replicaHosts {
		if !slices.Contains(configured, host) {
			return false
		}
	}
	return true
}

// clusterAnnouncedEndpoint reads "ip:port@bus,hostname" and returns the
// announced canonical DNS hostname and client port. A node without a
// hostname cannot be verified against the configured TLS trust.
func clusterAnnouncedEndpoint(address string) (string, string, bool) {
	endpoint, auxiliary, ok := strings.Cut(address, ",")
	// The hostname is the first auxiliary field; later key=value fields,
	// such as shard-id, are not part of it.
	hostname, _, _ := strings.Cut(auxiliary, ",")
	if !ok || !nativeHostname(hostname) {
		return "", "", false
	}
	client, _, ok := strings.Cut(endpoint, "@")
	if !ok {
		return "", "", false
	}
	colon := strings.LastIndexByte(client, ':')
	if colon < 0 {
		return "", "", false
	}
	port := client[colon+1:]
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 || strconv.FormatUint(number, 10) != port {
		return "", "", false
	}
	return hostname, port, true
}

// parseClusterSlotRange reads "n" or "a-b". Migrating or importing entries
// ("[slot->-node]") are not ranges and refuse the map.
func parseClusterSlotRange(span string) (clusterSlotRange, bool) {
	first, last, isRange := strings.Cut(span, "-")
	if !isRange {
		last = first
	}
	a, aErr := strconv.Atoi(first)
	b, bErr := strconv.Atoi(last)
	if aErr != nil || bErr != nil || strconv.Itoa(a) != first || strconv.Itoa(b) != last || a < 0 || b >= clusterSlotCount || a > b {
		return clusterSlotRange{}, false
	}
	return clusterSlotRange{first: a, last: b}, true
}

// forwardOf reports whether next may replace m at a full topology check: the
// cluster epoch never moves backwards, and a shard that keeps its node
// identity never lowers its own config epoch.
func (m clusterMap) forwardOf(next clusterMap) bool {
	if next.currentEpoch < m.currentEpoch {
		return false
	}
	for _, previous := range m.shards {
		for _, shard := range next.shards {
			if shard.nodeID != previous.nodeID {
				continue
			}
			old, _ := strconv.ParseUint(previous.configEpoch, 10, 64)
			now, _ := strconv.ParseUint(shard.configEpoch, 10, 64)
			if now < old {
				return false
			}
		}
	}
	return true
}
