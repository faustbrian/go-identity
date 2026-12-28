package valkey

import (
	_ "embed"
	"errors"
	"strconv"
	"strings"
)

//go:embed native_profile.lua
var nativeProfileScript string

// This error accompanies an attributable acknowledgement when a subsequent
// read loses continuity. It denies admission without erasing committed truth.
var errNativeContinuity = errors.New("risk/valkey: native continuity unavailable")

// checkProfile reads on the already owned, bounded connection. The transport
// synchronization owner freezes the first eligible boot/eviction tuple; neither
// a reconnect nor a later successful read may replace it. No lock spans IO.
// This is not a proof against selective deletion, flush/fence reinstatement or
// loss between reads. Joint primary eligibility remains required for activation.
func (t *nativeTransport) checkProfile(cell *nativeConnection) error {
	t.mu.Lock()
	lost := t.continuityLost
	t.mu.Unlock()
	if lost {
		return errNativeContinuity
	}
	values, err := cell.eval(nativeProfileScript, nil, profileArgs(t.config))
	if err != nil {
		return t.loseContinuity()
	}
	facts, ok := parseProfile(t.config.topology, values)
	if !ok {
		return t.loseContinuity()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.continuityLost {
		return errNativeContinuity
	}
	if t.boot == "" {
		t.boot, t.evictions, t.replicationID = facts.boot, facts.evictions, facts.replicationID
		t.clusterNodeID, t.clusterCurrentEpoch, t.clusterConfigEpoch = facts.clusterNodeID, facts.currentEpoch, facts.configEpoch
	}
	if t.boot != facts.boot || t.evictions != facts.evictions || t.replicationID != facts.replicationID || t.clusterNodeID != facts.clusterNodeID || !t.currentEpochContinuous(facts.currentEpoch) || t.clusterConfigEpoch != facts.configEpoch {
		t.continuityLost = true
		return errNativeContinuity
	}
	return nil
}

// profileFacts is one structurally valid native profile reply.
type profileFacts struct {
	boot, replicationID, clusterNodeID, currentEpoch, configEpoch string
	evictions                                                     uint64
}

// profileArgs selects the profile script mode for a transport: a cluster
// shard also passes its frozen slot ownership and the frozen shard count.
func profileArgs(c nativeTransportConfig) []string {
	switch c.topology {
	case TopologyCluster, TopologyClusterReplicated:
		return []string{c.topology, c.shardSlots, strconv.Itoa(c.shardCount)}
	case TopologyReplicatedPrimary:
		return []string{TopologyReplicatedPrimary}
	case TopologyClusterSingleShard:
		return []string{TopologyClusterSingleShard}
	}
	return nil
}

// parseProfile validates a profile reply's structure for the topology: the
// boot ID, eviction count and, where selected, replication ID or cluster node
// ID and epochs. It is pure; the owner and the topology probe share it.
func parseProfile(topology string, values []string) (profileFacts, bool) {
	fields := 2
	switch topology {
	case TopologyReplicatedPrimary:
		fields = 3
	case TopologyClusterSingleShard, TopologyCluster:
		fields = 5
	case TopologyClusterReplicated:
		fields = 6
	}
	zero := strings.Repeat("0", 40)
	if len(values) != fields || !lowerHex(values[0], 40) || values[0] == zero {
		return profileFacts{}, false
	}
	facts := profileFacts{boot: values[0]}
	if fields == 3 || fields == 6 {
		facts.replicationID = values[2]
		if !lowerHex(facts.replicationID, 40) || facts.replicationID == zero {
			return profileFacts{}, false
		}
	}
	if fields >= 5 {
		facts.clusterNodeID, facts.currentEpoch, facts.configEpoch = values[fields-3], values[fields-2], values[fields-1]
		current, currentErr := strconv.ParseUint(facts.currentEpoch, 10, 64)
		own, ownErr := strconv.ParseUint(facts.configEpoch, 10, 64)
		if !lowerHex(facts.clusterNodeID, 40) || facts.clusterNodeID == zero || currentErr != nil || ownErr != nil || strconv.FormatUint(current, 10) != facts.currentEpoch || strconv.FormatUint(own, 10) != facts.configEpoch || current < own {
			return profileFacts{}, false
		}
	}
	evictions, err := strconv.ParseUint(values[1], 10, 64)
	if err != nil || strconv.FormatUint(evictions, 10) != values[1] {
		return profileFacts{}, false
	}
	facts.evictions = evictions
	return facts, true
}

// currentEpochContinuous reports whether the cluster's current epoch keeps
// this connection's continuity. A single-shard node binds it exactly. A routed
// shard binds only its own node, config epoch and frozen slots: the current
// epoch is cluster-global, so another shard's failover or migration raises it
// without touching this shard, and only a decrease breaks continuity.
func (t *nativeTransport) currentEpochContinuous(current string) bool {
	if !routedClusterTopology(t.config.topology) {
		return t.clusterCurrentEpoch == current
	}
	baseline, baselineErr := strconv.ParseUint(t.clusterCurrentEpoch, 10, 64)
	next, nextErr := strconv.ParseUint(current, 10, 64)
	return baselineErr == nil && nextErr == nil && next >= baseline
}

// An uncertain profile after baseline acquisition cannot be healed merely by
// old metadata reappearing: replica/configuration changes can have lost state.
// A new concrete recovery owner is required; this transport never rebinds.
func (t *nativeTransport) loseContinuity() error {
	t.mu.Lock()
	if t.boot != "" {
		t.continuityLost = true
	}
	t.mu.Unlock()
	return errNativeContinuity
}
