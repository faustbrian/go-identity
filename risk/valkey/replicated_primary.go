package valkey

import (
	"strconv"
	"time"
)

const (
	// TopologyStandalone selects the original replica-free primary profile.
	TopologyStandalone = "standalone"
	// TopologyReplicatedPrimary selects one configured primary with exactly one
	// online replica. Each atomic operation requires same-connection WAIT1 under
	// its original deadline. Failover, discovery and cluster routing are not
	// supported; neither acknowledgements nor this profile replace the primary
	// journal, current eligibility or original native confirmation.
	TopologyReplicatedPrimary = "replicated-primary"
)

// waitsForReplica reports a topology whose writes require WAIT 1 on the exact
// connection: the replicated primary and each replicated cluster shard.
func waitsForReplica(topology string) bool {
	return topology == TopologyReplicatedPrimary || topology == TopologyClusterReplicated
}

// Valkey WAIT acknowledges writes preceding it on this exact connection. Its
// timeout of zero means unbounded, so a sub-millisecond remainder must deny.
// https://valkey.io/commands/wait/ explicitly does not guarantee safe failover.
func (cell *nativeConnection) awaitReplica(deadline time.Time) bool {
	millis := time.Until(deadline).Milliseconds()
	if millis < 1 || millis > 10000 {
		return false
	}
	wire, err := encodeNativeRequests([][]string{{"WAIT", "1", strconv.FormatInt(millis, 10)}})
	if err != nil || writeNativeRequest(cell.secured, wire) != nil {
		return false
	}
	frame, err := readNativeFrame(cell.reader)
	if err != nil {
		return false
	}
	kind, replicas, rest, err := nativeHeader(frame)
	return err == nil && kind == ':' && replicas == 1 && len(rest) == 0
}
