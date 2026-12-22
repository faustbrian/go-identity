package valkey

import (
	"bytes"
	"fmt"
)

// TopologyClusterSingleShard selects one fixed cluster primary owning all 16,384
// healthy hash slots, with no replicas and at most one empty peer. It retains
// original node identity and cluster epochs. It is not a seed, routing client,
// replica failover or multi-shard profile; redirects and ambiguity deny without
// following or retry. Primary journal and native confirmation remain required.
const TopologyClusterSingleShard = "cluster-single-shard"

// errNativeClusterRouting marks a positive cluster routing reply. It wraps the
// redacted unknown outcome and never carries the reply's node or slot.
var errNativeClusterRouting = fmt.Errorf("%w", ErrOutcomeUnknown)

// nativeClusterRouting reports MOVED, ASK, TRYAGAIN and CLUSTERDOWN error
// frames before redaction. Other errors and transport loss are not evidence.
func nativeClusterRouting(frame []byte) bool {
	for _, prefix := range []string{"-MOVED ", "-ASK ", "-TRYAGAIN ", "-CLUSTERDOWN "} {
		if bytes.HasPrefix(frame, []byte(prefix)) {
			return true
		}
	}
	return false
}
