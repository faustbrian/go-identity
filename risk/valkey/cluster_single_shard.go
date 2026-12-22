package valkey

// TopologyClusterSingleShard selects one fixed cluster primary owning all 16,384
// healthy hash slots, with no replicas and at most one empty peer. It retains
// original node identity and cluster epochs. It is not a seed, routing client,
// replica failover or multi-shard profile; redirects and ambiguity deny without
// following or retry. Primary journal and native confirmation remain required.
const TopologyClusterSingleShard = "cluster-single-shard"
