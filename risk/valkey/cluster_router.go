package valkey

import (
	"context"
	_ "embed"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/faustbrian/go-identity/risk"
)

//go:embed cluster_map.lua
var clusterMapScript string

// clusterRouter owns the frozen slot map of a TopologyCluster transport and
// one shard transport per primary. The configured endpoint serves only as the
// seed the map is read from; it never runs a decision. Decisions route by
// their one hash slot to the owning shard. A redirect, lost continuity or a
// failed profile retires that shard and marks the map stale, and only the
// next full CheckTopology may replace it, after re-reading complete slot
// coverage, verified hostnames and forward-consistent epochs.
type clusterRouter struct {
	seed   *nativeTransport
	mu     sync.Mutex
	frozen *clusterMap
	shards []*nativeTransport
	stale  bool
	// closed is set once by close; a rebuild finishing afterwards discards
	// its replacement shards instead of installing them.
	closed bool
}

// errClusterMapUnavailable denies routing before the first full topology
// check has frozen a map.
var errClusterMapUnavailable = fmt.Errorf("risk/valkey: cluster slot map not established: %w", ErrUnavailable)

// run routes one script to the shard owning its keys' one slot. A plan whose
// keys span slots fails before IO: no cluster decision spans slots.
func (r *clusterRouter) run(ctx context.Context, script string, keys, args []string, readOnly bool) ([]string, error) {
	if ctx == nil {
		return nil, risk.ErrInvalidContext
	}
	slot, ok := clusterKeysSlot(keys)
	if !ok {
		return nil, risk.ErrInvalidCounterCommand
	}
	r.seed.mu.Lock()
	closed := r.seed.closed
	r.seed.mu.Unlock()
	if closed {
		return nil, ErrUnavailable
	}
	r.mu.Lock()
	if r.frozen == nil {
		r.mu.Unlock()
		return nil, errClusterMapUnavailable
	}
	shard := r.shards[r.frozen.owner[slot]]
	r.mu.Unlock()
	reply, err := shard.runScript(ctx, script, keys, args, readOnly)
	if shard.lostContinuity() {
		r.mu.Lock()
		// Only a shard of the current map can stale it; a shard a concurrent
		// rebuild already replaced says nothing about the new map.
		if slices.Contains(r.shards, shard) {
			r.stale = true
		}
		r.mu.Unlock()
	}
	return reply, err
}

// lostContinuity reports a retired transport.
func (t *nativeTransport) lostContinuity() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.continuityLost
}

// check is the cluster form of CheckTopology. A healthy frozen map is only
// re-profiled shard by shard. A missing or stale map, or one whose shard no
// longer matches its profile, is rebuilt from the seed and replaces the old
// one only when every new shard passes its profile and the epochs moved
// forward. A shard profile refusal therefore stales the map even when no
// decision traffic has observed the change.
func (r *clusterRouter) check(ctx context.Context) error {
	r.mu.Lock()
	frozen, shards, stale := r.frozen, r.shards, r.stale
	r.mu.Unlock()
	if frozen != nil && !stale {
		healthy := true
		for _, shard := range shards {
			if err := shard.probeTopology(ctx); err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					return ctxErr
				}
				healthy = false
				break
			}
		}
		if healthy {
			return nil
		}
		r.mu.Lock()
		if r.frozen == frozen {
			r.stale = true
		}
		r.mu.Unlock()
	}
	next, err := r.read(ctx)
	if err != nil {
		return err
	}
	if frozen != nil && !frozen.forwardOf(next) {
		return fmt.Errorf("risk/valkey: cluster epochs moved backwards: %w", ErrUnavailable)
	}
	replacement := make([]*nativeTransport, 0, len(next.shards))
	// A close consumes ownership even when ctx can no longer wait for it.
	discard := func() {
		for _, shard := range replacement {
			_ = shard.close(ctx)
		}
	}
	for _, s := range next.shards {
		//glippy:ignore callee-drops-context -- a shard transport owns its own lifetime, like the seed's; its close cancels it.
		shard, err := newClusterShardTransport(r.seed.config, s, len(next.shards))
		if err != nil {
			discard()
			return ErrUnavailable
		}
		// A shard dials the way its seed does, so the whole cluster shares
		// one connection path.
		shard.dial = r.seed.dial
		replacement = append(replacement, shard)
		if err := shard.probeTopology(ctx); err != nil {
			discard()
			return err
		}
	}
	if !r.install(ctx, frozen, next, replacement) {
		discard()
		return ErrUnavailable
	}
	return nil
}

// install swaps in a rebuilt map and its shards unless the router closed or a
// concurrent check already replaced the map this rebuild started from. The
// replaced shards are closed; on refusal the caller discards replacement.
func (r *clusterRouter) install(ctx context.Context, frozen *clusterMap, next clusterMap, replacement []*nativeTransport) bool {
	r.mu.Lock()
	if r.closed || r.frozen != frozen {
		r.mu.Unlock()
		return false
	}
	old := r.shards
	r.frozen, r.shards, r.stale = &next, replacement, false
	r.mu.Unlock()
	for _, shard := range old {
		_ = shard.close(ctx)
	}
	return true
}

// read pages the seed's primaries out of one CLUSTER NODES snapshot and
// parses them into a complete map. Pages from different snapshots refuse.
func (r *clusterRouter) read(ctx context.Context) (clusterMap, error) {
	t := r.seed
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return clusterMap{}, risk.ErrInvalidVelocityRecovery
	}
	t.active++
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		t.active--
		if t.active == 0 && t.cleanupComplete {
			close(t.drained)
		}
		t.mu.Unlock()
	}()
	bounded, cancel := context.WithTimeout(ctx, t.config.timeout)
	defer cancel()
	stopLifetime := context.AfterFunc(t.lifetime, cancel)
	defer stopLifetime()
	cell, err := t.open(bounded)
	if err != nil {
		return clusterMap{}, ErrUnavailable
	}
	defer cell.close()
	done := make(chan struct{})
	stop := context.AfterFunc(bounded, func() { _ = cell.raw.Close(); close(done) })
	defer stopCallback(stop, done)
	var digest, current string
	var lines []string
	for index, count := 1, 1; index <= count; index++ {
		var node []string
		var slots strings.Builder
		for page, parts, read := 0, 1, 0; read < parts; page++ {
			values, err := cell.eval(clusterMapScript, nil, []string{strconv.Itoa(index), strconv.Itoa(page)})
			interleave(func(h *interleavings) func() { return h.mapPage })
			if err != nil || bounded.Err() != nil || len(values) < 11 {
				return clusterMap{}, ErrUnavailable
			}
			n, err := strconv.Atoi(values[2])
			if err != nil || n < 1 || n > 2*clusterMaximumShards || strconv.Itoa(n) != values[2] {
				return clusterMap{}, ErrUnavailable
			}
			total, err := strconv.Atoi(values[9])
			if err != nil || total < 1 || total > 32 || strconv.Itoa(total) != values[9] {
				return clusterMap{}, ErrUnavailable
			}
			switch {
			case index == 1 && page == 0:
				digest, current, count = values[0], values[1], n
			case values[0] != digest || values[1] != current || n != count:
				return clusterMap{}, ErrUnavailable
			}
			if page == 0 {
				node, parts = values[3:9], total
			} else if !slices.Equal(node, values[3:9]) || total != parts {
				return clusterMap{}, ErrUnavailable
			}
			for _, part := range values[10:] {
				slots.WriteString(part)
				read++
			}
			if read > parts {
				return clusterMap{}, ErrUnavailable
			}
		}
		lines = append(lines, strings.Join([]string{node[0], node[1], node[2], node[3], "0", "0", node[4], node[5], slots.String()}, " "))
	}
	epoch, err := strconv.ParseUint(current, 10, 64)
	if err != nil || strconv.FormatUint(epoch, 10) != current {
		return clusterMap{}, ErrUnavailable
	}
	m, ok := parseClusterMap(strings.Join(lines, "\n")+"\n", epoch, r.seed.config.topology == TopologyClusterReplicated)
	ok = ok && m.hostsListed(t.config.clusterHosts)
	if !ok {
		return clusterMap{}, fmt.Errorf("risk/valkey: cluster does not match the %s profile: %w", r.seed.config.topology, ErrUnavailable)
	}
	return m, nil
}

// newClusterShardTransport owns one frozen primary: its announced hostname
// verified as the TLS server name, the seed's credential, timeout and pool
// size, and the shard's exact slot ownership for every profile check.
func newClusterShardTransport(seed nativeTransportConfig, s clusterShard, count int) (*nativeTransport, error) {
	tls := seed.tls.Clone()
	tls.ServerName = s.host
	return newNativeTransport(nativeTransportConfig{endpoint: "rediss://" + s.host + ":" + s.port, tls: tls, credential: seed.credential, timeout: seed.timeout, poolSize: seed.poolSize, topology: seed.topology, shardSlots: s.slotsText(), shardCount: count})
}

// close closes every shard transport. The seed closes separately.
func (r *clusterRouter) close(ctx context.Context) error {
	r.mu.Lock()
	shards := r.shards
	r.shards, r.frozen, r.closed = nil, nil, true
	r.mu.Unlock()
	var first error
	for _, shard := range shards {
		if err := shard.close(ctx); err != nil && first == nil {
			first = err
		}
	}
	return first
}
