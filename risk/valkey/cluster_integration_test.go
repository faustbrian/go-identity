//go:build integration

package valkey

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

// A three-primary cluster routes every decision to the primary owning its one
// slot, refuses cross-slot plans before IO, retires only the shard a slot
// migration disturbs, and rebuilds the map only at the next full check.
func TestClusterRoutingLiveValkey(t *testing.T) {
	skipUnderMutation(t)
	endpoint := os.Getenv("VALKEY_TLS_CLUSTER3_ENDPOINT")
	if endpoint == "" {
		t.Skip("requires the valkey-tls-cluster3 fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	owner, _ := topologyOwner(t, endpoint, "VALKEY_TLS_CLUSTER3_CA_FILE", "VALKEY_TLS_CLUSTER3_PASSWORD_FILE", TopologyCluster, "localhost")
	transport := owner.state.transport
	whoami := "return {redis.call('CLUSTER','MYID'), redis.call('SET',KEYS[1],'routed','PX',10000).ok}"
	if _, err := transport.executeScript(ctx, whoami, []string{"irv2:{a}:probe"}, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatal("a decision routed before the slot map was established", err)
	}
	// A shard announcing a host outside ClusterHosts never receives the
	// credential: the map is refused before any shard connection.
	foreign, _ := topologyOwner(t, endpoint, "VALKEY_TLS_CLUSTER3_CA_FILE", "VALKEY_TLS_CLUSTER3_PASSWORD_FILE", TopologyCluster, "other.test")
	if err := foreign.CheckTopology(ctx); !errors.Is(err, ErrUnavailable) || foreign.state.transport.router.frozen != nil {
		t.Fatal("a cluster announcing unlisted hosts was admitted", err)
	}
	if err := owner.CheckTopology(ctx); err != nil {
		t.Fatal("a healthy three-primary cluster was refused", err)
	}
	router := transport.router
	router.mu.Lock()
	frozen := router.frozen
	router.mu.Unlock()
	if frozen == nil || len(frozen.shards) != 3 {
		t.Fatal("the frozen map is not the three primaries")
	}
	// One key per shard: each decision runs on the primary owning its slot.
	probes := map[int]string{}
	for i := 0; len(probes) < 3 && i < 1000; i++ {
		key := "irv2:{tenant-" + strconv.Itoa(i) + "}:probe"
		shard := int(frozen.owner[clusterHashSlot(key)])
		if _, ok := probes[shard]; !ok {
			probes[shard] = key
		}
	}
	for shard, key := range probes {
		reply, err := transport.executeScript(ctx, whoami, []string{key}, nil)
		if err != nil || len(reply) != 2 || reply[0] != frozen.shards[shard].nodeID || reply[1] != "OK" {
			t.Fatal("a decision did not run on the primary owning its slot", shard, reply, err)
		}
	}
	if _, err := transport.executeScript(ctx, whoami, []string{probes[0], probes[1]}, nil); !errors.Is(err, risk.ErrInvalidCounterCommand) {
		t.Fatal("a cross-slot plan was not refused before IO", err)
	}

	// Migrating a slot from shard 0 to shard 1 disturbs both: each node's own
	// view now carries the migrating or importing slot, so both retire and
	// the map turns stale. Shard 2 is untouched and keeps serving.
	open := func(address string) *nativeConnection {
		t.Helper()
		config := transport.config
		config.endpoint, config.topology, config.clusterHosts = "rediss://localhost:"+address, TopologyClusterSingleShard, nil
		management, err := newNativeTransport(config)
		if err != nil {
			t.Fatal("invalid private cluster fixture transport", err)
		}
		t.Cleanup(func() { _ = management.close(context.Background()) })
		cell, err := management.open(ctx)
		if err != nil {
			t.Fatal("cluster fixture management connection unavailable", err)
		}
		t.Cleanup(cell.close)
		return cell
	}
	command := func(cell *nativeConnection, fields ...string) {
		t.Helper()
		wire, err := encodeNativeRequests([][]string{fields})
		if err != nil || writeNativeRequest(cell.secured, wire) != nil {
			t.Fatal("private cluster control request failed")
		}
		frame, err := readNativeFrame(cell.reader)
		if err != nil || !bytes.Equal(frame, []byte("+OK\r\n")) {
			t.Fatal("private cluster control was not acknowledged", string(frame))
		}
	}
	source := open(frozen.shards[0].port)
	target := open(frozen.shards[1].port)
	slot := strconv.Itoa(clusterHashSlot(probes[0]))
	command(target, "CLUSTER", "SETSLOT", slot, "IMPORTING", frozen.shards[0].nodeID)
	command(source, "CLUSTER", "SETSLOT", slot, "MIGRATING", frozen.shards[1].nodeID)
	if _, err := transport.executeScript(ctx, whoami, []string{probes[0]}, nil); err == nil {
		t.Fatal("a migrating slot granted a decision")
	}
	var stale bool
	if _, err := transport.executeScript(ctx, whoami, []string{probes[1]}, nil); err == nil {
		t.Fatal("an importing slot's shard granted a decision")
	}
	if reply, err := transport.executeScript(ctx, whoami, []string{probes[2]}, nil); err != nil || reply[0] != frozen.shards[2].nodeID {
		t.Fatal("the undisturbed shard stopped serving", reply, err)
	}
	router.mu.Lock()
	stale = router.stale
	router.mu.Unlock()
	if !stale || !router.shards[0].lostContinuity() || !router.shards[1].lostContinuity() || router.shards[2].lostContinuity() {
		t.Fatal("the migration did not retire exactly the two disturbed shards")
	}
	command(source, "CLUSTER", "SETSLOT", slot, "STABLE")
	command(target, "CLUSTER", "SETSLOT", slot, "STABLE")
	if _, err := transport.executeScript(ctx, whoami, []string{probes[0]}, nil); err == nil {
		t.Fatal("restored metadata healed a retired shard inside an operation")
	}
	// Only a full check after the probe interval rebuilds the map.
	transport.topologyProbe.mu.Lock()
	transport.topologyProbe.at = time.Time{}
	transport.topologyProbe.mu.Unlock()
	if err := owner.CheckTopology(ctx); err != nil {
		t.Fatal("a re-verified cluster was not rebuilt at the full check", err)
	}
	for _, shard := range []int{0, 1, 2} {
		if reply, err := transport.executeScript(ctx, whoami, []string{probes[shard]}, nil); err != nil || reply[0] != frozen.shards[shard].nodeID {
			t.Fatal("the rebuilt map did not serve every shard", shard, reply, err)
		}
	}

	// A migration no decision observes is caught by readiness alone: the full
	// check refuses while the slot moves, stales the map, and rebuilds once
	// the cluster is stable again.
	reset := func() {
		transport.topologyProbe.mu.Lock()
		transport.topologyProbe.at = time.Time{}
		transport.topologyProbe.mu.Unlock()
	}
	command(target, "CLUSTER", "SETSLOT", slot, "IMPORTING", frozen.shards[0].nodeID)
	command(source, "CLUSTER", "SETSLOT", slot, "MIGRATING", frozen.shards[1].nodeID)
	reset()
	if err := owner.CheckTopology(ctx); err == nil {
		t.Fatal("readiness admitted a migrating slot")
	}
	router.mu.Lock()
	stale = router.stale
	router.mu.Unlock()
	if !stale {
		t.Fatal("a readiness profile refusal did not stale the map")
	}
	command(source, "CLUSTER", "SETSLOT", slot, "STABLE")
	command(target, "CLUSTER", "SETSLOT", slot, "STABLE")
	reset()
	if err := owner.CheckTopology(ctx); err != nil {
		t.Fatal("readiness did not rebuild the map after the migration settled", err)
	}
	if reply, err := transport.executeScript(ctx, whoami, []string{probes[0]}, nil); err != nil || reply[0] != frozen.shards[0].nodeID {
		t.Fatal("the readiness-rebuilt map did not serve", reply, err)
	}
}
