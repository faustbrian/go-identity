//go:build integration

package valkey

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"testing"
	"time"
)

// A replicated three-shard cluster acknowledges each write with WAIT 1 on its
// shard. A failover retires only that shard; the next full check rebuilds the
// map onto the promoted primary once the epochs moved forward.
func TestClusterReplicatedLiveValkey(t *testing.T) {
	skipUnderMutation(t)
	endpoint := os.Getenv("VALKEY_TLS_CLUSTER3R_ENDPOINT")
	if endpoint == "" {
		t.Skip("requires the valkey-tls-cluster3-replicas fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	owner, _ := topologyOwner(t, endpoint, "VALKEY_TLS_CLUSTER3R_CA_FILE", "VALKEY_TLS_CLUSTER3R_PASSWORD_FILE", TopologyClusterReplicated, "localhost")
	transport := owner.state.transport
	if err := owner.CheckTopology(ctx); err != nil {
		t.Fatal("a healthy replicated cluster was refused", err)
	}
	router := transport.router
	router.mu.Lock()
	frozen := router.frozen
	router.mu.Unlock()
	if frozen == nil || len(frozen.shards) != 3 {
		t.Fatal("the frozen map is not the three primaries")
	}
	whoami := "return {redis.call('CLUSTER','MYID'), redis.call('SET',KEYS[1],'routed','PX',10000).ok}"
	probes := map[int]string{}
	for i := 0; len(probes) < 3 && i < 1000; i++ {
		key := "irv2:{tenant-" + strconv.Itoa(i) + "}:probe"
		if shard := int(frozen.owner[clusterHashSlot(key)]); probes[shard] == "" {
			probes[shard] = key
		}
	}
	for shard, key := range probes {
		reply, err := transport.executeScript(ctx, whoami, []string{key}, nil)
		if err != nil || reply[0] != frozen.shards[shard].nodeID {
			t.Fatal("a replicated write was not acknowledged on its primary", shard, reply, err)
		}
	}

	// Promote node A's replica. The frozen map's shard order follows the
	// seed's CLUSTER NODES order, so find A's shard by its announced port.
	// Its old primary's role change retires that shard only; the other
	// shards keep their acknowledged writes.
	failed, others := -1, []int{}
	for i, shard := range frozen.shards {
		if "127.0.0.1:"+shard.port == os.Getenv("VALKEY_TLS_CLUSTER3R_A_ADDRESS") {
			failed = i
		} else {
			others = append(others, i)
		}
	}
	if failed < 0 || len(others) != 2 {
		t.Fatal("node A is not a shard of the frozen map")
	}
	config := transport.config
	config.endpoint, config.topology, config.clusterHosts = "rediss://localhost:"+os.Getenv("VALKEY_TLS_CLUSTER3R_RA_ADDRESS")[len("127.0.0.1:"):], TopologyClusterSingleShard, nil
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
	replicaOf := func() string {
		t.Helper()
		wire, _ := encodeNativeRequests([][]string{{"CLUSTER", "MYID"}})
		if writeNativeRequest(cell.secured, wire) != nil {
			t.Fatal("private cluster control request failed")
		}
		frame, err := readNativeFrame(cell.reader)
		if err != nil {
			t.Fatal("private cluster control reply unavailable")
		}
		id, _, err := nativeString(frame)
		if err != nil || !lowerHex(id, 40) {
			t.Fatal("private cluster node identity unavailable")
		}
		return id
	}
	promoted := replicaOf()
	wire, _ := encodeNativeRequests([][]string{{"CLUSTER", "FAILOVER"}})
	if writeNativeRequest(cell.secured, wire) != nil {
		t.Fatal("private cluster failover request failed")
	}
	if frame, err := readNativeFrame(cell.reader); err != nil || !bytes.Equal(frame, []byte("+OK\r\n")) {
		t.Fatal("the replica did not accept a manual failover", string(frame))
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := transport.executeScript(ctx, whoami, []string{probes[failed]}, nil); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the old primary kept admitting after the failover")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !router.shards[failed].lostContinuity() {
		t.Fatal("the failed-over shard was not retired")
	}
	for _, shard := range others {
		if reply, err := transport.executeScript(ctx, whoami, []string{probes[shard]}, nil); err != nil || reply[0] != frozen.shards[shard].nodeID || router.shards[shard].lostContinuity() {
			t.Fatal("an undisturbed replicated shard stopped serving", shard, reply, err)
		}
	}
	// The next full check, after the replica set settles, rebuilds onto the
	// promoted primary with forward epochs.
	for {
		transport.topologyProbe.mu.Lock()
		transport.topologyProbe.at = time.Time{}
		transport.topologyProbe.mu.Unlock()
		if err = owner.CheckTopology(ctx); err == nil || time.Now().After(deadline.Add(20*time.Second)) {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		t.Fatal("the failed-over cluster was not rebuilt at a full check", err)
	}
	if reply, err := transport.executeScript(ctx, whoami, []string{probes[failed]}, nil); err != nil || reply[0] != promoted {
		t.Fatal("the rebuilt map did not route the failed-over slots to the promoted primary", reply, err)
	}
}
