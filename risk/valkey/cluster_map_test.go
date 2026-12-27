package valkey

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

func clusterThreeShardNodes() string {
	a, b, c := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	return a + " 127.0.0.1:7001@17001,valkey-a.test myself,master - 0 0 1 connected 0-5460\n" +
		b + " 127.0.0.1:7002@17002,valkey-b.test master - 0 0 2 connected 5461-10922\n" +
		c + " 127.0.0.1:7003@17003,valkey-c.test master - 0 0 3 connected 10923-16383\n"
}

func TestParseClusterMapBuildsCompleteOwnership(t *testing.T) {
	m, ok := parseClusterMap(clusterThreeShardNodes(), 3)
	if !ok || len(m.shards) != 3 || m.currentEpoch != 3 {
		t.Fatal("a complete three-primary map was refused", ok)
	}
	for slot, want := range map[int]int{0: 0, 5460: 0, 5461: 1, 10922: 1, 10923: 2, 16383: 2} {
		if int(m.owner[slot]) != want {
			t.Fatal("slot routed to the wrong shard", slot, m.owner[slot])
		}
	}
	if s := m.shards[1]; s.host != "valkey-b.test" || s.port != "7002" || s.configEpoch != "2" || s.slotsText() != "5461-10922" {
		t.Fatal("shard endpoint or ownership misread", s)
	}
	split := strings.Replace(clusterThreeShardNodes(), "connected 0-5460", "connected 0-100 101 102-5460", 1)
	if m, ok := parseClusterMap(split, 3); !ok || m.shards[0].slotsText() != "0-100 101 102-5460" {
		t.Fatal("split ownership was refused or reordered")
	}
}

func TestParseClusterMapRefusesUnsafeMaps(t *testing.T) {
	base := clusterThreeShardNodes()
	b := strings.Repeat("b", 40)
	for name, nodes := range map[string]string{
		"missing slots":  strings.Replace(base, "10923-16383", "10923-16382", 1),
		"overlap":        strings.Replace(base, "5461-10922", "5460-10922", 1),
		"replica":        base + strings.Repeat("d", 40) + " 127.0.0.1:7004@17004,valkey-d.test slave " + b + " 0 0 2 connected\n",
		"failing":        strings.Replace(base, "master - 0 0 2", "master,fail - 0 0 2", 1),
		"pfail":          strings.Replace(base, "master - 0 0 2", "master,fail? - 0 0 2", 1),
		"handshake":      strings.Replace(base, "master - 0 0 2", "master,handshake - 0 0 2", 1),
		"disconnected":   strings.Replace(base, "0 0 2 connected", "0 0 2 disconnected", 1),
		"migrating":      strings.Replace(base, "5461-10922", "5461-10922 [5462->-"+strings.Repeat("c", 40)+"]", 1),
		"ip only":        strings.Replace(base, "@17002,valkey-b.test", "@17002", 1),
		"ip hostname":    strings.Replace(base, ",valkey-b.test", ",127.0.0.2", 1),
		"duplicate node": base + strings.Replace(strings.Split(base, "\n")[1], "5461-10922", "", 1) + "\n",
		"future epoch":   strings.Replace(base, "0 0 3 connected", "0 0 4 connected", 1),
		"bad slot":       strings.Replace(base, "10923-16383", "10923-16384", 1),
		"empty":          "",
		"leading zero":   strings.Replace(base, "0-5460", "00-5460", 1),
		"reversed range": strings.Replace(base, "0-5460", "5460-0", 1),
		"zero node id":   strings.Replace(base, strings.Repeat("a", 40), strings.Repeat("0", 40), 1),
		"short line":     base + "x y z\n",
		"zero port":      strings.Replace(base, "127.0.0.1:7002@", "127.0.0.1:0@", 1),
	} {
		if _, ok := parseClusterMap(nodes, 3); ok {
			t.Fatal("an unsafe cluster map was admitted", name)
		}
	}
}

func TestClusterMapRebuildMustMoveForward(t *testing.T) {
	old, ok := parseClusterMap(clusterThreeShardNodes(), 3)
	if !ok {
		t.Fatal("baseline map refused")
	}
	moved := strings.Replace(clusterThreeShardNodes(), "0 0 2 connected 5461-10922", "0 0 4 connected 5461-10922", 1)
	next, ok := parseClusterMap(moved, 4)
	if !ok || !old.forwardOf(next) {
		t.Fatal("a forward-consistent rebuild was refused")
	}
	if back, ok := parseClusterMap(clusterThreeShardNodes(), 3); !ok || next.forwardOf(back) {
		t.Fatal("a rebuild moved a node's config epoch backwards")
	}
	older := strings.Replace(clusterThreeShardNodes(), "0 0 3 connected", "0 0 2 connected", 1)
	if back, ok := parseClusterMap(older, 2); !ok || old.forwardOf(back) {
		t.Fatal("a rebuild moved the cluster epoch backwards")
	}
}

func clusterThreeShardInfo() string {
	return "cluster_state:ok\r\ncluster_slots_assigned:16384\r\ncluster_slots_ok:16384\r\ncluster_slots_pfail:0\r\ncluster_slots_fail:0\r\ncluster_known_nodes:3\r\ncluster_size:3\r\ncluster_current_epoch:3\r\ncluster_my_epoch:1\r\n"
}

func TestClusterShardProfileRequiresFrozenOwnership(t *testing.T) {
	a := strings.Repeat("a", 40)
	run := func(info, nodes string, args []string) []string {
		t.Helper()
		db := newScriptDB()
		db.info = strings.Replace(replicatedPrimaryInfo(), "connected_slaves:1", "connected_slaves:0", 1)
		db.clusterInfo, db.clusterID, db.clusterNodes = info, a, nodes
		reply := runRecoveryScript(t, db, nativeProfileScript, nil, args)
		if db.writes != 0 {
			t.Fatal("the shard profile mutated state")
		}
		return reply
	}
	healthy := run(clusterThreeShardInfo(), clusterThreeShardNodes(), []string{TopologyCluster, "0-5460", "3"})
	if len(healthy) != 5 || healthy[2] != a || healthy[3] != "3" || healthy[4] != "1" {
		t.Fatal("a healthy frozen shard was refused or lost its node identity", healthy)
	}
	base, info := clusterThreeShardNodes(), clusterThreeShardInfo()
	for name, tc := range map[string]struct {
		info, nodes string
		args        []string
	}{
		"other ownership":   {info, base, []string{TopologyCluster, "0-5461", "3"}},
		"slot moved":        {info, strings.Replace(base, "0-5460\n", "0-5459\n", 1), []string{TopologyCluster, "0-5460", "3"}},
		"shard count":       {info, base, []string{TopologyCluster, "0-5460", "4"}},
		"cluster resized":   {strings.Replace(info, "size:3", "size:4", 1), base, []string{TopologyCluster, "0-5460", "3"}},
		"replica joined":    {strings.Replace(info, "known_nodes:3", "known_nodes:4", 1), base, []string{TopologyCluster, "0-5460", "3"}},
		"peer migrating":    {info, strings.Replace(base, "5461-10922", "5461-10922 [5462->-"+strings.Repeat("c", 40)+"]", 1), []string{TopologyCluster, "0-5460", "3"}},
		"peer failing":      {info, strings.Replace(base, "master - 0 0 2", "master,fail - 0 0 2", 1), []string{TopologyCluster, "0-5460", "3"}},
		"slots not ok":      {strings.Replace(info, "slots_ok:16384", "slots_ok:16383", 1), base, []string{TopologyCluster, "0-5460", "3"}},
		"missing count":     {info, base, []string{TopologyCluster, "0-5460"}},
		"zero count":        {info, base, []string{TopologyCluster, "0-5460", "0"}},
		"too many shards":   {info, base, []string{TopologyCluster, "0-5460", "65"}},
		"malformed slots":   {info, base, []string{TopologyCluster, "0-5460;x", "3"}},
		"single-shard mode": {info, base, []string{TopologyClusterSingleShard}},
	} {
		if reply := run(tc.info, tc.nodes, tc.args); reply[0] != "unavailable" {
			t.Fatal("an unsafe shard profile was admitted", name)
		}
	}
}

func TestClusterSeedRequiresHostAllowlist(t *testing.T) {
	client, _ := nativeTLSFixture(t)
	base := nativeTransportConfig{endpoint: "rediss://valkey.test:6379", tls: client, credential: nativeCredential{username: "default", password: "secret"}, timeout: time.Second, poolSize: 1, topology: TopologyCluster}
	if _, err := newNativeTransport(base); !errors.Is(err, risk.ErrInvalidPolicy) {
		t.Fatal("a cluster seed without ClusterHosts was admitted", err)
	}
	for name, hosts := range map[string][]string{"ip": {"127.0.0.1"}, "empty": {""}, "too many": make([]string, 65)} {
		c := base
		c.clusterHosts = hosts
		if _, err := newNativeTransport(c); !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("an invalid ClusterHosts was admitted", name, err)
		}
	}
	c := base
	c.clusterHosts = []string{"valkey-a.test", "valkey-b.test"}
	if _, err := newNativeTransport(c); err != nil {
		t.Fatal("a valid cluster seed was refused", err)
	}
	c.topology = TopologyStandalone
	if _, err := newNativeTransport(c); !errors.Is(err, risk.ErrInvalidPolicy) {
		t.Fatal("a non-cluster topology accepted ClusterHosts", err)
	}
}
