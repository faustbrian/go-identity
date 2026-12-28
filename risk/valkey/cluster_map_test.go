package valkey

import (
	"context"
	"errors"
	"slices"
	"strconv"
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
	m, ok := parseClusterMap(clusterThreeShardNodes(), 3, false)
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
	if m, ok := parseClusterMap(split, 3, false); !ok || m.shards[0].slotsText() != "0-100 101 102-5460" {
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
		if _, ok := parseClusterMap(nodes, 3, false); ok {
			t.Fatal("an unsafe cluster map was admitted", name)
		}
	}
}

func TestClusterMapRebuildMustMoveForward(t *testing.T) {
	old, ok := parseClusterMap(clusterThreeShardNodes(), 3, false)
	if !ok {
		t.Fatal("baseline map refused")
	}
	moved := strings.Replace(clusterThreeShardNodes(), "0 0 2 connected 5461-10922", "0 0 4 connected 5461-10922", 1)
	next, ok := parseClusterMap(moved, 4, false)
	if !ok || !old.forwardOf(next) {
		t.Fatal("a forward-consistent rebuild was refused")
	}
	if back, ok := parseClusterMap(clusterThreeShardNodes(), 3, false); !ok || next.forwardOf(back) {
		t.Fatal("a rebuild moved a node's config epoch backwards")
	}
	older := strings.Replace(clusterThreeShardNodes(), "0 0 3 connected", "0 0 2 connected", 1)
	if back, ok := parseClusterMap(older, 2, false); !ok || old.forwardOf(back) {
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

// pageClusterMap reads every page the way clusterRouter.read does, against
// the fake engine, and returns the assembled CLUSTER NODES text.
func pageClusterMap(t *testing.T, db *scriptDB, between func(index, page int)) (string, bool) {
	t.Helper()
	var digest string
	var lines []string
	for index, count := 1, 1; index <= count; index++ {
		var node []string
		var slots strings.Builder
		for page, parts, read := 0, 1, 0; read < parts; page++ {
			if between != nil {
				between(index, page)
			}
			values := runRecoveryScript(t, db, clusterMapScript, nil, []string{strconv.Itoa(index), strconv.Itoa(page)})
			if len(values) < 11 {
				return "", false
			}
			if index == 1 && page == 0 {
				digest = values[0]
				count, _ = strconv.Atoi(values[2])
			} else if values[0] != digest {
				return "", false
			}
			if page == 0 {
				node = values[3:9]
				parts, _ = strconv.Atoi(values[9])
			}
			for _, part := range values[10:] {
				slots.WriteString(part)
				read++
			}
		}
		lines = append(lines, strings.Join([]string{node[0], node[1], node[2], node[3], "0", "0", node[4], node[5], slots.String()}, " "))
	}
	return strings.Join(lines, "\n") + "\n", true
}

func TestClusterMapPagesIgnoreGossipAndCarryFragmentedOwnership(t *testing.T) {
	db := newScriptDB()
	db.clusterInfo = clusterThreeShardInfo()
	db.clusterNodes = clusterThreeShardNodes()
	// Gossip rewrites ping-sent and pong-recv between pages; the digest
	// covers only the map's own fields, so the read still succeeds.
	text, ok := pageClusterMap(t, db, func(index, page int) {
		db.clusterNodes = strings.ReplaceAll(clusterThreeShardNodes(), " - 0 0 ", " - "+strconv.Itoa(index)+" "+strconv.Itoa(index*7)+" ")
	})
	if m, parsed := parseClusterMap(text, 3, false); !ok || !parsed || len(m.shards) != 3 {
		t.Fatal("routine gossip between pages refused the map", ok, parsed)
	}
	// A real ownership change between pages still refuses.
	if _, ok := pageClusterMap(t, db, func(index, page int) {
		if index == 2 {
			db.clusterNodes = strings.Replace(clusterThreeShardNodes(), "0 0 2 connected", "0 0 3 connected", 1)
		}
	}); ok {
		t.Fatal("pages from different ownership snapshots were assembled")
	}
	// A rebalanced primary owning many ranges spans several pages.
	span := func(first, last int) string {
		if first == last {
			return strconv.Itoa(first)
		}
		return strconv.Itoa(first) + "-" + strconv.Itoa(last)
	}
	var ranges []string
	for slot := 0; slot < 5461; slot += 20 {
		ranges = append(ranges, span(slot, min(slot+9, 5460)))
	}
	var gaps []string
	for slot := 10; slot < 5461; slot += 20 {
		gaps = append(gaps, span(slot, min(slot+9, 5460)))
	}
	fragmented := strings.Replace(clusterThreeShardNodes(), "connected 0-5460\n", "connected "+strings.Join(ranges, " ")+"\n", 1)
	fragmented = strings.Replace(fragmented, "connected 5461-10922\n", "connected "+strings.Join(gaps, " ")+" 5461-10922\n", 1)
	if len(strings.Join(ranges, " ")) <= 1024 || len(strings.Join(ranges, " ")) > 4096 {
		t.Fatal("the fragmented fixture does not span several pages within the bound")
	}
	db.clusterNodes = fragmented
	text, ok = pageClusterMap(t, db, nil)
	m, parsed := parseClusterMap(text, 3, false)
	if !ok || !parsed || m.shards[0].slotsText() != strings.Join(ranges, " ") {
		t.Fatal("a fragmented owner was refused or reassembled wrongly", ok, parsed)
	}
}

func TestClusterAnnouncedEndpointIgnoresAuxiliaryFields(t *testing.T) {
	if host, port, ok := clusterAnnouncedEndpoint("10.0.0.1:7001@17001,valkey-a.test,shard-id=" + strings.Repeat("f", 40)); !ok || host != "valkey-a.test" || port != "7001" {
		t.Fatal("auxiliary fields after the hostname refused the endpoint", host, port, ok)
	}
	if _, _, ok := clusterAnnouncedEndpoint("10.0.0.1:7001@17001,shard-id=x"); ok {
		t.Fatal("an auxiliary field was taken as the hostname")
	}
}

func clusterSeedFixture(t *testing.T) (*nativeTransport, func(clusterShard) *nativeTransport) {
	t.Helper()
	client, _ := nativeTLSFixture(t)
	config := nativeTransportConfig{endpoint: "rediss://valkey.test:6379", tls: client, credential: nativeCredential{username: "default", password: "secret"}, timeout: time.Second, poolSize: 1, topology: TopologyCluster, clusterHosts: []string{"valkey.test"}}
	seed, err := newNativeTransport(config)
	if err != nil || seed.router == nil {
		t.Fatal("cluster seed refused", err)
	}
	shard := func(s clusterShard) *nativeTransport {
		t.Helper()
		transport, err := newClusterShardTransport(seed.config, s, 3)
		if err != nil {
			t.Fatal("cluster shard refused", err)
		}
		return transport
	}
	return seed, shard
}

func TestClusterRebuildAfterCloseInstallsNothing(t *testing.T) {
	seed, shard := clusterSeedFixture(t)
	m, ok := parseClusterMap(strings.ReplaceAll(clusterThreeShardNodes(), ",valkey-a.test", ",valkey.test"), 3, false)
	if !ok {
		t.Fatal("fixture map refused")
	}
	replacement := []*nativeTransport{shard(m.shards[0]), shard(m.shards[1]), shard(m.shards[2])}
	if err := seed.close(t.Context()); err != nil {
		t.Fatal(err)
	}
	// A check that finished read before Close must not install afterwards.
	if seed.router.install(t.Context(), nil, m, replacement) {
		t.Fatal("a rebuild installed shard transports into a closed router")
	}
	seed.router.mu.Lock()
	defer seed.router.mu.Unlock()
	if seed.router.frozen != nil || seed.router.shards != nil || !seed.router.closed {
		t.Fatal("the closed router holds a map or shards")
	}
}

func TestClusterSeedClosesEvenWhenAShardCloseFails(t *testing.T) {
	seed, shard := clusterSeedFixture(t)
	m, ok := parseClusterMap(strings.ReplaceAll(clusterThreeShardNodes(), ",valkey-a.test", ",valkey.test"), 3, false)
	if !ok || !seed.router.install(t.Context(), nil, m, []*nativeTransport{shard(m.shards[0]), shard(m.shards[1]), shard(m.shards[2])}) {
		t.Fatal("fixture map was not installed")
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := seed.close(canceled); err == nil {
		t.Fatal("a canceled close reported a completed drain")
	}
	seed.mu.Lock()
	closed := seed.closed
	seed.mu.Unlock()
	if !closed {
		t.Fatal("a failed shard close left the seed open")
	}
	if err := seed.checkTopology(t.Context(), time.Now); !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
		t.Fatal("a closed owner could still rebuild", err)
	}
}

func clusterReplicatedNodes() string {
	nodes := clusterThreeShardNodes()
	for i, master := range []string{"a", "b", "c"} {
		replica := strings.Repeat(string(rune('d'+i)), 40)
		nodes += replica + " 127.0.0.1:700" + string(rune('4'+i)) + "@1700" + string(rune('4'+i)) + ",valkey-r" + master + ".test slave " + strings.Repeat(master, 40) + " 0 0 " + string(rune('1'+i)) + " connected\n"
	}
	return nodes
}

func TestParseClusterMapReplicas(t *testing.T) {
	m, ok := parseClusterMap(clusterReplicatedNodes(), 3, true)
	if !ok || len(m.shards) != 3 {
		t.Fatal("three primaries with one replica each were refused", ok)
	}
	if _, ok := parseClusterMap(clusterReplicatedNodes(), 3, false); ok {
		t.Fatal("the replica-free profile admitted replicas")
	}
	if _, ok := parseClusterMap(clusterThreeShardNodes(), 3, true); ok {
		t.Fatal("the replicated profile admitted primaries without replicas")
	}
	base := clusterReplicatedNodes()
	d := strings.Repeat("d", 40)
	for name, nodes := range map[string]string{
		"second replica":   base + strings.Repeat("9", 40) + " 127.0.0.1:7010@17010,valkey-x.test slave " + strings.Repeat("a", 40) + " 0 0 1 connected\n",
		"orphan replica":   strings.Replace(base, "slave "+strings.Repeat("a", 40), "slave "+strings.Repeat("8", 40), 1),
		"replica slots":    strings.Replace(base, "0 0 1 connected\n"+strings.Repeat("e", 40), "0 0 1 connected 0\n"+strings.Repeat("e", 40), 1),
		"failing replica":  strings.Replace(base, d+" 127.0.0.1:7004@17004,valkey-ra.test slave", d+" 127.0.0.1:7004@17004,valkey-ra.test slave,fail", 1),
		"replica ip only":  strings.Replace(base, "@17004,valkey-ra.test", "@17004", 1),
		"replica of self":  strings.Replace(base, d+" 127.0.0.1:7004@17004,valkey-ra.test slave "+strings.Repeat("a", 40), d+" 127.0.0.1:7004@17004,valkey-ra.test slave "+d, 1),
		"replica unlinked": strings.Replace(base, "0 0 1 connected\n"+strings.Repeat("e", 40), "0 0 1 disconnected\n"+strings.Repeat("e", 40), 1),
	} {
		if _, ok := parseClusterMap(nodes, 3, true); ok {
			t.Fatal("an unsafe replicated map was admitted", name)
		}
	}
}

func TestClusterReplicatedHostsIncludeReplicas(t *testing.T) {
	primaries := []string{"valkey-a.test", "valkey-b.test", "valkey-c.test"}
	replicas := []string{"valkey-ra.test", "valkey-rb.test", "valkey-rc.test"}
	m, ok := parseClusterMap(clusterReplicatedNodes(), 3, true)
	if !ok || !slices.Equal(m.replicaHosts, replicas) {
		t.Fatal("the replicas' announced hosts were not recorded", ok, m.replicaHosts)
	}
	if m.hostsListed(primaries) {
		t.Fatal("a map whose replicas announce unlisted hosts was admitted")
	}
	if !m.hostsListed(append(slices.Clone(primaries), replicas...)) {
		t.Fatal("a map with every primary and replica host listed was refused")
	}
	// After a failover promotes shard 0's replica, the rebuilt map names the
	// former replica as the shard host and the old primary as its replica.
	a, d := strings.Repeat("a", 40), strings.Repeat("d", 40)
	promoted := strings.Replace(clusterReplicatedNodes(), a+" 127.0.0.1:7001@17001,valkey-a.test myself,master - 0 0 1 connected 0-5460", a+" 127.0.0.1:7001@17001,valkey-a.test myself,slave "+d+" 0 0 1 connected", 1)
	promoted = strings.Replace(promoted, d+" 127.0.0.1:7004@17004,valkey-ra.test slave "+a+" 0 0 1 connected", d+" 127.0.0.1:7004@17004,valkey-ra.test master - 0 0 4 connected 0-5460", 1)
	rebuilt, ok := parseClusterMap(promoted, 4, true)
	if !ok || !slices.Contains(shardHosts(rebuilt), "valkey-ra.test") || !rebuilt.hostsListed(append(slices.Clone(primaries), replicas...)) {
		t.Fatal("the rebuilt map onto the promoted replica was refused", ok)
	}
	client, _ := nativeTLSFixture(t)
	config := nativeTransportConfig{endpoint: "rediss://valkey.test:6379", tls: client, credential: nativeCredential{username: "default", password: "secret"}, timeout: time.Second, poolSize: 1, topology: TopologyClusterReplicated}
	for _, tc := range []struct {
		topology string
		hosts    int
		ok       bool
	}{{TopologyClusterReplicated, 128, true}, {TopologyClusterReplicated, 129, false}, {TopologyCluster, 65, false}} {
		c := config
		c.topology = tc.topology
		for i := range tc.hosts {
			c.clusterHosts = append(c.clusterHosts, "valkey-"+strconv.Itoa(i)+".test")
		}
		if _, err := newNativeTransport(c); (err == nil) != tc.ok {
			t.Fatal("the ClusterHosts bound is wrong", tc.topology, tc.hosts, err)
		}
	}
}

func shardHosts(m clusterMap) []string {
	hosts := make([]string, len(m.shards))
	for i, shard := range m.shards {
		hosts[i] = shard.host
	}
	return hosts
}

func TestClusterReplicatedShardProfile(t *testing.T) {
	a := strings.Repeat("a", 40)
	info := strings.Replace(clusterThreeShardInfo(), "known_nodes:3", "known_nodes:6", 1)
	run := func(info, nodes, replication string, args []string) []string {
		t.Helper()
		db := newScriptDB()
		db.info = replication
		db.clusterInfo, db.clusterID, db.clusterNodes = info, a, nodes
		reply := runRecoveryScript(t, db, nativeProfileScript, nil, args)
		if db.writes != 0 {
			t.Fatal("the shard profile mutated state")
		}
		return reply
	}
	args := []string{TopologyClusterReplicated, "0-5460", "3"}
	healthy := run(info, clusterReplicatedNodes(), replicatedPrimaryInfo(), args)
	if len(healthy) != 6 || healthy[3] != a || healthy[4] != "3" || healthy[5] != "1" {
		t.Fatal("a healthy replicated shard was refused or lost its lineage or identity", healthy)
	}
	if facts, ok := parseProfile(TopologyClusterReplicated, healthy); !ok || facts.replicationID != healthy[2] || facts.clusterNodeID != a {
		t.Fatal("the replicated shard profile reply did not parse", ok)
	}
	noReplica := strings.Replace(replicatedPrimaryInfo(), "connected_slaves:1", "connected_slaves:0", 1)
	for name, tc := range map[string]struct{ info, nodes, replication string }{
		"no replica connected": {info, clusterReplicatedNodes(), noReplica},
		"replica-free cluster": {clusterThreeShardInfo(), clusterThreeShardNodes(), replicatedPrimaryInfo()},
		"own replica missing":  {strings.Replace(info, "known_nodes:6", "known_nodes:5", 1), strings.Join(strings.Split(clusterReplicatedNodes(), "\n")[:3], "\n") + "\n" + strings.Join(strings.Split(clusterReplicatedNodes(), "\n")[4:], "\n"), replicatedPrimaryInfo()},
		"failing replica":      {info, strings.Replace(clusterReplicatedNodes(), "slave "+a, "slave,fail "+a, 1), replicatedPrimaryInfo()},
	} {
		if reply := run(tc.info, tc.nodes, tc.replication, args); reply[0] != "unavailable" {
			t.Fatal("an unsafe replicated shard profile was admitted", name)
		}
	}
}

func TestRoutedShardContinuityIgnoresForwardCurrentEpoch(t *testing.T) {
	for _, tc := range []struct {
		topology, current string
		continuous        bool
	}{
		{TopologyCluster, "3", true},
		{TopologyCluster, "4", true},
		{TopologyClusterReplicated, "9", true},
		{TopologyClusterReplicated, "2", false},
		{TopologyClusterSingleShard, "4", false},
		{TopologyClusterSingleShard, "3", true},
	} {
		transport := &nativeTransport{config: nativeTransportConfig{topology: tc.topology}, clusterCurrentEpoch: "3"}
		if transport.currentEpochContinuous(tc.current) != tc.continuous {
			t.Fatal("the current-epoch continuity is wrong", tc.topology, tc.current)
		}
	}
}
