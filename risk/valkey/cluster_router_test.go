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

// steppingClock advances an hour per read, so every readiness check probes
// afresh instead of reusing the 5s result.
func steppingClock() func() time.Time {
	at := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	return func() time.Time { at = at.Add(time.Hour); return at }
}

func frozenMap(t *testing.T, seed *nativeTransport) (*clusterMap, []*nativeTransport) {
	t.Helper()
	seed.router.mu.Lock()
	defer seed.router.mu.Unlock()
	return seed.router.frozen, seed.router.shards
}

func TestClusterRouterNeedsAMapBeforeRouting(t *testing.T) {
	f, _ := threeShardFake(t)
	if _, err := f.seed.executeScript(t.Context(), clusterWhoami, []string{"irv2:{tenant}:probe"}, nil); !errors.Is(err, errClusterMapUnavailable) {
		t.Fatal("a decision ran before readiness read a slot map", err)
	}
	var missing context.Context
	if _, err := f.seed.router.run(missing, clusterWhoami, []string{"irv2:{tenant}:probe"}, nil, false); !errors.Is(err, risk.ErrInvalidContext) {
		t.Fatal("routing accepted a nil context", err)
	}
}

func TestClusterRouterRoutesEachSlotToItsOwner(t *testing.T) {
	f, _ := threeShardFake(t)
	now := steppingClock()
	if err := f.seed.checkTopology(t.Context(), now); err != nil {
		t.Fatal("readiness refused a healthy three-shard cluster", err)
	}
	frozen, shards := frozenMap(t, f.seed)
	if frozen == nil || len(shards) != 3 {
		t.Fatal("readiness did not freeze the three primaries")
	}
	probes := probesPerShard(t, frozen)
	for shard, key := range probes {
		reply, err := f.seed.executeScript(t.Context(), clusterWhoami, []string{key}, nil)
		if err != nil || reply[0] != frozen.shards[shard].nodeID {
			t.Fatal("a decision did not run on its slot's primary", shard, reply, err)
		}
	}
	if _, err := f.seed.executeScript(t.Context(), clusterWhoami, []string{probes[0], probes[1]}, nil); !errors.Is(err, risk.ErrInvalidCounterCommand) {
		t.Fatal("a cross-slot decision was routed", err)
	}
	// A healthy map is re-profiled shard by shard and kept.
	if err := f.seed.checkTopology(t.Context(), now); err != nil {
		t.Fatal("a repeated readiness check refused the healthy map", err)
	}
	if again, _ := frozenMap(t, f.seed); again != frozen {
		t.Fatal("a healthy readiness check rebuilt the map")
	}
}

func TestClusterRouterRebuildsAfterARedirectRetiresAShard(t *testing.T) {
	f, nodes := threeShardFake(t)
	now := steppingClock()
	if err := f.seed.checkTopology(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	frozen, shards := frozenMap(t, f.seed)
	probes := probesPerShard(t, frozen)
	// The primary owning shard 0's slots answers its next decision with a
	// redirect: that shard retires and the map goes stale.
	owner, ok := nodes[frozen.shards[0].nodeID[0]]
	if !ok {
		t.Fatal("shard 0 is not a fake node")
	}
	owner.mu.Lock()
	owner.hook = func(request []string) string {
		if request[1] == clusterWhoami {
			return "-MOVED 100 valkey-b.test:7002\r\n"
		}
		return ""
	}
	owner.mu.Unlock()
	if _, err := f.seed.executeScript(t.Context(), clusterWhoami, []string{probes[0]}, nil); err == nil {
		t.Fatal("a redirected decision succeeded")
	}
	if !shards[0].lostContinuity() {
		t.Fatal("a redirect did not retire its shard")
	}
	f.seed.router.mu.Lock()
	stale := f.seed.router.stale
	f.seed.router.mu.Unlock()
	if !stale {
		t.Fatal("a retired shard did not stale the map")
	}
	// The other shards keep serving; the retired one never heals in place.
	if reply, err := f.seed.executeScript(t.Context(), clusterWhoami, []string{probes[1]}, nil); err != nil || reply[0] != frozen.shards[1].nodeID {
		t.Fatal("an undisturbed shard stopped serving", err)
	}
	owner.mu.Lock()
	owner.hook = nil
	owner.mu.Unlock()
	if _, err := f.seed.executeScript(t.Context(), clusterWhoami, []string{probes[0]}, nil); err == nil {
		t.Fatal("a retired shard healed without a readiness rebuild")
	}
	if err := f.seed.checkTopology(t.Context(), now); err != nil {
		t.Fatal("readiness did not rebuild a stale map", err)
	}
	rebuilt, _ := frozenMap(t, f.seed)
	if rebuilt == frozen {
		t.Fatal("readiness kept the stale map")
	}
	if reply, err := f.seed.executeScript(t.Context(), clusterWhoami, []string{probes[0]}, nil); err != nil || reply[0] != frozen.shards[0].nodeID {
		t.Fatal("the rebuilt map did not serve the formerly retired slots", err)
	}
}

func TestClusterRouterStalesOnAReadinessRefusalAndRefusesBackwardEpochs(t *testing.T) {
	f, nodes := threeShardFake(t)
	now := steppingClock()
	if err := f.seed.checkTopology(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	frozen, _ := frozenMap(t, f.seed)
	// Node A's own view now disagrees with its frozen ownership, so the
	// healthy-path probe refuses, stales the map and rebuilds. Every node
	// reports a lower current epoch, so the rebuild is refused.
	for _, node := range nodes {
		node.mu.Lock()
		node.db.clusterInfo = strings.Replace(node.db.clusterInfo, "cluster_current_epoch:3", "cluster_current_epoch:2", 1)
		node.db.clusterNodes = threeShardNodes(node.db.clusterID[0], [3]int{1, 2, 2})
		node.mu.Unlock()
	}
	err := f.seed.checkTopology(t.Context(), now)
	if err == nil || !strings.Contains(err.Error(), "epochs moved backwards") || !errors.Is(err, ErrUnavailable) {
		t.Fatal("a map with backward epochs replaced the frozen one", err)
	}
	if again, _ := frozenMap(t, f.seed); again != frozen {
		t.Fatal("a refused rebuild replaced the frozen map")
	}
	// The refused probe left the frozen map stale, so the next check
	// rebuilds at once instead of trusting the map's shards again.
	f.seed.router.mu.Lock()
	stale := f.seed.router.stale
	f.seed.router.mu.Unlock()
	if !stale {
		t.Fatal("a refused shard probe left the frozen map trusted")
	}
}

func TestClusterRouterRefusesAnUnreadableOrUnlistedMap(t *testing.T) {
	for name, edit := range map[string]func(map[byte]*clusterFakeNode){
		"map script refused": func(nodes map[byte]*clusterFakeNode) {
			seedNode(t, nodes).hook = func(request []string) string {
				if strings.Contains(request[1], "sha1hex") {
					return nativeArray([]string{"unavailable", ""})
				}
				return ""
			}
		},
		"unlisted host": func(nodes map[byte]*clusterFakeNode) {
			for _, node := range nodes {
				node.db.clusterNodes = strings.Replace(node.db.clusterNodes, ",valkey-c.test", ",valkey-z.test", 1)
			}
		},
		"seed unreachable": func(nodes map[byte]*clusterFakeNode) {
			seedNode(t, nodes).hook = func([]string) string { return "-ERR synthetic\r\n" }
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, nodes := threeShardFake(t)
			edit(nodes)
			if err := f.seed.checkTopology(t.Context(), steppingClock()); !errors.Is(err, ErrUnavailable) {
				t.Fatal("an unusable cluster map was installed", err)
			}
			if frozen, shards := frozenMap(t, f.seed); frozen != nil || shards != nil {
				t.Fatal("a refused map left shards behind")
			}
		})
	}
}

// seedNode is the fake node the seed endpoint dials.
func seedNode(t *testing.T, nodes map[byte]*clusterFakeNode) *clusterFakeNode {
	t.Helper()
	return fakeNode(t, nodes, 'a')
}

// fakeNode is the fake member whose node ID repeats id.
func fakeNode(t *testing.T, nodes map[byte]*clusterFakeNode, id byte) *clusterFakeNode {
	t.Helper()
	node, ok := nodes[id]
	if !ok {
		t.Fatal("no fake node", string(id))
	}
	return node
}

func TestClusterRouterRefusesWorkAfterClose(t *testing.T) {
	f, _ := threeShardFake(t)
	if err := f.seed.checkTopology(t.Context(), steppingClock()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := f.seed.close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.seed.router.run(t.Context(), clusterWhoami, []string{"irv2:{tenant}:probe"}, nil, false); !errors.Is(err, ErrUnavailable) {
		t.Fatal("a closed router routed a decision", err)
	}
}

// mapPages makes the seed's slot-map script answer through mutate, which sees
// the real page for its node index and page and returns the reply to send.
func mapPages(node *clusterFakeNode, mutate func(index, page int, values []string) []string) {
	node.mu.Lock()
	defer node.mu.Unlock()
	db := node.db
	node.hook = func(request []string) string {
		if request[1] != clusterMapScript {
			return ""
		}
		values, err := db.executeScript(request[1], nil, request[3:])
		if err != nil {
			return "-ERR " + err.Error() + "\r\n"
		}
		index, _ := strconv.Atoi(request[3])
		page, _ := strconv.Atoi(request[4])
		return nativeArray(mutate(index, page, values))
	}
}

func TestClusterRouterRefusesAMapAssembledFromInconsistentPages(t *testing.T) {
	var firstPage []string
	for name, mutate := range map[string]func(index, page int, values []string) []string{
		"short page": func(_, _ int, v []string) []string { return v[:10] },
		"node count": func(_, _ int, v []string) []string { v[2] = "0"; return v },
		"part count": func(_, _ int, v []string) []string { v[9] = "0"; return v },
		"digest changes between nodes": func(index, _ int, v []string) []string {
			if index == 2 {
				v[0] = strings.Repeat("f", 40)
			}
			return v
		},
		// Node 1 declares two parts; its second page names a different node.
		"node changes between pages": func(index, page int, v []string) []string {
			switch {
			case index == 1 && page == 0:
				v[9] = "2"
			case index == 1 && page == 1:
				first := slices.Clone(firstPage)
				first[3] = strings.Repeat("e", 40)
				return first
			}
			if index == 1 && page == 0 {
				firstPage = slices.Clone(v)
			}
			return v
		},
		"more parts than declared": func(index, page int, v []string) []string {
			if index == 1 && page == 0 {
				return append(v, "1")
			}
			return v
		},
		"noncanonical current epoch": func(_, _ int, v []string) []string { v[1] = "03"; return v },
	} {
		t.Run(name, func(t *testing.T) {
			f, nodes := threeShardFake(t)
			mapPages(seedNode(t, nodes), mutate)
			if err := f.seed.checkTopology(t.Context(), steppingClock()); !errors.Is(err, ErrUnavailable) {
				t.Fatal("a map from inconsistent pages was installed", err)
			}
			if frozen, _ := frozenMap(t, f.seed); frozen != nil {
				t.Fatal("an inconsistent map was frozen")
			}
		})
	}
}

func TestClusterRouterReadRefusesAClosedOrUnreachableSeed(t *testing.T) {
	f, _ := threeShardFake(t)
	delete(f.nodes, "valkey-a.test:7001")
	if err := f.seed.checkTopology(t.Context(), steppingClock()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("an unreachable seed produced a map", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := f.seed.close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.seed.router.read(t.Context()); !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
		t.Fatal("a closed seed read a slot map", err)
	}
}

func TestClusterRouterDiscardsARebuildWhoseShardRefusesItsProfile(t *testing.T) {
	f, nodes := threeShardFake(t)
	// Node B's own view disagrees with the map node A serves, so the new
	// shard for B refuses its profile and the whole rebuild is discarded.
	b := fakeNode(t, nodes, 'b')
	b.mu.Lock()
	b.db.clusterNodes = strings.Replace(b.db.clusterNodes, "5461-10922", "5461-10921", 1)
	b.mu.Unlock()
	if err := f.seed.checkTopology(t.Context(), steppingClock()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("a map whose shard refused its profile was installed", err)
	}
	if frozen, shards := frozenMap(t, f.seed); frozen != nil || shards != nil {
		t.Fatal("a discarded rebuild left shards behind")
	}
}

func TestClusterRouterReturnsTheCallersCancellationFromAHealthyProbe(t *testing.T) {
	f, nodes := threeShardFake(t)
	now := steppingClock()
	if err := f.seed.checkTopology(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b := fakeNode(t, nodes, 'b')
	b.mu.Lock()
	b.hook = func([]string) string { cancel(); return "-ERR synthetic\r\n" }
	b.mu.Unlock()
	if err := f.seed.router.check(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("a canceled readiness check was reported as a topology fault", err)
	}
	f.seed.router.mu.Lock()
	stale := f.seed.router.stale
	f.seed.router.mu.Unlock()
	if stale {
		t.Fatal("the caller's own cancellation staled the map")
	}
}

func TestClusterRouterInstallsNothingIntoARouterClosedDuringTheRebuild(t *testing.T) {
	f, nodes := threeShardFake(t)
	// Close the router while the rebuild probes its new shards.
	c := fakeNode(t, nodes, 'c')
	c.mu.Lock()
	db := c.db
	c.hook = func(request []string) string {
		if request[1] == nativeProfileScript {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = f.seed.router.close(ctx)
		}
		_ = db
		return ""
	}
	c.mu.Unlock()
	if err := f.seed.checkTopology(t.Context(), steppingClock()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("a rebuild installed into a closed router", err)
	}
	if frozen, shards := frozenMap(t, f.seed); frozen != nil || shards != nil {
		t.Fatal("a closed router holds a map")
	}
}

func TestClusterRouterReadStopsWhenTheCallerCancels(t *testing.T) {
	f, nodes := threeShardFake(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seedNode(t, nodes).hook = func(request []string) string {
		if request[1] == clusterMapScript {
			cancel()
		}
		return ""
	}
	if err := f.seed.router.check(ctx); err == nil {
		t.Fatal("a read canceled by its caller produced a map")
	}
	if frozen, _ := frozenMap(t, f.seed); frozen != nil {
		t.Fatal("a canceled read froze a map")
	}
}

func TestClusterRouterSeedCloseWaitsForAnActiveRead(t *testing.T) {
	f, nodes := threeShardFake(t)
	closed := make(chan error, 1)
	seed := f.seed
	seedNode(t, nodes).hook = func(request []string) string {
		if request[1] != clusterMapScript || request[3] != "1" {
			return ""
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			closed <- seed.close(ctx)
		}()
		// Hold this page until Close has begun waiting for the read.
		for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			seed.mu.Lock()
			closing := seed.closed
			seed.mu.Unlock()
			if closing {
				break
			}
		}
		return ""
	}
	if err := seed.router.check(t.Context()); err == nil {
		t.Fatal("a rebuild completed into a seed that closed during its read")
	}
	if err := <-closed; err != nil {
		t.Fatal("Close did not finish once the active read drained", err)
	}
}
