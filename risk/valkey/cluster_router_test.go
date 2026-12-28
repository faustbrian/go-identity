package valkey

import (
	"context"
	"errors"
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
	node, ok := nodes['a']
	if !ok {
		t.Fatal("no seed node")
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
