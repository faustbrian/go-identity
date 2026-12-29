package valkey

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// pagedMap makes the seed's slot-map script serve node index 1 in parts
// pages: every page repeats the real header with the part count, earlier
// pages carry one empty part and the last carries the real slot text.
// edit sees each page before it is sent.
func pagedMap(node *clusterFakeNode, parts int, edit func(index, page int, values []string) []string) {
	node.mu.Lock()
	defer node.mu.Unlock()
	db := node.db
	node.hook = func(request []string) string {
		if request[1] != clusterMapScript {
			return ""
		}
		values, err := db.executeScript(request[1], nil, []string{request[3], "0"})
		if err != nil {
			return "-ERR " + err.Error() + "\r\n"
		}
		index, _ := strconv.Atoi(request[3])
		page, _ := strconv.Atoi(request[4])
		if index == 1 {
			text := strings.Join(values[10:], "")
			values = append(values[:10:10], "")
			values[9] = strconv.Itoa(parts)
			if page == parts-1 {
				values[10] = text
			}
		}
		return nativeArray(edit(index, page, values))
	}
}

// The slot-map read assembles a node from up to 32 pages, and refuses a
// 33rd page, a non-canonical count, a later page naming another node, and
// a map that does not parse even when every host it names is listed.
func TestClusterRouterReadPagesAndCounts(t *testing.T) {
	same := func(_, _ int, v []string) []string { return v }
	for name, tc := range map[string]struct {
		parts int
		edit  func(index, page int, values []string) []string
		ok    bool
	}{
		"one page":                   {1, same, true},
		"a node in two pages":        {2, same, true},
		"a node in 32 pages":         {32, same, true},
		"a node in 33 pages":         {33, same, false},
		"a non-canonical part count": {1, func(index, _ int, v []string) []string { v[9] = "0" + v[9]; return v }, false},
		"a non-canonical node count": {1, func(_, _ int, v []string) []string { v[2] = "0" + v[2]; return v }, false},
		"a later page naming a new node": {2, func(index, page int, v []string) []string {
			if index == 1 && page == 1 {
				v[3] = strings.Repeat("e", 40)
			}
			return v
		}, false},
		"an unparsable slot range": {1, func(index, _ int, v []string) []string {
			if index == 1 {
				v[10] = "x"
			}
			return v
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			f, nodes := threeShardFake(t)
			pagedMap(seedNode(t, nodes), tc.parts, tc.edit)
			m, err := f.seed.router.read(t.Context())
			if tc.ok != (err == nil) || tc.ok && len(m.shards) != 3 {
				t.Fatal("a paged slot map was misread", err, len(m.shards))
			}
		})
	}
}

// wideClusterFake serves a cluster of primaries, each with one replica
// when replicated, whose slot map only the seed node is asked for.
func wideClusterFake(t *testing.T, primaries int, replicated bool) *clusterFake {
	t.Helper()
	var lines, hosts []string
	for i := range primaries {
		id := fmt.Sprintf("%040x", i+1)
		self := "master"
		if i == 0 {
			self = "myself,master"
		}
		host := "valkey-p" + strconv.Itoa(i) + ".test"
		first, last := i*16384/primaries, (i+1)*16384/primaries-1
		lines = append(lines, fmt.Sprintf("%s 127.0.0.1:%d@%d,%s %s - 0 0 %d connected %d-%d", id, 7000+i, 17000+i, host, self, i+1, first, last))
		hosts = append(hosts, host)
		if replicated {
			replica := "valkey-r" + strconv.Itoa(i) + ".test"
			lines = append(lines, fmt.Sprintf("%040x 127.0.0.1:%d@%d,%s slave %s 0 0 %d connected", 1000+i, 8000+i, 18000+i, replica, id, i+1))
			hosts = append(hosts, replica)
		}
	}
	db := newScriptDB()
	db.clusterNodes = strings.Join(lines, "\n") + "\n"
	db.clusterInfo = strings.NewReplacer("cluster_known_nodes:3", "cluster_known_nodes:"+strconv.Itoa(len(lines)), "cluster_size:3", "cluster_size:"+strconv.Itoa(primaries), "cluster_current_epoch:3", "cluster_current_epoch:"+strconv.Itoa(primaries)).Replace(clusterThreeShardInfo())
	topology := TopologyCluster
	if replicated {
		topology = TopologyClusterReplicated
	}
	f := newClusterFake(t, topology, "valkey-p0.test:7000", hosts, map[string]*clusterFakeNode{"valkey-p0.test:7000": {db: db}})
	// Reading 128 nodes is 128 sequential map-script pages, each parsing the
	// whole node list in the fake's Lua, which outlasts the fake's usual 1s
	// operation bound on a busy runner; the configured maximum, which the
	// fake's server deadline follows, keeps the row about the node bound,
	// not the runner's speed.
	f.seed.config.timeout = 10 * time.Second
	return f
}

// The slot-map read accepts a single-node cluster and the largest
// replicated cluster, 64 primaries and 64 replicas.
func TestClusterRouterReadNodeCountBounds(t *testing.T) {
	for name, tc := range map[string]struct {
		primaries  int
		replicated bool
	}{
		"one primary":                      {1, false},
		"64 primaries with a replica each": {64, true},
	} {
		t.Run(name, func(t *testing.T) {
			m, err := wideClusterFake(t, tc.primaries, tc.replicated).seed.router.read(t.Context())
			if err != nil || len(m.shards) != tc.primaries {
				t.Fatal("a cluster at the node bound was refused", err, len(m.shards))
			}
		})
	}
}

// flippingContext is already done and reports a different error each time
// it is asked, so each shard closed under it fails with its own error.
type flippingContext struct {
	context.Context
	asked atomic.Int32
	errs  []error
}

func (c *flippingContext) Done() <-chan struct{} {
	done := make(chan struct{})
	close(done)
	return done
}

func (c *flippingContext) Err() error {
	return c.errs[min(int(c.asked.Add(1))-1, len(c.errs)-1)]
}

// Closing the router reports the first shard's failure, not a later one,
// and still closes every shard.
func TestClusterRouterCloseReportsTheFirstShardFailure(t *testing.T) {
	f, _ := threeShardFake(t)
	if err := f.seed.checkTopology(t.Context(), steppingClock()); err != nil {
		t.Fatal(err)
	}
	_, shards := frozenMap(t, f.seed)
	first, later := errors.New("first shard"), errors.New("later shard")
	ctx := &flippingContext{Context: context.Background(), errs: []error{first, later}}
	if err := f.seed.router.close(ctx); !errors.Is(err, first) {
		t.Fatal("the router did not report its first shard failure", err)
	}
	for _, shard := range shards {
		if !shardClosed(shard) {
			t.Fatal("a shard was left open")
		}
	}
}

func shardClosed(t *nativeTransport) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

// A single-node cluster whose page claims no nodes is refused, even though
// the one node it serves owns every slot.
func TestClusterRouterReadRefusesAZeroNodeCount(t *testing.T) {
	f := wideClusterFake(t, 1, false)
	seed, ok := f.nodes["valkey-p0.test:7000"]
	if !ok {
		t.Fatal("no seed node")
	}
	pagedMap(seed, 1, func(_, _ int, v []string) []string { v[2] = "0"; return v })
	if _, err := f.seed.router.read(t.Context()); err == nil {
		t.Fatal("a page claiming no nodes produced a map")
	}
}
