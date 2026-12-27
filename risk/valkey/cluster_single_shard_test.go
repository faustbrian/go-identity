package valkey

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-identity/risk"
)

func clusterSingleShardInfo() string {
	return "cluster_state:ok\r\ncluster_slots_assigned:16384\r\ncluster_slots_ok:16384\r\ncluster_slots_pfail:0\r\ncluster_slots_fail:0\r\ncluster_known_nodes:2\r\ncluster_size:1\r\ncluster_current_epoch:2\r\ncluster_my_epoch:1\r\n"
}

func clusterSingleShardFixture(t *testing.T, reply func([]string) string) (*nativeTransport, *nativeWireFixture) {
	t.Helper()
	transport, fixture := nativeFixture(t, reply)
	transport.config.topology = "cluster-single-shard"
	fixture.startupReply = strings.Replace(fixture.startupReply, "$10\r\nstandalone\r\n", "$7\r\ncluster\r\n", 1)
	fixture.profileReply = func() string {
		return nativeArray([]string{strings.Repeat("b", 40), "0", strings.Repeat("c", 40), "2", "1"})
	}
	return transport, fixture
}

func TestClusterSingleShardPublicSelection(t *testing.T) {
	f := newConfirmationFixture(t, 0)
	c := f.owner.transport.config
	client := c.tls.Clone()
	client.RootCAs = nil
	credential, err := NewCredential("default", []byte("fixture-password"))
	if err != nil {
		t.Fatal(err)
	}
	config := VelocityRecoveryConfig{Namespace: f.owner.layout.namespace, ReplaySecret: f.owner.layout.secret, Policy: f.owner.layout.policy, Keys: f.owner.layout.keys, Endpoint: c.endpoint, TLS: client, TrustPEM: f.wire.trustPEM, Credential: credential, Timeout: c.timeout, PoolSize: c.poolSize, Topology: "cluster-single-shard"}
	owner, err := NewVelocityRecovery(config)
	if err != nil {
		t.Fatal("explicit single-shard cluster selection rejected", err)
	}
	t.Cleanup(func() { _ = owner.Close(context.Background()) })
	if _, _, err := owner.PrimaryAuthorities(); err != nil {
		t.Fatal("cluster selection did not preserve original authority graph", err)
	}
	for _, topology := range []string{"cluster-auto", "cluster-replicated", "sentinel", ""} {
		config.Topology = topology
		if _, err := NewVelocityRecovery(config); !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("unsupported cluster routing silently selected", topology, err)
		}
	}
}

func TestClusterSingleShardProfileIsBoundedAndClosed(t *testing.T) {
	base := clusterSingleShardInfo()
	for _, tc := range []struct {
		name, info string
		valid      bool
	}{
		{"healthy", base, true},
		{"zero_initial_epoch", strings.Replace(strings.Replace(base, "epoch:2", "epoch:0", 1), "epoch:1", "epoch:0", 1), true},
		{"cluster_down", strings.Replace(base, "state:ok", "state:fail", 1), false},
		{"unassigned", strings.Replace(base, "assigned:16384", "assigned:16383", 1), false},
		{"partial_coverage", strings.Replace(base, "ok:16384", "ok:16383", 1), false},
		{"possible_failure", strings.Replace(base, "pfail:0", "pfail:1", 1), false},
		{"failed", strings.Replace(base, "slots_fail:0", "slots_fail:1", 1), false},
		{"multi_shard", strings.Replace(base, "size:1", "size:2", 1), false},
		{"no_members", strings.Replace(base, "nodes:2", "nodes:0", 1), false},
		{"epoch_leading_zero", strings.Replace(base, "epoch:2", "epoch:02", 1), false},
		{"epoch_overflow", strings.Replace(base, "epoch:2", "epoch:18446744073709551616", 1), false},
		{"future_own_epoch", strings.Replace(base, "my_epoch:1", "my_epoch:3", 1), false},
		{"missing_epoch", strings.Replace(base, "cluster_my_epoch:1\r\n", "", 1), false},
		{"duplicate", base + "cluster_current_epoch:2\r\n", false},
		{"oversized", base + strings.Repeat("x", 2049), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newScriptDB()
			db.info = strings.Replace(replicatedPrimaryInfo(), "connected_slaves:1", "connected_slaves:0", 1)
			db.clusterInfo, db.clusterID = tc.info, strings.Repeat("c", 40)
			db.clusterNodes = db.clusterID + " 127.0.0.1:6379@16379,localhost myself,master - 0 0 1 connected 0-16383\n" + strings.Repeat("d", 40) + " 127.0.0.1:6380@16380,localhost master - 0 0 2 connected\n"
			if tc.name == "zero_initial_epoch" {
				db.clusterInfo = strings.Replace(db.clusterInfo, "nodes:2", "nodes:1", 1)
				db.clusterNodes = strings.Replace(db.clusterNodes, "0 0 1 connected", "0 0 0 connected", 1)
				db.clusterNodes = strings.Split(db.clusterNodes, "\n")[0] + "\n"
			}
			reply := runRecoveryScript(t, db, nativeProfileScript, nil, []string{"cluster-single-shard"})
			if (reply[0] != "unavailable") != tc.valid || db.writes != 0 {
				t.Fatal("invalid cluster profile admitted or profile mutated state", reply[0])
			}
			if tc.name == "healthy" && !reflect.DeepEqual(reply, []string{strings.Repeat("b", 40), "0", strings.Repeat("c", 40), "2", "1"}) {
				t.Fatal("cluster node/epoch continuity facts were not retained")
			}
		})
	}
}

func TestClusterSingleShardRequiresConfiguredNodeToOwnEverySlot(t *testing.T) {
	base := strings.Repeat("c", 40) + " 127.0.0.1:6379@16379 myself,master - 0 0 1 connected 0-16383\n" + strings.Repeat("d", 40) + " 127.0.0.1:6380@16380 master - 0 0 2 connected\n"
	for name, nodes := range map[string]string{
		"foreign_owner":   strings.Replace(base, "myself,master", "master", 1),
		"not_all_slots":   strings.Replace(base, "0-16383", "0-8191", 1),
		"migrating":       base[:len(base)-1] + " [1->-" + strings.Repeat("d", 40) + "]\n",
		"own_migrating":   strings.Replace(base, "0-16383", "0-16383 [1->-"+strings.Repeat("d", 40)+"]", 1),
		"own_replica":     strings.Replace(base, "myself,master", "myself,slave", 1),
		"duplicate_owner": base + base,
		"oversized":       base + strings.Repeat("x", 2049),
	} {
		t.Run(name, func(t *testing.T) {
			db := newScriptDB()
			db.info = strings.Replace(replicatedPrimaryInfo(), "connected_slaves:1", "connected_slaves:0", 1)
			db.clusterInfo, db.clusterID, db.clusterNodes = clusterSingleShardInfo(), strings.Repeat("c", 40), nodes
			reply := runRecoveryScript(t, db, nativeProfileScript, nil, []string{"cluster-single-shard"})
			if reply[0] != "unavailable" || db.writes != 0 {
				t.Fatal("foreign/partial/migrating slot owner granted cluster admission")
			}
		})
	}
}

func TestClusterSingleShardFreezesOriginalNodeAndEpoch(t *testing.T) {
	for _, loss := range []string{"node_id", "current_epoch", "config_epoch", "reset"} {
		t.Run(loss, func(t *testing.T) {
			plan, _, _ := nativePlan(t)
			transport, fixture := clusterSingleShardFixture(t, func(request []string) string {
				if request[0] != "EVAL" {
					t.Error("cluster profile dispatched a redirect, wait or management operation")
				}
				return nativeArray([]string{"unavailable", plan.fingerprint})
			})
			if _, err := transport.execute(t.Context(), plan); err != nil {
				t.Fatal("genuine cluster startup/profile denied", err)
			}
			fixture.profileReply = func() string {
				values := []string{strings.Repeat("b", 40), "0", strings.Repeat("c", 40), "2", "1"}
				switch loss {
				case "node_id":
					values[2] = strings.Repeat("d", 40)
				case "current_epoch":
					values[3] = "3"
				case "config_epoch":
					values[4] = "2"
				default:
					return nativeArray([]string{"unavailable", ""})
				}
				return nativeArray(values)
			}
			if _, err := transport.execute(t.Context(), plan); err == nil {
				t.Fatal("cluster identity/epoch loss admitted")
			}
			fixture.mu.Lock()
			dialsAfterLoss := fixture.dials
			fixture.mu.Unlock()
			fixture.profileReply = func() string {
				return nativeArray([]string{strings.Repeat("b", 40), "0", strings.Repeat("c", 40), "2", "1"})
			}
			if _, err := transport.execute(t.Context(), plan); err == nil {
				t.Fatal("old cluster metadata renewed retired continuity")
			}
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			if fixture.dials != dialsAfterLoss || len(fixture.requests) != 1 {
				t.Fatal("cluster loss rerouted, reconnected or repeated original effect")
			}
		})
	}
}

func TestClusterSingleShardRedirectAndUnknownNeverRetry(t *testing.T) {
	for _, response := range []string{"-MOVED 1 foreign.test:7000\r\n", "-ASK 1 foreign.test:7000\r\n", "-TRYAGAIN migration in progress\r\n", "-CLUSTERDOWN unavailable\r\n", ""} {
		t.Run(strings.Fields(response + " lost")[0], func(t *testing.T) {
			plan, dispatcher, coordinator := nativePlan(t)
			command := prepareFixture(t, coordinator, "tenant", "attempt", "192.0.2.1")
			var effects atomic.Int32
			transport, fixture := clusterSingleShardFixture(t, func([]string) string { effects.Add(1); return response })
			dispatcher.execute = transport.execute
			result, err := dispatcher.mutate(t.Context(), command, [16]byte{1}, plan.expected)
			outcome, _, declarationErr := result.Declaration(command)
			if !errors.Is(err, ErrOutcomeUnknown) || declarationErr != nil || outcome != risk.CounterUnknown || strings.Contains(err.Error(), "foreign.test") {
				t.Fatal("cluster redirect/ambiguity granted noncommit, disclosed routing or granted admission", outcome, err)
			}
			if effects.Load() != 1 {
				t.Fatal("cluster redirect or unknown outcome retried within the operation")
			}
			transport.mu.Lock()
			retired := transport.continuityLost
			transport.mu.Unlock()
			if response == "" {
				// Transport loss is a per-operation unknown, not cluster evidence.
				if retired {
					t.Fatal("transport loss retired the cluster owner")
				}
				return
			}
			if !retired {
				t.Fatal("positive cluster routing reply did not retire the owner")
			}
			if _, err := transport.execute(t.Context(), plan); err == nil || effects.Load() != 1 {
				t.Fatal("retired cluster owner retried after a routing reply")
			}
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			if fixture.dials != 1 {
				t.Fatal("cluster redirect selected another connection")
			}
		})
	}
}

func TestClusterSingleShardCrossSlotFailsBeforeDial(t *testing.T) {
	plan, _, _ := nativePlan(t)
	transport, fixture := clusterSingleShardFixture(t, func([]string) string { t.Error("cross-slot effect reached server"); return "" })
	plan.keys = append([]string(nil), plan.keys...)
	plan.keys[len(plan.keys)-1] = "irv2:{foreign}:counter"
	if _, err := transport.execute(t.Context(), plan); !errors.Is(err, risk.ErrInvalidCounterCommand) {
		t.Fatal("cross-slot cluster command constructed", err)
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if fixture.dials != 0 || len(fixture.requests) != 0 {
		t.Fatal("cross-slot validation happened after native IO")
	}
}

func TestClusterSingleShardCancelledReadOnlyCheckKeepsOwner(t *testing.T) {
	plan, _, _ := nativePlan(t)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var calls atomic.Int32
	transport, fixture := clusterSingleShardFixture(t, func([]string) string {
		if calls.Add(1) == 1 {
			entered <- struct{}{}
			<-release
			return ""
		}
		return nativeArray([]string{"current", "read-only"})
	})
	defer close(release)
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-entered; cancel() }()
	if _, err := transport.executeScript(ctx, "return {'current','read-only'}", []string{plan.keys[0]}, nil); err == nil {
		t.Fatal("cancelled read-only check admitted")
	}
	transport.mu.Lock()
	retired := transport.continuityLost
	transport.mu.Unlock()
	if retired {
		t.Fatal("one caller's cancellation retired the shared cluster owner")
	}
	values, err := transport.executeScript(t.Context(), "return {'current','read-only'}", []string{plan.keys[0]}, nil)
	if err != nil || !reflect.DeepEqual(values, []string{"current", "read-only"}) {
		t.Fatal("later read-only check denied after an unrelated cancellation", err)
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if fixture.dials != 2 {
		t.Fatal("cancelled connection was reused instead of replaced", fixture.dials)
	}
}

// The Go owner revalidates the scalar epochs itself; the fixture bypasses Lua.
func TestClusterSingleShardGoRejectsInvalidEpochFacts(t *testing.T) {
	for name, epochs := range map[string][2]string{
		"non_canonical_current": {"02", "1"},
		"non_canonical_own":     {"2", "01"},
		"own_after_current":     {"1", "2"},
	} {
		t.Run(name, func(t *testing.T) {
			plan, _, _ := nativePlan(t)
			transport, fixture := clusterSingleShardFixture(t, func([]string) string {
				t.Error("invalid epoch facts reached the effect")
				return ""
			})
			fixture.profileReply = func() string {
				return nativeArray([]string{strings.Repeat("b", 40), "0", strings.Repeat("c", 40), epochs[0], epochs[1]})
			}
			if _, err := transport.execute(t.Context(), plan); err == nil {
				t.Fatal("invalid cluster epoch facts admitted")
			}
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			if len(fixture.requests) != 0 {
				t.Fatal("invalid cluster epoch facts reached native effect")
			}
		})
	}
}

func clusterSingleShardProfileReply(t *testing.T, info, nodes string) []string {
	t.Helper()
	db := newScriptDB()
	db.info = strings.Replace(replicatedPrimaryInfo(), "connected_slaves:1", "connected_slaves:0", 1)
	db.clusterInfo, db.clusterID, db.clusterNodes = info, strings.Repeat("c", 40), nodes
	reply := runRecoveryScript(t, db, nativeProfileScript, nil, []string{"cluster-single-shard"})
	if db.writes != 0 {
		t.Fatal("cluster profile mutated state")
	}
	return reply
}

// NODES agrees with INFO here, so only the INFO epoch ordering guard can deny.
func TestClusterSingleShardLuaRejectsOwnEpochAfterCurrent(t *testing.T) {
	info := strings.Replace(strings.Replace(clusterSingleShardInfo(), "current_epoch:2", "current_epoch:1", 1), "my_epoch:1", "my_epoch:2", 1)
	info = strings.Replace(info, "known_nodes:2", "known_nodes:1", 1)
	nodes := strings.Repeat("c", 40) + " 127.0.0.1:6379@16379 myself,master - 0 0 2 connected 0-16383\n"
	if reply := clusterSingleShardProfileReply(t, info, nodes); reply[0] != "unavailable" {
		t.Fatal("own epoch after current epoch admitted")
	}
	healthy := strings.Replace(info, "current_epoch:1", "current_epoch:2", 1)
	if reply := clusterSingleShardProfileReply(t, healthy, nodes); reply[0] == "unavailable" {
		t.Fatal("equal current and own epochs denied")
	}
}

// Two rows with the configured ID stay within the two-row and member bounds,
// so only the duplicate-owner guard can deny.
func TestClusterSingleShardLuaRejectsDuplicateConfiguredNode(t *testing.T) {
	row := strings.Repeat("c", 40) + " 127.0.0.1:6379@16379 myself,master - 0 0 1 connected 0-16383\n"
	if reply := clusterSingleShardProfileReply(t, clusterSingleShardInfo(), row+row); reply[0] != "unavailable" {
		t.Fatal("duplicate configured node row admitted")
	}
}
