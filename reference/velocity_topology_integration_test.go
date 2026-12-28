//go:build integration

package reference_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
	riskvalkey "github.com/faustbrian/go-identity/risk/valkey"
)

// The Reference composition selects the native replicated-primary profile and
// admits through it; after a replica detaches, no debit is admitted.
// Run with the repository testenv valkey-tls fixture.
func TestReferenceVelocityReplicatedPrimaryTopology(t *testing.T) {
	// While the replica is still attached, a standalone profile against this
	// primary is refused by recovery's probe before any native operation.
	proveReferenceVelocityStandaloneRefused(t)
	proveReferenceVelocityTopology(t, riskvalkey.TopologyReplicatedPrimary, func(t *testing.T) {
		if reply := referenceValkeyFixtureCommand(t, "VALKEY_TLS_REPLICA_ENDPOINT", "REPLICAOF", "NO", "ONE"); reply != "+OK" {
			t.Fatal("fixture replica detachment was not acknowledged", reply)
		}
	})
}

// The Reference composition selects the native single-shard cluster profile
// and admits through it; after an epoch change on the configured primary, no
// debit is admitted. Run with the testenv valkey-tls-cluster fixture,
// which fixes the primary's config epoch below the peer's.
func TestReferenceVelocityClusterSingleShardTopology(t *testing.T) {
	proveReferenceVelocityTopology(t, riskvalkey.TopologyClusterSingleShard, func(t *testing.T) {
		if reply := referenceValkeyFixtureCommand(t, "VALKEY_TLS_ENDPOINT", "CLUSTER", "BUMPEPOCH"); !strings.HasPrefix(reply, "+BUMPED ") {
			t.Fatal("fixture cluster epoch did not advance", reply)
		}
	})
}

// The Reference composition selects the multi-shard cluster profile. Slot
// migrations on every primary retire every shard, so no debit is admitted
// whichever shard owns the tenant's slot; once the slots are stable again,
// recovery's readiness probe rebuilds the map and admits.
// Run with the testenv valkey-tls-cluster3 fixture.
func TestReferenceVelocityClusterTopology(t *testing.T) {
	const prefix = "VALKEY_TLS_CLUSTER3_"
	nodes := []string{"A", "B", "C"}
	slots := []string{"100", "5500", "11000"}
	id := func(t *testing.T, node string) string {
		return referenceValkeyClusterCommand(t, prefix, node, "CLUSTER", "MYID")
	}
	f := proveReferenceVelocityTopology(t, riskvalkey.TopologyCluster, func(t *testing.T) {
		for i, node := range nodes {
			target := id(t, nodes[(i+1)%len(nodes)])
			if reply := referenceValkeyClusterCommand(t, prefix, node, "CLUSTER", "SETSLOT", slots[i], "MIGRATING", target); reply != "+OK" {
				t.Fatal("fixture slot migration was not acknowledged", node, reply)
			}
		}
	})
	for i, node := range nodes {
		if reply := referenceValkeyClusterCommand(t, prefix, node, "CLUSTER", "SETSLOT", slots[i], "STABLE"); reply != "+OK" {
			t.Fatal("fixture slot did not return to stable", node, reply)
		}
	}
	proveReferenceVelocityTopologyRebuilt(t, f, "cluster-rebuilt")
}

// The Reference composition selects the replicated multi-shard profile. A
// manual failover of every replica retires every shard, so the demoted
// primaries admit nothing; once each promoted primary has its replica back,
// recovery's readiness probe rebuilds the map onto them and admits.
// Run with the testenv valkey-tls-cluster3-replicas fixture.
func TestReferenceVelocityClusterReplicatedTopology(t *testing.T) {
	const prefix = "VALKEY_TLS_CLUSTER3R_"
	f := proveReferenceVelocityTopology(t, riskvalkey.TopologyClusterReplicated, func(t *testing.T) {
		for _, replica := range []string{"RA", "RB", "RC"} {
			if reply := referenceValkeyClusterCommand(t, prefix, replica, "CLUSTER", "FAILOVER"); reply != "+OK" {
				t.Fatal("fixture replica did not accept a manual failover", replica, reply)
			}
		}
		deadline := time.Now().Add(20 * time.Second)
		for _, replica := range []string{"RA", "RB", "RC"} {
			for referenceValkeyClusterCommand(t, prefix, replica, "ROLE") != "master" {
				if time.Now().After(deadline) {
					t.Fatal("fixture replica was not promoted", replica)
				}
				time.Sleep(200 * time.Millisecond)
			}
		}
	})
	proveReferenceVelocityTopologyRebuilt(t, f, "cluster-replicated-rebuilt")
}

// proveReferenceVelocityTopologyRebuilt recovers the tenant again until the
// readiness probe has rebuilt the cluster map, then requires a committed debit.
func proveReferenceVelocityTopologyRebuilt(t *testing.T, f liveStores, name string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var last error
	for {
		store, err := f.stores.RecoverVelocity(ctx, "tenant")
		if err == nil && store != nil {
			coordinator := liveCoordinator(t, f, store)
			command := liveCommand(t, coordinator, name)
			result, err := store.Mutate(ctx, command)
			outcome, _, declarationErr := result.Declaration(command)
			if err != nil || declarationErr != nil || outcome != risk.CounterCommitted {
				t.Fatal("the rebuilt cluster map did not commit a debit", err, declarationErr)
			}
			return
		}
		last = err
		if ctx.Err() != nil {
			t.Fatal("recovery did not rebuild the settled cluster map", last)
		}
		wait(ctx, t, time.Second)
	}
}

// referenceValkeyClusterCommand sends one management command to the named
// node of a testenv cluster fixture, such as "A" or "RA", and returns the
// first reply line, or a bulk reply's text. It grants nothing.
func referenceValkeyClusterCommand(t *testing.T, prefix, node string, args ...string) string {
	t.Helper()
	address := os.Getenv(prefix + node + "_ADDRESS")
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal("testenv cluster node address required", prefix+node)
	}
	return referenceValkeyCommandAt(t, "rediss://localhost:"+port, prefix, args...)
}

func proveReferenceVelocityTopology(t *testing.T, topology string, loss func(*testing.T)) liveStores {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	f := newLiveStoresTopology(t, ctx, topology)
	if f.config.Velocity.Native.Topology != topology {
		t.Fatal("fixture did not select the requested topology")
	}
	if store, err := f.stores.RecoverVelocity(ctx, "tenant"); err == nil || store != nil {
		t.Fatal("fresh topology granted velocity admission without coverage")
	}
	// Established historical coverage, as in the window rollover test.
	if _, err := f.pool.Raw().Exec(ctx, "UPDATE risk_store.velocity_epochs SET journal_started_at=clock_timestamp()-interval '61 minutes' WHERE state='replaying'"); err != nil {
		t.Fatal("historical-origin fixture setup failed")
	}
	wait(ctx, t, 6*time.Second)
	store, err := f.stores.RecoverVelocity(ctx, "tenant")
	if err != nil || store == nil {
		t.Fatal("covered topology could not activate the owned pair", err)
	}
	coordinator := liveCoordinator(t, f, store)
	command := liveCommand(t, coordinator, "topology-admitted")
	result, err := store.Mutate(ctx, command)
	outcome, snapshot, declarationErr := result.Declaration(command)
	if err != nil || declarationErr != nil || outcome != risk.CounterCommitted || len(snapshot) != 4 {
		t.Fatal("topology debit did not commit a complete declaration", err, declarationErr)
	}
	evaluated, err := coordinator.Mutate(ctx, liveCommand(t, coordinator, "topology-admitted-again"))
	if err != nil || evaluated.Outcome != risk.CounterCommitted || evaluated.Signal.State == risk.SignalUnavailable {
		t.Fatal("topology coordinator admission did not commit", err)
	}

	loss(t)
	lost := liveCommand(t, coordinator, "topology-after-loss")
	if result, err := store.Mutate(ctx, lost); err == nil {
		if outcome, _, _ := result.Declaration(lost); outcome == risk.CounterCommitted {
			t.Fatal("topology loss still admitted a velocity debit")
		}
	}
	denied, err := coordinator.Mutate(ctx, liveCommand(t, coordinator, "topology-denied"))
	if err == nil && denied.Signal.State != risk.SignalUnavailable {
		t.Fatal("topology loss still admitted velocity evidence")
	}
	return f
}

// referenceValkeyFixtureCommand sends one management command to a task-owned
// testenv node over TLS. It bypasses the native profile and grants nothing.
func referenceValkeyFixtureCommand(t *testing.T, endpointEnv string, args ...string) string {
	t.Helper()
	return referenceValkeyCommandAt(t, os.Getenv(endpointEnv), "VALKEY_TLS_", args...)
}

// referenceValkeyCommandAt is referenceValkeyFixtureCommand against an exact
// endpoint, with the CA and password of the fixture that prefix names. A bulk
// reply returns its text, an array its first element, and any other reply
// its first line.
func referenceValkeyCommandAt(t *testing.T, endpoint, prefix string, args ...string) string {
	t.Helper()
	if !strings.HasPrefix(endpoint, "rediss://localhost:") {
		t.Fatal("explicit testenv TLS Valkey endpoint required", prefix)
	}
	read := func(name string) []byte {
		value, err := os.ReadFile(os.Getenv(name))
		if err != nil || len(value) == 0 {
			t.Fatal("testenv TLS Valkey input required", name)
		}
		return value
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(read(prefix + "CA_FILE")) {
		t.Fatal("invalid testenv CA")
	}
	dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", strings.TrimPrefix(endpoint, "rediss://"))
	if err != nil {
		t.Fatal("testenv TLS Valkey node unavailable", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	encode := func(fields ...string) []byte {
		var b bytes.Buffer
		b.WriteString("*" + strconv.Itoa(len(fields)) + "\r\n")
		for _, field := range fields {
			b.WriteString("$" + strconv.Itoa(len(field)) + "\r\n" + field + "\r\n")
		}
		return b.Bytes()
	}
	reader := bufio.NewReader(conn)
	line := func() string {
		value, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal("testenv TLS Valkey reply unavailable", err)
		}
		return strings.TrimRight(value, "\r\n")
	}
	if _, err := conn.Write(encode("AUTH", "default", string(bytes.TrimSpace(read(prefix+"PASSWORD_FILE"))))); err != nil || line() != "+OK" {
		t.Fatal("testenv TLS Valkey authentication failed")
	}
	if _, err := conn.Write(encode(args...)); err != nil {
		t.Fatal("testenv TLS Valkey command failed", err)
	}
	reply := line()
	switch {
	case strings.HasPrefix(reply, "$"):
		return line()
	case strings.HasPrefix(reply, "*"):
		// An array reply, such as ROLE: its first element names it. The
		// connection closes after one command, so the rest stays unread.
		if first := line(); strings.HasPrefix(first, "$") {
			return line()
		}
		t.Fatal("testenv TLS Valkey array reply unexpected", reply)
	}
	return reply
}

// proveReferenceVelocityStandaloneRefused composes a standalone velocity
// profile against the replicated testenv primary. Recovery's topology probe
// refuses it before any native operation, so the owner is never retired and
// the refusal is the same on retry, not an unknown outcome.
func proveReferenceVelocityStandaloneRefused(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	// The explicit-topology fixture path points at the replicated primary.
	f := newLiveStoresWithValkey(t, ctx, true, 5*time.Minute, false, riskvalkey.TopologyStandalone)
	for attempt := range 2 {
		store, err := f.stores.RecoverVelocity(ctx, "tenant")
		if store != nil || !errors.Is(err, riskvalkey.ErrUnavailable) || errors.Is(err, riskvalkey.ErrOutcomeUnknown) || !strings.Contains(err.Error(), "does not match the standalone profile") {
			t.Fatal("mismatched velocity topology was not refused by the probe", attempt, err)
		}
	}
}
