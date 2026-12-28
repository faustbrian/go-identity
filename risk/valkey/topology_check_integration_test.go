//go:build integration

package valkey

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// topologyOwner builds an owner for one task-owned TLS endpoint and counts its
// dials, so the probe's connection use is observable.
func topologyOwner(t *testing.T, endpoint, caEnv, passwordEnv, topology string, clusterHosts ...string) (VelocityRecovery, *atomic.Int32) {
	t.Helper()
	if !strings.HasPrefix(endpoint, "rediss://localhost:") {
		t.Fatal("loopback TLS endpoint required", topology)
	}
	read := func(name string) []byte {
		data, err := os.ReadFile(os.Getenv(name))
		if err != nil || len(data) == 0 || len(data) > 16384 {
			t.Fatal("bounded fixture input required", name)
		}
		return data
	}
	credential, err := NewCredential("default", bytes.TrimSpace(read(passwordEnv)))
	if err != nil {
		t.Fatal(err)
	}
	var unique [16]byte
	if _, err := rand.Read(unique[:]); err != nil {
		t.Fatal(err)
	}
	policy, keys, _ := commandFixture(t, 9, 8)
	var hosts []string
	if routedClusterTopology(topology) {
		hosts = clusterHosts
	}
	owner, err := NewVelocityRecovery(VelocityRecoveryConfig{Namespace: "topology-" + hex.EncodeToString(unique[:]), ReplaySecret: bytes.Repeat([]byte{7}, 32), Policy: policy, Keys: keys, Endpoint: endpoint, TLS: &tls.Config{ServerName: "localhost", MinVersion: tls.VersionTLS12}, TrustPEM: read(caEnv), Credential: credential, Timeout: 2 * time.Second, PoolSize: 2, Topology: topology, ClusterHosts: hosts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = owner.Close(ctx)
	})
	dials := new(atomic.Int32)
	transport := owner.state.transport
	dial := transport.dial
	transport.dial = func(ctx context.Context, address string) (net.Conn, error) {
		dials.Add(1)
		return dial(ctx, address)
	}
	return owner, dials
}

// A standalone profile pointed at a primary with a replica is refused by one
// probe, before any operation, and the owner is not retired.
func TestCheckTopologyLiveValkey(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	replicated := os.Getenv("VALKEY_TLS_ENDPOINT")
	standalone := os.Getenv("VALKEY_TLS_STANDALONE_ENDPOINT")

	wrong, dials := topologyOwner(t, replicated, "VALKEY_TLS_CA_FILE", "VALKEY_TLS_PASSWORD_FILE", TopologyStandalone)
	err := wrong.CheckTopology(ctx)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "does not match the standalone profile") || dials.Load() != 1 {
		t.Fatal("standalone profile against a replicated primary was not refused once", err, dials.Load())
	}
	transport := wrong.state.transport
	transport.mu.Lock()
	retired, baseline := transport.continuityLost, transport.boot
	transport.mu.Unlock()
	if retired || baseline != "" {
		t.Fatal("the probe retired the owner or froze its baseline")
	}
	// A readiness poll inside the interval reuses the result: no new probe.
	if again := wrong.CheckTopology(ctx); again == nil || again.Error() != err.Error() || dials.Load() != 1 {
		t.Fatal("repeated readiness poll probed the endpoint again", again, dials.Load())
	}

	right, rightDials := topologyOwner(t, replicated, "VALKEY_TLS_CA_FILE", "VALKEY_TLS_PASSWORD_FILE", TopologyReplicatedPrimary)
	if err := right.CheckTopology(ctx); err != nil || rightDials.Load() != 1 {
		t.Fatal("replicated profile against its primary was refused", err)
	}
	single, singleDials := topologyOwner(t, standalone, "VALKEY_TLS_STANDALONE_CA_FILE", "VALKEY_TLS_STANDALONE_PASSWORD_FILE", TopologyStandalone)
	if err := single.CheckTopology(ctx); err != nil || singleDials.Load() != 1 {
		t.Fatal("standalone profile against a standalone primary was refused", err)
	}
	// The caller's own cancellation is its result, never a cached verdict.
	canceled, stop := context.WithCancel(ctx)
	stop()
	fresh, freshDials := topologyOwner(t, standalone, "VALKEY_TLS_STANDALONE_CA_FILE", "VALKEY_TLS_STANDALONE_PASSWORD_FILE", TopologyStandalone)
	if err := fresh.CheckTopology(canceled); !errors.Is(err, context.Canceled) || freshDials.Load() != 0 {
		t.Fatal("canceled probe dialed or cached", err)
	}
	if err := fresh.CheckTopology(ctx); err != nil || freshDials.Load() != 1 {
		t.Fatal("probe after a canceled call did not run", err)
	}
}
