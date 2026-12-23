package valkey

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

func topologyTestTransport(t *testing.T, dial func(context.Context, string) (net.Conn, error)) *nativeTransport {
	t.Helper()
	validTLS, _ := nativeTLSFixture(t)
	credential, _ := newNativeCredential("default", []byte("fixture-password"))
	transport, err := newNativeTransport(nativeTransportConfig{endpoint: "rediss://valkey.test:6379", tls: validTLS, credential: credential, timeout: time.Second, poolSize: 2, topology: "standalone"})
	if err != nil {
		t.Fatal(err)
	}
	transport.dial = dial
	t.Cleanup(func() { _ = transport.close(context.Background()) })
	return transport
}

// A result is reused below the interval and re-probed at or after it.
func TestCheckTopologyReusesResultForInterval(t *testing.T) {
	dials := new(atomic.Int32)
	transport := topologyTestTransport(t, func(context.Context, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("synthetic dial failure")
	})
	start := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	at := start
	now := func() time.Time { return at }
	for _, step := range []struct {
		offset time.Duration
		dials  int32
	}{{0, 1}, {topologyProbeInterval - time.Nanosecond, 1}, {topologyProbeInterval, 2}, {topologyProbeInterval + time.Second, 2}, {2 * topologyProbeInterval, 3}} {
		at = start.Add(step.offset)
		if err := transport.checkTopology(t.Context(), now); !errors.Is(err, ErrUnavailable) || dials.Load() != step.dials {
			t.Fatal("probe cache interval wrong", step.offset, err, dials.Load())
		}
	}
}

// Close cancels a probe stuck in its dial and joins it promptly.
func TestCloseStopsProbeInFlight(t *testing.T) {
	entered := make(chan struct{})
	transport := topologyTestTransport(t, func(ctx context.Context, _ string) (net.Conn, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	done := make(chan error, 1)
	go func() { done <- transport.checkTopology(context.Background(), time.Now) }()
	<-entered
	closed := make(chan error, 1)
	go func() { closed <- transport.close(context.Background()) }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal("close failed while a probe was in flight", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("close did not stop the in-flight probe promptly")
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) && !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
			t.Fatal("canceled probe returned an unexpected result", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("in-flight probe did not return after close")
	}
	if err := transport.checkTopology(context.Background(), time.Now); !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
		t.Fatal("closed owner probed", err)
	}
}

// The shared validation rejects exactly what the owner's profile check
// rejects, for every topology.
func TestParseProfileStructure(t *testing.T) {
	boot, other := strings.Repeat("a", 40), strings.Repeat("b", 40)
	zero := strings.Repeat("0", 40)
	for name, tc := range map[string]struct {
		topology string
		values   []string
		ok       bool
	}{
		"standalone":            {TopologyStandalone, []string{boot, "7"}, true},
		"refusal":               {TopologyStandalone, []string{"unavailable", ""}, false},
		"zero boot":             {TopologyStandalone, []string{zero, "7"}, false},
		"padded evictions":      {TopologyStandalone, []string{boot, "07"}, false},
		"short reply":           {TopologyReplicatedPrimary, []string{boot, "0"}, false},
		"replicated":            {TopologyReplicatedPrimary, []string{boot, "0", other}, true},
		"zero replication":      {TopologyReplicatedPrimary, []string{boot, "0", zero}, false},
		"cluster":               {TopologyClusterSingleShard, []string{boot, "0", other, "3", "2"}, true},
		"own epoch above":       {TopologyClusterSingleShard, []string{boot, "0", other, "2", "3"}, false},
		"non-canonical epoch":   {TopologyClusterSingleShard, []string{boot, "0", other, "03", "2"}, false},
		"zero cluster node":     {TopologyClusterSingleShard, []string{boot, "0", zero, "3", "2"}, false},
		"standalone wrong size": {TopologyStandalone, []string{boot, "0", other}, false},
	} {
		if _, ok := parseProfile(tc.topology, tc.values); ok != tc.ok {
			t.Fatal("profile structure misjudged", name)
		}
	}
}
