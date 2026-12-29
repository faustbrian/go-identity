//go:build integration

package valkey

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// The repository's valkey-tls harness supplies exactly this task's primary and
// replica. Primary custody remains the original test double in the shared
// admission fixture; this is real native topology, not PostgreSQL proof.
func TestReplicatedPrimaryLiveValkey(t *testing.T) {
	skipUnderMutation(t)
	testOwnedCurrentAdmissionLiveValkey(t, TopologyReplicatedPrimary)
}

func testReplicatedPrimaryLiveLoss(t *testing.T, primary *nativeTransport, probe string) {
	t.Helper()
	endpoint := os.Getenv("VALKEY_TLS_REPLICA_ENDPOINT")
	if !strings.HasPrefix(endpoint, "rediss://localhost:") || endpoint == primary.config.endpoint {
		t.Fatal("distinct task-owned TLS replica endpoint required")
	}
	config := primary.config
	config.endpoint = endpoint
	replica, err := newNativeTransport(config)
	if err != nil {
		t.Fatal("disposable replica transport invalid", err)
	}
	t.Cleanup(func() { _ = replica.close(context.Background()) })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	// This explicit fixture-only management connection never passes native
	// profile admission or confers health. Detach only the harness-owned replica.
	cell, err := replica.open(ctx)
	if err != nil {
		t.Fatal("disposable replica management connection unavailable", err)
	}
	defer cell.close()
	wire, err := encodeNativeRequests([][]string{{"REPLICAOF", "NO", "ONE"}})
	if err != nil || writeNativeRequest(cell.secured, wire) != nil {
		t.Fatal("disposable replica detachment request failed")
	}
	frame, err := readNativeFrame(cell.reader)
	if err != nil || !bytes.Equal(frame, []byte("+OK\r\n")) {
		t.Fatal("disposable replica detachment was not acknowledged")
	}
	// A new expiring fixture write cannot be acknowledged by the now-detached
	// replica, even if the primary has not processed its disconnect yet. A full
	// effect reply may survive, but the operation must not grant usable success.
	values, err := primary.executeScript(ctx, "redis.call('SET',KEYS[1],'probe','PX',10000); return {'recorded','probe'}", []string{probe}, nil)
	if err == nil {
		t.Fatal("replica loss granted positive native admission")
	}
	if len(values) != 0 && (len(values) != 2 || values[0] != "recorded" || values[1] != "probe") {
		t.Fatal("replica loss changed attributable effect reply")
	}
	primary.mu.Lock()
	lost := primary.continuityLost
	primary.mu.Unlock()
	if !lost {
		t.Fatal("observed replica loss did not retire original continuity")
	}
	if _, err := primary.executeScript(ctx, "return {'unexpected','admission'}", []string{probe}, nil); err == nil {
		t.Fatal("retired owner reconnected or adopted the promoted replica")
	}
}
