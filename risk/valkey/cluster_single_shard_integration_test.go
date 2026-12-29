//go:build integration

package valkey

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The repository's valkey-tls-cluster harness supplies exactly this task's
// all-slot primary and its empty primary peer (VALKEY_TLS_PEER_ENDPOINT).
// Primary custody remains simulated in the shared public native admission
// fixture, not PostgreSQL/Reference proof.
func TestClusterSingleShardLiveValkey(t *testing.T) {
	skipUnderMutation(t)
	testOwnedCurrentAdmissionLiveValkey(t, TopologyClusterSingleShard)
}

func testClusterSingleShardLiveLoss(t *testing.T, original *nativeTransport, probe string) {
	t.Helper()
	endpoint := os.Getenv("VALKEY_TLS_PEER_ENDPOINT")
	if !strings.HasPrefix(endpoint, "rediss://localhost:") || endpoint == original.config.endpoint {
		t.Fatal("distinct task-owned empty cluster peer required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	open := func(endpoint string) (*nativeTransport, *nativeConnection) {
		t.Helper()
		config := original.config
		config.endpoint = endpoint
		transport, err := newNativeTransport(config)
		if err != nil {
			t.Fatal("invalid private cluster fixture transport", err)
		}
		t.Cleanup(func() { _ = transport.close(context.Background()) })
		cell, err := transport.open(ctx)
		if err != nil {
			t.Fatal("cluster fixture management connection unavailable", err)
		}
		t.Cleanup(cell.close)
		return transport, cell
	}
	_, primary := open(original.config.endpoint)
	_, peer := open(endpoint)
	// These are explicit management connections to the task-owned fixture only.
	// They bypass profile admission and cannot issue primary custody or health.
	command := func(cell *nativeConnection, fields ...string) []byte {
		t.Helper()
		wire, err := encodeNativeRequests([][]string{fields})
		if err != nil || writeNativeRequest(cell.secured, wire) != nil {
			t.Fatal("private cluster control request failed")
		}
		frame, err := readNativeFrame(cell.reader)
		if err != nil {
			t.Fatal("private cluster control acknowledgement unavailable")
		}
		return frame
	}
	ok := func(cell *nativeConnection, fields ...string) {
		t.Helper()
		if !bytes.Equal(command(cell, fields...), []byte("+OK\r\n")) {
			t.Fatal("private cluster control was not acknowledged")
		}
	}
	id := func(cell *nativeConnection) string {
		t.Helper()
		value, rest, err := nativeString(command(cell, "CLUSTER", "MYID"))
		if err != nil || len(rest) != 0 || !lowerHex(value, 40) {
			t.Fatal("private cluster node identity unavailable")
		}
		return value
	}
	primaryID, peerID := id(primary), id(peer)
	kind, slot, rest, err := nativeHeader(command(primary, "CLUSTER", "KEYSLOT", probe))
	if err != nil || kind != ':' || slot < 0 || slot > 16383 || len(rest) != 0 {
		t.Fatal("private cluster key slot unavailable")
	}
	redirect := func(cell *nativeConnection, prefix string) {
		t.Helper()
		frame := command(cell, "EVAL", "redis.call('SET',KEYS[1],'unexpected','PX',10000); return {'unexpected','effect'}", "1", probe)
		if !bytes.HasPrefix(frame, []byte(prefix)) {
			t.Fatal("real cluster did not produce the expected redirect class")
		}
		if _, err := nativeStringArray(frame); !errors.Is(err, ErrOutcomeUnknown) {
			t.Fatal("real redirect frame did not remain redacted unknown")
		}
	}
	redirect(peer, "-MOVED ")
	ok(peer, "CLUSTER", "SETSLOT", strconv.Itoa(slot), "IMPORTING", primaryID)
	ok(primary, "CLUSTER", "SETSLOT", strconv.Itoa(slot), "MIGRATING", peerID)
	redirect(primary, "-ASK ")
	if _, err := original.executeScript(ctx, "return {'unexpected','admission'}", []string{probe}, nil); err == nil {
		t.Fatal("real migration granted native admission")
	}
	ok(primary, "CLUSTER", "SETSLOT", strconv.Itoa(slot), "STABLE")
	ok(peer, "CLUSTER", "SETSLOT", strconv.Itoa(slot), "STABLE")
	if _, err := original.executeScript(ctx, "return {'unexpected','admission'}", []string{probe}, nil); err == nil {
		t.Fatal("restored cluster metadata healed retired original custody")
	}
	// Separate unactivated observations isolate epoch/reset detection. They do
	// not replace the original graph or grant a native/public recovery receipt.
	observe := func() *nativeTransport {
		t.Helper()
		config := original.config
		transport, err := newNativeTransport(config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = transport.close(context.Background()) })
		if _, err := transport.executeScript(ctx, "return {'profile','observed'}", nil, nil); err != nil {
			t.Fatal("current cluster profile unavailable before controlled loss", err)
		}
		return transport
	}
	epochObserver := observe()
	// The valkey-tls-cluster harness fixes the primary's config epoch below the
	// peer's, so BUMPEPOCH on the primary always advances both of its epochs.
	if epochObserver.clusterConfigEpoch != "1" || epochObserver.clusterCurrentEpoch != "2" {
		t.Fatal("harness did not fix primary config epoch 1 below current epoch 2")
	}
	if frame := command(primary, "CLUSTER", "BUMPEPOCH"); !bytes.Equal(frame, []byte("+BUMPED 3\r\n")) {
		t.Fatal("private cluster primary epoch did not advance to 3")
	}
	if _, err := epochObserver.executeScript(ctx, "return {'unexpected','epoch'}", nil, nil); err == nil {
		t.Fatal("changed current/config epoch rebound native admission")
	}
	resetObserver := observe()
	oldID := resetObserver.clusterNodeID
	ok(primary, "FLUSHALL")
	ok(primary, "CLUSTER", "RESET", "HARD")
	if id(primary) == oldID {
		t.Fatal("private hard reset did not change actual node identity")
	}
	if _, err := resetObserver.executeScript(ctx, "return {'unexpected','reset'}", nil, nil); err == nil || !resetObserver.continuityLost || resetObserver.clusterNodeID != oldID {
		t.Fatal("hard reset admitted or replaced original native identity", err)
	}
}
