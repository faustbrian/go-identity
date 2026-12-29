package valkey

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// Recorded history is admitted only under the policy version that recorded
// it or a later one, with the profile's own window and limit.
func TestAdmitsRecordedRefusesAFutureVersionAlone(t *testing.T) {
	p, keys, c := commandFixture(t, 9)
	layout, err := newCommandLayout("native-test", bytes.Repeat([]byte{1}, 32), p, keys)
	if err != nil {
		t.Fatal(err)
	}
	original := prepareFixture(t, c, "tenant", "recorded-version", "192.0.2.1").Bindings()
	if err := layout.admitsRecorded(original); err != nil {
		t.Fatal("the recorded binding was refused", err)
	}
	future := original
	future.PolicyVersion++
	if layout.admitsRecorded(future) == nil {
		t.Fatal("history from a later policy version was admitted")
	}
	longer := original
	longer.Window += time.Minute
	if layout.admitsRecorded(longer) == nil {
		t.Fatal("history with another window was admitted")
	}
}

// A routed shard's epoch continuity needs both epochs to be integers: an
// unset baseline or an overflowing current epoch is no continuity.
func TestRoutedShardContinuityNeedsParsableEpochs(t *testing.T) {
	for _, tc := range []struct{ baseline, current string }{{"", "4"}, {"3", "18446744073709551616"}} {
		transport := &nativeTransport{config: nativeTransportConfig{topology: TopologyCluster}, clusterCurrentEpoch: tc.baseline}
		if transport.currentEpochContinuous(tc.current) {
			t.Fatal("an unparsable epoch kept continuity", tc.baseline, tc.current)
		}
	}
}

// The dispatcher accepts its ten-second maximum timeout.
func TestMutationDispatcherAcceptsTheMaximumTimeout(t *testing.T) {
	db := newScriptDB()
	p, keys, c := commandFixture(t, 9)
	layout, err := newCommandLayout("native-test", bytes.Repeat([]byte{1}, 32), p, keys)
	if err != nil {
		t.Fatal(err)
	}
	owner := mutationDispatcher{layout: layout, timeout: 10 * time.Second, execute: func(_ context.Context, plan commandPlan) ([]string, error) { return db.run(t, plan), nil }}
	command := prepareFixture(t, c, "tenant", "maximum-timeout", "192.0.2.1")
	plan, err := layout.prepare(command, [16]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	db.strings[plan.keys[0]] = confirmedHealthFixture(plan, db.now)
	if _, err := owner.mutate(context.Background(), command, [16]byte{1}, dispatchFixtureMarker()); err != nil {
		t.Fatal("the ten-second dispatcher timeout was refused", err)
	}
}
