package valkey

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

func replicatedPrimaryInfo() string {
	return "run_id:" + strings.Repeat("b", 40) + "\r\nmaxmemory_policy:noeviction\r\nrole:master\r\nconnected_slaves:1\r\nmaster_replid:" + strings.Repeat("c", 40) + "\r\nmaster_repl_offset:123\r\nmaster_failover_state:no-failover\r\nslave0:ip=127.0.0.1,port=6380,state=online,offset=123,lag=0,type=replica\r\nevicted_keys:0\r\n"
}

func TestReplicatedPrimaryPublicSelection(t *testing.T) {
	f := newConfirmationFixture(t, 0)
	c := f.owner.transport.config
	client := c.tls.Clone()
	client.RootCAs = nil
	credential, err := NewCredential("default", []byte("fixture-password"))
	if err != nil {
		t.Fatal(err)
	}
	config := VelocityRecoveryConfig{Namespace: f.owner.layout.namespace, ReplaySecret: f.owner.layout.secret, Policy: f.owner.layout.policy, Keys: f.owner.layout.keys, Endpoint: c.endpoint, TLS: client, TrustPEM: f.wire.trustPEM, Credential: credential, Timeout: c.timeout, PoolSize: c.poolSize, Topology: "replicated-primary"}
	owner, err := NewVelocityRecovery(config)
	if err != nil {
		t.Fatal("explicit replicated-primary profile rejected", err)
	}
	t.Cleanup(func() { _ = owner.Close(context.Background()) })
	if _, _, err := owner.PrimaryAuthorities(); err != nil {
		t.Fatal("selected owner lacks original paired authority graph", err)
	}
	for _, topology := range []string{"", "replicated", "cluster-auto", "sentinel"} {
		config.Topology = topology
		if _, err := NewVelocityRecovery(config); !errors.Is(err, risk.ErrInvalidPolicy) {
			t.Fatal("unimplemented topology silently approximated", topology, err)
		}
	}
}

func TestReplicatedPrimaryProfileUsesExactServerFacts(t *testing.T) {
	base := replicatedPrimaryInfo()
	for _, tc := range []struct {
		name, info string
		valid      bool
	}{
		{"online", base, true},
		{"one_second_ack", strings.Replace(base, "lag=0", "lag=1", 1), true},
		{"lagging", strings.Replace(base, "lag=0", "lag=2", 1), false},
		{"not_online", strings.Replace(base, "state=online", "state=send_bulk", 1), false},
		{"transfer_channel", strings.Replace(base, "type=replica", "type=main-channel", 1), false},
		{"replica_role", strings.Replace(base, "role:master", "role:slave", 1), false},
		{"replica_lost", strings.Replace(base, "connected_slaves:1", "connected_slaves:0", 1), false},
		{"extra_replica", strings.Replace(base, "connected_slaves:1", "connected_slaves:2", 1), false},
		{"failover", strings.Replace(base, "master_failover_state:no-failover", "master_failover_state:waiting-for-sync", 1), false},
		{"missing_lineage", strings.Replace(base, "master_replid:"+strings.Repeat("c", 40)+"\r\n", "", 1), false},
		{"zero_lineage", strings.Replace(base, strings.Repeat("c", 40), strings.Repeat("0", 40), 1), false},
		{"future_offset", strings.Replace(base, "offset=123", "offset=124", 1), false},
		{"malformed_lag", strings.Replace(base, "lag=0", "lag=00", 1), false},
		{"duplicate_replica", base + "slave0:state=online\r\n", false},
		{"evicting", strings.Replace(base, "noeviction", "allkeys-lru", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newScriptDB()
			db.info = tc.info
			reply := runRecoveryScript(t, db, nativeProfileScript, nil, []string{"replicated-primary"})
			if (reply[0] != "unavailable") != tc.valid || db.writes != 0 {
				t.Fatal("replicated profile classification or read-only ownership changed", reply[0])
			}
			if tc.valid && !reflect.DeepEqual(reply, []string{strings.Repeat("b", 40), "0", strings.Repeat("c", 40)}) {
				t.Fatal("original run, eviction or replication lineage missing")
			}
		})
	}
}

func TestReplicatedPrimaryWaitsOnOriginalAtomicConnection(t *testing.T) {
	plan, _, _ := nativePlan(t)
	var effects, waits atomic.Int32
	transport, fixture := nativeFixture(t, func(request []string) string {
		if request[0] == "WAIT" {
			if effects.Load() != waits.Load()+1 || len(request) != 3 || request[1] != "1" {
				t.Error("replica acknowledgement not after one original effect")
			}
			millis, err := strconv.Atoi(request[2])
			if err != nil || millis < 1 || millis > 1000 {
				t.Error("replica wait escaped original bounded deadline")
			}
			waits.Add(1)
			return ":1\r\n"
		}
		effects.Add(1)
		if request[0] != "EVAL" || request[2] != strconv.Itoa(len(plan.keys)) {
			t.Error("atomic decision split across native commands")
		}
		return nativeArray([]string{"unavailable", plan.fingerprint})
	})
	transport.config.topology = "replicated-primary"
	transport.slots = make(chan *nativeConnection, 1)
	transport.slots <- nil
	fixture.profileReply = func() string { return nativeArray([]string{strings.Repeat("b", 40), "0", strings.Repeat("c", 40)}) }
	for range 2 {
		if _, err := transport.execute(t.Context(), plan); err != nil {
			t.Fatal("same-connection replicated operation denied", err)
		}
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if effects.Load() != 2 || waits.Load() != 2 || fixture.dials != 1 || fixture.profiles != 4 {
		t.Fatal("replicated decision retried, rerouted or omitted a continuity check")
	}
	wrong := plan
	wrong.keys = append([]string(nil), plan.keys...)
	wrong.keys[len(wrong.keys)-1] = "irv2:{foreign}:counter"
	if _, err := transport.execute(t.Context(), wrong); !errors.Is(err, risk.ErrInvalidCounterCommand) || len(fixture.requests) != 4 {
		t.Fatal("cross-slot construction reached native IO", err)
	}
}

func TestReplicatedPrimaryLostAcknowledgementPreservesKnownCommit(t *testing.T) {
	for _, acknowledgement := range []string{":0\r\n", "", ":2\r\n", "+OK\r\n"} {
		t.Run(strconv.Quote(acknowledgement), func(t *testing.T) {
			plan, dispatcher, coordinator := nativePlan(t)
			command := prepareFixture(t, coordinator, "tenant", "attempt", "192.0.2.1")
			b := command.Bindings()
			reply := []string{"committed", b.Fingerprint, strconv.FormatInt(b.PreparedAt.UnixMicro(), 10)}
			for _, target := range b.Targets {
				reply = append(reply, string(target.Dimension), "1", reply[2], strconv.FormatInt(b.PreparedAt.Add(b.Window).UnixMicro(), 10))
			}
			var effects atomic.Int32
			transport, fixture := nativeFixture(t, func(request []string) string {
				if request[0] == "WAIT" {
					return acknowledgement
				}
				effects.Add(1)
				return nativeArray(reply)
			})
			transport.config.topology = "replicated-primary"
			fixture.profileReply = func() string { return nativeArray([]string{strings.Repeat("b", 40), "0", strings.Repeat("c", 40)}) }
			dispatcher.execute = transport.execute
			result, err := dispatcher.mutate(t.Context(), command, [16]byte{1}, plan.expected)
			outcome, snapshot, declarationErr := result.Declaration(command)
			if err == nil || declarationErr != nil || outcome != risk.CounterCommitted || len(snapshot) != len(b.Targets) || !snapshot[0].ObservedAt.Equal(b.PreparedAt) {
				t.Fatal("replication uncertainty erased known commit or granted admission", outcome, err, declarationErr)
			}
			if _, err := transport.execute(t.Context(), plan); err == nil || effects.Load() != 1 {
				t.Fatal("lost replica custody healed or resent original mutation")
			}
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			if fixture.dials != 1 {
				t.Fatal("terminal replica loss opened another native connection")
			}
		})
	}
}

func TestReplicatedPrimaryNeverRebindsOriginalLineage(t *testing.T) {
	for _, loss := range []string{"boot", "evictions", "lineage", "role_lag_or_link"} {
		t.Run(loss, func(t *testing.T) {
			plan, _, _ := nativePlan(t)
			var changed atomic.Bool
			transport, fixture := nativeFixture(t, func(request []string) string {
				if request[0] == "WAIT" {
					return ":1\r\n"
				}
				return nativeArray([]string{"unavailable", plan.fingerprint})
			})
			transport.config.topology = "replicated-primary"
			fixture.profileReply = func() string {
				values := []string{strings.Repeat("b", 40), "0", strings.Repeat("c", 40)}
				if changed.Load() {
					switch loss {
					case "boot":
						values[0] = strings.Repeat("d", 40)
					case "evictions":
						values[1] = "1"
					case "lineage":
						values[2] = strings.Repeat("d", 40)
					default:
						return nativeArray([]string{"unavailable", ""})
					}
				}
				return nativeArray(values)
			}
			if _, err := transport.execute(t.Context(), plan); err != nil {
				t.Fatal("original replicated profile denied", err)
			}
			changed.Store(true)
			if _, err := transport.execute(t.Context(), plan); err == nil {
				t.Fatal("changed native replica continuity admitted")
			}
			fixture.mu.Lock()
			dialsAfterLoss := fixture.dials
			fixture.mu.Unlock()
			changed.Store(false)
			if _, err := transport.execute(t.Context(), plan); err == nil {
				t.Fatal("original metadata returning renewed replica continuity")
			}
			fixture.mu.Lock()
			defer fixture.mu.Unlock()
			if len(fixture.requests) != 2 || fixture.dials != dialsAfterLoss {
				t.Fatal("continuity loss dispatched another effect, WAIT or connection")
			}
		})
	}
}

func TestReplicatedPrimaryQueuedCallerCannotDialAfterWaitLoss(t *testing.T) {
	plan, dispatcher, coordinator := nativePlan(t)
	command := prepareFixture(t, coordinator, "tenant", "attempt", "192.0.2.1")
	binding := command.Bindings()
	committed := []string{"committed", binding.Fingerprint, strconv.FormatInt(binding.PreparedAt.UnixMicro(), 10)}
	var expectedSnapshot []risk.Counter
	for _, target := range binding.Targets {
		committed = append(committed, string(target.Dimension), "1", committed[2], strconv.FormatInt(binding.PreparedAt.Add(binding.Window).UnixMicro(), 10))
		expectedSnapshot = append(expectedSnapshot, risk.Counter{Kind: string(target.Dimension), Value: 1, ObservedAt: binding.PreparedAt, WindowStartedAt: binding.PreparedAt, WindowExpiresAt: binding.PreparedAt.Add(binding.Window)})
	}
	waitEntered, releaseWait := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(releaseWait) }) }
	defer unblock()
	var effects, waits atomic.Int32
	transport, fixture := nativeFixture(t, func(request []string) string {
		if request[0] == "WAIT" {
			if waits.Add(1) == 1 {
				close(waitEntered)
				<-releaseWait
			}
			return ":0\r\n"
		}
		effects.Add(1)
		return nativeArray(committed)
	})
	transport.config.topology = TopologyReplicatedPrimary
	transport.config.timeout = 2 * time.Second
	transport.slots = make(chan *nativeConnection, 1)
	transport.slots <- nil
	fixture.profileReply = func() string { return nativeArray([]string{strings.Repeat("b", 40), "0", strings.Repeat("c", 40)}) }
	dispatcher.execute = transport.execute
	type result struct {
		value risk.CounterResult
		err   error
	}
	first := make(chan result, 1)
	go func() {
		value, err := dispatcher.mutate(t.Context(), command, [16]byte{1}, plan.expected)
		first <- result{value, err}
	}()
	select {
	case <-waitEntered:
	case <-time.After(time.Second):
		t.Fatal("original effect never reached its held replica acknowledgement")
	}
	second := make(chan error, 1)
	go func() { _, err := transport.execute(t.Context(), plan); second <- err }()
	// active includes the slot holder and admitted caller waiting for that slot.
	// Observe the second caller past entry admission before retiring the first.
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		transport.mu.Lock()
		active := transport.active
		transport.mu.Unlock()
		if active == 2 {
			break
		}
		select {
		case <-deadline.C:
			t.Fatal("second caller never queued behind the original single slot")
		case <-tick.C:
		}
	}
	unblock()
	original := <-first
	if original.err == nil {
		t.Fatal("missing replica acknowledgement granted original admission")
	}
	outcome, snapshot, err := original.value.Declaration(command)
	if err != nil || outcome != risk.CounterCommitted || !reflect.DeepEqual(snapshot, expectedSnapshot) {
		t.Fatal("queued retirement erased or renewed original committed effect", outcome, err)
	}
	if err := <-second; !errors.Is(err, errNativeContinuity) {
		t.Fatal("queued caller did not preserve terminal continuity loss", err)
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if fixture.dials != 1 || effects.Load() != 1 || waits.Load() != 1 || len(fixture.requests) != 2 {
		t.Fatal("queued caller opened a new connection or dispatched after terminal WAIT loss", fixture.dials, effects.Load(), waits.Load())
	}
}

// replicatedWaitFixture blocks the first WAIT until the caller's context is
// done, then answers it with wait; later WAITs acknowledge.
func replicatedWaitFixture(t *testing.T, wait func() string) (*nativeTransport, *nativeWireFixture, chan struct{}) {
	t.Helper()
	entered := make(chan struct{}, 1)
	var waits atomic.Int32
	transport, fixture := nativeFixture(t, func(request []string) string {
		if request[0] == "WAIT" {
			if waits.Add(1) == 1 {
				entered <- struct{}{}
				return wait()
			}
			return ":1\r\n"
		}
		return nativeArray([]string{"current", "read-only"})
	})
	transport.config.topology = "replicated-primary"
	fixture.profileReply = func() string { return nativeArray([]string{strings.Repeat("b", 40), "0", strings.Repeat("c", 40)}) }
	return transport, fixture, entered
}

func replicatedRetired(transport *nativeTransport) bool {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	return transport.continuityLost
}

// (c) A read-only script has no write for WAIT to prove. One caller cancelling
// during its WAIT is that caller's outcome and keeps the owner for others.
func TestReplicatedPrimaryCancelledReadOnlyWaitKeepsOwner(t *testing.T) {
	plan, _, _ := nativePlan(t)
	release := make(chan struct{})
	defer close(release)
	transport, fixture, entered := replicatedWaitFixture(t, func() string { <-release; return "" })
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-entered; cancel() }()
	if _, err := transport.executeReadOnlyScript(ctx, "return {'current','read-only'}", []string{plan.keys[0]}, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled read-only WAIT did not return the caller's own cancellation", err)
	}
	if replicatedRetired(transport) {
		t.Fatal("one caller's cancelled read-only WAIT retired the shared owner")
	}
	values, err := transport.executeReadOnlyScript(t.Context(), "return {'current','read-only'}", []string{plan.keys[0]}, nil)
	if err != nil || !reflect.DeepEqual(values, []string{"current", "read-only"}) {
		t.Fatal("later caller denied after an unrelated read-only cancellation", err)
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	if fixture.dials != 2 {
		t.Fatal("cancelled connection was reused instead of replaced", fixture.dials)
	}
}

// (b) After a script that can write, a cancelled WAIT leaves the write's
// replication unproven, so it retires the owner as any other WAIT failure.
func TestReplicatedPrimaryCancelledWriteWaitRetiresOwner(t *testing.T) {
	plan, _, _ := nativePlan(t)
	release := make(chan struct{})
	defer close(release)
	transport, _, entered := replicatedWaitFixture(t, func() string { <-release; return "" })
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-entered; cancel() }()
	if _, err := transport.executeScript(ctx, "return {'current','read-only'}", []string{plan.keys[0]}, nil); err == nil {
		t.Fatal("cancelled WAIT after a possible write granted success")
	}
	if !replicatedRetired(transport) {
		t.Fatal("cancelled WAIT after a possible write kept the owner")
	}
	if _, err := transport.executeReadOnlyScript(t.Context(), "return {'current','read-only'}", []string{plan.keys[0]}, nil); err == nil {
		t.Fatal("retired owner served a later read")
	}
}

// (a) A lagging replica's :0 that arrives after the shared deadline must still
// retire the owner after a mutation; the deadline is not the caller's excuse.
func TestReplicatedPrimaryLateZeroAfterMutationRetiresOwner(t *testing.T) {
	plan, _, _ := nativePlan(t)
	transport, _, _ := replicatedWaitFixture(t, func() string { time.Sleep(300 * time.Millisecond); return ":0\r\n" })
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	if _, err := transport.execute(ctx, plan); err == nil {
		t.Fatal("mutation without replica acknowledgement granted success")
	}
	if !replicatedRetired(transport) {
		t.Fatal("late :0 after the shared deadline kept the owner after a mutation")
	}
}

// A write-capable EVAL whose reply is lost may have committed without any
// replica acknowledgement. The owner must retire, so the later read-only
// pending-recovery read cannot admit that unacknowledged attempt.
func TestReplicatedPrimaryLostWriteReplyDeniesPendingRecoveryRead(t *testing.T) {
	plan, _, _ := nativePlan(t)
	var effects atomic.Int32
	transport, fixture := nativeFixture(t, func(request []string) string {
		if request[0] == "WAIT" {
			return ":1\r\n"
		}
		if effects.Add(1) == 1 {
			return "" // the mutation's reply is lost after the server ran it
		}
		return nativeArray([]string{"committed", plan.fingerprint})
	})
	transport.config.topology = "replicated-primary"
	fixture.profileReply = func() string { return nativeArray([]string{strings.Repeat("b", 40), "0", strings.Repeat("c", 40)}) }
	if _, err := transport.execute(t.Context(), plan); err == nil {
		t.Fatal("lost mutation reply granted success")
	}
	if !replicatedRetired(transport) {
		t.Fatal("lost write-capable reply kept the replicated owner")
	}
	if _, err := transport.executeReadOnlyScript(t.Context(), pendingRecoveryScript, plan.keys[:2], []string{"marker", plan.fingerprint, "1"}); err == nil || effects.Load() != 1 {
		t.Fatal("pending-recovery read reached the server after an unacknowledged write")
	}
}
