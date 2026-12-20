package valkey

import (
	"bytes"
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
	"github.com/faustbrian/go-identity/risk/internal/velocity"
)

func TestPendingRecoveryScriptReadsOnlyExactCompleteOriginalReceipt(t *testing.T) {
	for _, mode := range []string{"commit", "absent", "pending", "foreign_fingerprint", "foreign_marker", "expired_marker", "wrong_type", "oversized", "incomplete"} {
		t.Run(mode, func(t *testing.T) {
			policy, keys, coordinator := commandFixture(t, 9, 8)
			layout, err := newCommandLayout("pending-recovery", bytes.Repeat([]byte{1}, 32), policy, keys)
			if err != nil {
				t.Fatal(err)
			}
			command := prepareFixture(t, coordinator, "tenant", "original", "192.0.2.1")
			plan, err := layout.prepare(command, [16]byte{1})
			if err != nil {
				t.Fatal(err)
			}
			db := newScriptDB()
			marker := confirmedHealthFixture(plan, db.now)
			db.strings[plan.keys[0]] = marker
			original := db.run(t, plan)
			if original[0] != "committed" {
				t.Fatal("fixture did not produce native commit")
			}
			switch mode {
			case "absent":
				delete(db.strings, plan.keys[1])
			case "pending":
				db.strings[plan.keys[1]] = plan.fingerprint + "|pending"
			case "foreign_fingerprint":
				db.strings[plan.keys[1]] = strings.Repeat("a", 64) + "|" + strings.SplitN(db.strings[plan.keys[1]], "|", 2)[1]
			case "foreign_marker":
				db.strings[plan.keys[0]] = strings.Replace(marker, "confirmed|", "published|", 1)
			case "expired_marker":
				fields := strings.Split(marker, "|")
				db.now, _ = strconv.ParseInt(fields[4], 10, 64)
			case "wrong_type":
				delete(db.strings, plan.keys[1])
				db.hashes[plan.keys[1]] = map[string]string{"bad": "record"}
			case "oversized":
				db.strings[plan.keys[1]] = strings.Repeat("a", 2509)
			case "incomplete":
				db.strings[plan.keys[1]] = strings.TrimSuffix(db.strings[plan.keys[1]], "0")
			}
			before, expiry, writes := cloneScriptStrings(db.strings), cloneScriptExpiry(db.expiry), db.writes
			reply, err := db.executeScript(pendingRecoveryScript, plan.keys[:2], []string{marker, plan.fingerprint, strconv.Itoa(len(plan.targets))})
			if err != nil {
				t.Fatal(err)
			}
			result, decodeErr := decodeMutationReply(command, reply)
			outcome, _, declarationErr := result.Declaration(command)
			if mode == "commit" {
				if decodeErr != nil || declarationErr != nil || outcome != risk.CounterCommitted || !reflect.DeepEqual(reply, original) {
					t.Fatal("readback changed original complete terminal receipt", decodeErr)
				}
			} else if decodeErr == nil {
				t.Fatal("unavailable or foreign receipt promoted", mode)
			}
			if db.writes != writes || !reflect.DeepEqual(db.strings, before) || !reflect.DeepEqual(db.expiry, expiry) {
				t.Fatal("recovery changed counters/replay/TTL")
			}
		})
	}
}

// The primary is an intentional boundary double; production public recovery,
// TLS/RESP transport, profile validation and embedded Lua remain in the path.
// Joint real PG/TLS rollback/retention is covered by the native consumer test.
func TestPublicPendingRecoveryPreservesCompleteReplyOnLateContextOnly(t *testing.T) {
	for _, mode := range []string{"late_cancel", "late_deadline", "invalid_topology", "invalid_topology_late_cancel"} {
		t.Run(mode, func(t *testing.T) {
			f := newConfirmationFixture(t, 1)
			owner := VelocityRecovery{state: &f.owner}
			ack, err := owner.Confirm(t.Context(), f.lease, f.closure, f.publication, f.confirmation)
			if err != nil {
				t.Fatal(err)
			}
			eligible, err := f.journal.AcknowledgeEligibility(t.Context(), f.lease, f.closure, f.publication, f.confirmation, ack, func(context.Context) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: f.owner.layout.policy, Keys: f.owner.layout.keys, Store: unusedStore{}, Clock: func() time.Time { return time.UnixMicro(f.db.now) }, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			command := prepareFixture(t, coordinator, "tenant", "pending-late-complete-readback", "192.0.2.1")
			original, err := f.owner.mutateCurrent(t.Context(), command, f.lease, f.closure, f.publication, f.confirmation, ack, eligible)
			if err != nil {
				t.Fatal("production native fixture did not commit", err)
			}
			outcome, snapshot, err := original.Declaration(command)
			if err != nil || outcome != risk.CounterCommitted {
				t.Fatal("native fixture lacks complete commit", err)
			}
			var retains atomic.Int32
			journal, err := velocity.BindJournal(f.owner.layout.replay.Namespace(), func(c risk.CounterCommand) error {
				return c.ValidateConfiguration(f.owner.layout.policy, f.owner.layout.keys)
			}, func(context.Context, risk.CounterCommand) error { return nil }, func(context.Context, risk.CounterCommand) (velocity.Attempt, error) {
				panic("recovery inserted intent")
			}, func(context.Context, risk.CounterCommand) (risk.CounterResult, error) {
				panic("recovery substituted terminal history")
			})
			if err != nil {
				t.Fatal(err)
			}
			journal, err = velocity.BindPendingRecovery(journal, func(_ context.Context, c risk.CounterCommand) (velocity.Attempt, error) {
				if c.Bindings().Fingerprint != command.Bindings().Fingerprint {
					return velocity.Attempt{}, risk.ErrInvalidCounterCommand
				}
				return velocity.BindAttempt(command, func(context.Context, risk.CounterResult) error { retains.Add(1); return nil })
			})
			if err != nil {
				t.Fatal(err)
			}
			verifier, _ := f.native.Verifier()
			journal, err = velocity.BindCurrentJournal(t.Context(), journal, f.owner.reader, verifier, velocity.CurrentChain{Lease: f.lease, Closure: f.closure, Publication: f.publication, Confirmation: f.confirmation, Native: ack, Eligibility: eligible})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			if mode == "late_deadline" {
				cancel()
				ctx, cancel = context.WithTimeout(t.Context(), 500*time.Millisecond)
			}
			defer cancel()
			release := make(chan struct{})
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			defer unblock()
			gate := &firstNativeCleanupGate{Context: f.owner.transport.lifetime, entered: make(chan struct{}), release: release}
			// Earlier current checks drain normally. Arm the existing cleanup
			// gate only once this exact terminal readback has executed.
			gate.blocked.Store(true)
			f.owner.transport.lifetime = gate
			var readback atomic.Bool
			var reads atomic.Int32
			profile := f.wire.profileReply
			f.wire.profileReply = func() string {
				if readback.Load() && strings.HasPrefix(mode, "invalid_topology") {
					return nativeArray([]string{"unavailable", ""})
				}
				return profile()
			}
			respond := f.wire.reply
			f.wire.reply = func(request []string) string {
				reply := respond(request)
				if len(request) > 1 && request[1] == pendingRecoveryScript {
					readback.Store(true)
					reads.Add(1)
					if mode != "invalid_topology" {
						gate.blocked.Store(false)
					}
				}
				return reply
			}
			before, expiry, writes := cloneScriptStrings(f.db.strings), cloneScriptExpiry(f.db.expiry), f.db.writes
			type recoveryReply struct {
				result risk.CounterResult
				err    error
			}
			done := make(chan recoveryReply, 1)
			go func() {
				result, err := owner.RecoverPendingCounter(ctx, journal, command)
				done <- recoveryReply{result, err}
			}()
			if mode != "invalid_topology" {
				select {
				case <-gate.entered:
				case <-time.After(2 * time.Second):
					unblock()
					<-done
					t.Fatal("complete authenticated terminal readback did not reach cleanup")
				}
				if mode == "late_deadline" {
					<-ctx.Done()
				} else {
					cancel()
				}
				unblock()
			}
			got := <-done
			if got.err == nil {
				t.Fatal("late context/topology error granted admission")
			}
			if mode == "late_cancel" || mode == "invalid_topology_late_cancel" {
				if !errors.Is(got.err, context.Canceled) {
					t.Fatal("original cancellation lost", got.err)
				}
			}
			if mode == "late_deadline" && !errors.Is(got.err, context.DeadlineExceeded) {
				t.Fatal("original deadline lost", got.err)
			}
			if strings.HasPrefix(mode, "invalid_topology") {
				if got.result != (risk.CounterResult{}) {
					t.Fatal("invalid native continuity promoted historical reply")
				}
			} else {
				outcome, recovered, err := got.result.Declaration(command)
				if err != nil || outcome != risk.CounterCommitted || !reflect.DeepEqual(recovered, snapshot) {
					t.Fatal("complete authenticated historical commit erased by late context", err)
				}
			}
			if retains.Load() != 0 || reads.Load() != 1 {
				t.Fatal("errored recovery retained or resent")
			}
			if f.db.writes != writes || !reflect.DeepEqual(before, f.db.strings) || !reflect.DeepEqual(expiry, f.db.expiry) {
				t.Fatal("errored recovery changed native post-state or original expiry")
			}
		})
	}
}
