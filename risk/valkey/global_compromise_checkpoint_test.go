package valkey

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/internal/velocity"
)

// The subordinate checkpoint is exactly the read-only current check: a
// healthy current marker yields one observation of its tenant and epoch, and
// every missing or unhealthy state fails closed with no observation and no
// native write.
func TestGlobalCompromiseCheckpointFailsClosed(t *testing.T) {
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"healthy", "zero_owner", "zero_journal", "zero_cascade", "nil_context", "canceled", "closed", "primary_before", "primary_after", "untimed", "missing", "published", "lost_reply", "changed_boot"} {
		t.Run(mode, func(t *testing.T) {
			f := newConfirmationFixture(t, 1)
			owner := VelocityRecovery{state: &f.owner}
			ack, err := owner.Confirm(t.Context(), f.lease, f.closure, f.publication, f.confirmation)
			if err != nil {
				t.Fatal(err)
			}
			var unavailable atomic.Bool
			var checks atomic.Int64
			var markerRead, primaryAfter atomic.Bool
			var calls []string
			primary := time.Date(2026, 12, 23, 1, 2, 3, 0, time.UTC)
			eligible, err := f.journal.AcknowledgeObservedEligibility(t.Context(), f.lease, f.closure, f.publication, f.confirmation, ack, func(context.Context) (time.Time, error) {
				if unavailable.Load() || primaryAfter.Load() && markerRead.Load() {
					return time.Time{}, errors.New("simulated primary unavailable")
				}
				n := checks.Add(1)
				phase := "post"
				if !markerRead.Load() {
					phase = "pre"
				}
				calls = append(calls, phase)
				return primary.Add(time.Duration(n) * time.Second), nil
			})
			if err != nil {
				t.Fatal(err)
			}
			journal, err := velocity.BindJournal(f.owner.layout.replay.Namespace(), func(risk.CounterCommand) error { panic("checkpoint validated a command") }, func(context.Context, risk.CounterCommand) error { panic("checkpoint read command custody") }, func(context.Context, risk.CounterCommand) (velocity.Attempt, error) { panic("checkpoint wrote intent") }, func(context.Context, risk.CounterCommand) (risk.CounterResult, error) {
				panic("checkpoint read replay")
			})
			if err != nil {
				t.Fatal(err)
			}
			verifier, _ := f.native.Verifier()
			base := journal
			journal, err = velocity.BindCurrentJournal(t.Context(), journal, f.owner.reader, verifier, velocity.CurrentChain{Lease: f.lease, Closure: f.closure, Publication: f.publication, Confirmation: f.confirmation, Native: ack, Eligibility: eligible})
			if err != nil {
				t.Fatal(err)
			}
			for i := range f.lost {
				f.lost[i].Store(true)
			}
			lb, err := f.owner.reader.Lease(f.lease)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			selected := cascade
			key := f.plan.keys[0]
			switch mode {
			case "zero_owner":
				owner = VelocityRecovery{}
			case "zero_journal":
				journal = velocity.Journal{}
			case "zero_cascade":
				selected = ""
			case "nil_context":
				ctx = nil
			case "canceled":
				cancel()
			case "closed":
				if err := owner.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
			case "primary_before":
				unavailable.Store(true)
			case "primary_after":
				primaryAfter.Store(true)
			case "untimed":
				plain, err := f.journal.AcknowledgeEligibility(t.Context(), f.lease, f.closure, f.publication, f.confirmation, ack, func(context.Context) error { return nil })
				if err != nil {
					t.Fatal(err)
				}
				journal, err = velocity.BindCurrentJournal(t.Context(), base, f.owner.reader, verifier, velocity.CurrentChain{Lease: f.lease, Closure: f.closure, Publication: f.publication, Confirmation: f.confirmation, Native: ack, Eligibility: plain})
				if err != nil {
					t.Fatal(err)
				}
			case "missing":
				delete(f.db.strings, key)
			case "published":
				f.db.strings[key] = strings.Replace(f.db.strings[key], "confirmed|", "published|", 1)
			case "lost_reply":
				f.mode.Store(5)
			case "changed_boot":
				f.wire.mu.Lock()
				f.wire.profileReply = func() string { return nativeArray([]string{strings.Repeat("c", 40), "0"}) }
				f.wire.mu.Unlock()
			}
			// Mark the native marker read so each primary check is classified as
			// before or after it.
			f.wire.mu.Lock()
			original := f.wire.reply
			f.wire.reply = func(request []string) string {
				if len(request) > 1 && request[1] == currentCheckScript {
					markerRead.Store(true)
				}
				return original(request)
			}
			f.wire.mu.Unlock()
			before, expiry, writes := cloneScriptStrings(f.db.strings), cloneScriptExpiry(f.db.expiry), f.db.writes
			checkpoint, err := owner.CheckpointGlobalCompromise(ctx, journal, selected)
			if mode == "healthy" {
				if err != nil || !checkpoint.Valid() || checkpoint.Cascade() != cascade || checkpoint.Tenant() != lb.Tenant || checkpoint.Epoch() != lb.Epoch || checkpoint.Epoch() == ([16]byte{}) {
					t.Fatal("healthy current marker did not yield its exact observation", err)
				}
				// The observation is dated by the primary check made before the
				// native marker read: a lower bound, never the post-read check.
				var preRead int64
				for i, at := range calls {
					if at == "pre" {
						preRead = int64(i + 1)
					}
				}
				if preRead == 0 || preRead >= checks.Load() || !checkpoint.ObservedAt().Equal(primary.Add(time.Duration(preRead)*time.Second)) || checkpoint.ObservedAt().Location() != time.UTC {
					t.Fatal("checkpoint is not dated by the pre-read primary check", checkpoint.ObservedAt(), preRead, checks.Load())
				}
				if _, err := checkpoint.MarshalJSON(); err == nil {
					t.Fatal("checkpoint serialized")
				}
				// The sealed observation reads only through this owner's paired
				// verifier and attests exactly what the checkpoint reports.
				paired, err := f.owner.issuer.Verifier()
				if err != nil {
					t.Fatal(err)
				}
				sealed, err := paired.GlobalObservation(checkpoint.Observation())
				if err != nil || sealed != (risk.VelocityGlobalObservationBinding{Cascade: cascade, Tenant: lb.Tenant, Namespace: lb.Namespace, Epoch: lb.Epoch, ObservedAt: checkpoint.ObservedAt()}) {
					t.Fatal("sealed observation differs from the checkpoint", err, sealed)
				}
				_, _, _, foreign := risk.NewVelocityRecoveryAuthorities()
				if _, err := foreign.GlobalObservation(checkpoint.Observation()); !errors.Is(err, risk.ErrInvalidVelocityRecovery) {
					t.Fatal("foreign verifier read the sealed observation", err)
				}
			} else if err == nil || checkpoint.Valid() || checkpoint.Observation() != (risk.VelocityGlobalObservation{}) || checkpoint.Epoch() != ([16]byte{}) || checkpoint.Tenant() != "" || !checkpoint.ObservedAt().IsZero() {
				t.Fatal("missing or unhealthy observation produced a checkpoint", mode)
			}
			if mode == "canceled" && !errors.Is(err, context.Canceled) {
				t.Fatal("checkpoint cancellation lost", err)
			}
			if !reflect.DeepEqual(before, f.db.strings) || !reflect.DeepEqual(expiry, f.db.expiry) || writes != f.db.writes {
				t.Fatal("checkpoint changed native state or expiry")
			}
		})
	}
}
