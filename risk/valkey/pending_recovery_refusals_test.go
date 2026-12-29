package valkey

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/internal/velocity"
)

// RecoverPendingCounter refuses before any native read when the command, the
// caller's context or the current authority cannot support a recovery, and an
// unusable exact receipt reply never becomes a result.
func TestPendingRecoveryRefusesBeforeReadingOrOnAnUnusableReply(t *testing.T) {
	for _, mode := range []string{"foreign_command", "canceled", "no_current_chain", "other_tenant", "transport_error", "malformed_reply", "noncommit_reply", "unplannable_window"} {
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
			chain := velocity.CurrentChain{Lease: f.lease, Closure: f.closure, Publication: f.publication, Confirmation: f.confirmation, Native: ack, Eligibility: eligible}
			coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: f.owner.layout.policy, Keys: f.owner.layout.keys, Store: unusedStore{}, Clock: func() time.Time { return time.UnixMicro(f.db.now) }, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
			command := prepareFixture(t, coordinator, "tenant", "refusal-attempt", "192.0.2.1")
			if _, err := f.owner.mutateCurrent(t.Context(), command, f.lease, f.closure, f.publication, f.confirmation, ack, eligible); err != nil {
				t.Fatal(err)
			}
			var retained [][]risk.Counter
			exact := 0
			journal := bindRecordedJournal(t, f, chain, command, command.Bindings(), &exact, &retained)
			ctx := t.Context()
			switch mode {
			case "foreign_command":
				_, _, other := commandFixture(t, 9, 8)
				command = prepareFixture(t, other, "tenant", "refusal-attempt", "192.0.2.1")
			case "canceled":
				canceled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = canceled
			case "no_current_chain":
				journal = velocity.Journal{}
			case "other_tenant":
				command = prepareFixture(t, coordinator, "other-tenant", "refusal-attempt", "192.0.2.1")
			case "unplannable_window":
				// risk admits a profile window that is not whole microseconds;
				// the native wire carries microseconds, so planning refuses it.
				config := discoveryPolicyConfig(false)
				config.Profiles[0].Window, config.Profiles[0].EvidenceTTL = time.Minute+time.Nanosecond, time.Minute
				odd, err := risk.NewPolicy(config)
				if err != nil {
					t.Fatal(err)
				}
				layout, err := newCommandLayout(f.owner.layout.namespace, f.owner.layout.secret, odd, f.owner.layout.keys)
				if err != nil {
					t.Fatal(err)
				}
				f.owner.layout = layout
				oddCoordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: odd, Keys: layout.keys, Store: unusedStore{}, Clock: func() time.Time { return time.UnixMicro(f.db.now) }, Timeout: time.Second})
				if err != nil {
					t.Fatal(err)
				}
				command = prepareFixture(t, oddCoordinator, "tenant", "refusal-attempt", "192.0.2.1")
			case "transport_error", "malformed_reply", "noncommit_reply":
				respond := f.wire.reply
				f.wire.reply = func(request []string) string {
					if len(request) > 1 && request[1] == pendingRecoveryScript {
						if mode == "transport_error" {
							return "-ERR private failure\r\n"
						}
						if mode == "noncommit_reply" {
							return nativeArray([]string{"not_committed", command.Bindings().Fingerprint})
						}
						return nativeArray([]string{"committed", command.Bindings().Fingerprint})
					}
					return respond(request)
				}
			}
			writes := f.db.writes
			result, err := owner.RecoverPendingCounter(ctx, journal, command)
			if err == nil || result != (risk.CounterResult{}) || exact != 0 || len(retained) != 0 || f.db.writes != writes {
				t.Fatal("a refused recovery returned, retained or wrote", mode, err)
			}
			want := map[string]error{"foreign_command": risk.ErrInvalidCounterCommand, "canceled": context.Canceled, "other_tenant": risk.ErrInvalidVelocityRecovery, "transport_error": ErrUnavailable, "malformed_reply": ErrUnavailable, "noncommit_reply": ErrUnavailable, "unplannable_window": risk.ErrInvalidCounterCommand}[mode]
			if want != nil && !errors.Is(err, want) {
				t.Fatal("a refusal lost its cause", mode, err)
			}
		})
	}
}
