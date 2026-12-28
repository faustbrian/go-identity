package valkey

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/risk/internal/velocity"
)

// The journal can hold an attempt under a different fingerprint than the
// caller's rebuilt command, for example after a policy flag change narrowed
// or widened its dimensions. Recovery then reads the native receipt by the
// journal's recorded binding, resolves the row once with that receipt, and
// still gives the rebuilt command no result. The original command, retried,
// gets its normal committed result.
func TestPendingRecoveryResolvesTheJournalsRecordedBinding(t *testing.T) {
	for _, mode := range []string{"resolved", "receipt_absent", "receipt_pending", "foreign_tenant", "unretained_alias", "uneven_aliases", "malformed_key", "profile_changed", "transport_error", "oversized_field"} {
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
			original := prepareFixture(t, coordinator, "tenant", "recorded-attempt", "192.0.2.1")
			rebuilt := prepareFixture(t, coordinator, "tenant", "recorded-attempt", "192.0.2.2")
			committed, err := f.owner.mutateCurrent(t.Context(), original, f.lease, f.closure, f.publication, f.confirmation, ack, eligible)
			if err != nil {
				t.Fatal("production native fixture did not commit", err)
			}
			_, snapshot, err := committed.Declaration(original)
			if err != nil {
				t.Fatal(err)
			}
			recorded := original.Bindings()
			switch mode {
			case "receipt_absent", "receipt_pending":
				for key, value := range f.db.strings {
					if strings.Contains(key, ":replay:") {
						if mode == "receipt_absent" {
							delete(f.db.strings, key)
						} else {
							f.db.strings[key] = strings.SplitN(value, "|", 2)[0] + "|pending"
						}
					}
				}
			case "foreign_tenant":
				recorded.Tenant = "other"
			case "unretained_alias":
				for i := range recorded.Targets {
					recorded.Targets[i].Keys[0].Version = 77
				}
			case "uneven_aliases":
				recorded.Targets[0].Keys = append(recorded.Targets[0].Keys, recorded.Targets[0].Keys[0])
			case "malformed_key":
				recorded.Targets[0].Keys[0].Encoded = "not-a-counter-key"
			case "profile_changed":
				recorded.Limit = 11
			case "transport_error", "oversized_field":
				respond := f.wire.reply
				f.wire.reply = func(request []string) string {
					if len(request) > 1 && request[1] == pendingRecoveryScript {
						if mode == "transport_error" {
							return "-ERR private failure\r\n"
						}
						fields := []string{"committed", recorded.Fingerprint, strings.Repeat("1", 129)}
						for range recorded.Targets {
							fields = append(fields, "tenant", "1", "1", "2")
						}
						return nativeArray(fields)
					}
					return respond(request)
				}
			}
			var retained [][]risk.Counter
			exact := 0
			journal := bindRecordedJournal(t, f, velocity.CurrentChain{Lease: f.lease, Closure: f.closure, Publication: f.publication, Confirmation: f.confirmation, Native: ack, Eligibility: eligible}, original, recorded, &exact, &retained)
			writes := f.db.writes
			result, err := owner.RecoverPendingCounter(t.Context(), journal, rebuilt)
			if result != (risk.CounterResult{}) || f.db.writes != writes {
				t.Fatal("the rebuilt command got a result or wrote native state")
			}
			switch mode {
			case "resolved":
				if !errors.Is(err, risk.ErrInvalidCounterCommand) || errors.Is(err, ErrUnavailable) || errors.Is(err, risk.ErrInvalidVelocityRecovery) || len(retained) != 1 || !reflect.DeepEqual(retained[0], snapshot) {
					t.Fatal("the recorded row was not resolved with the original receipt", err, len(retained))
				}
				// The same caller retrying with its original command replays
				// the committed receipt as its normal result.
				again, err := owner.RecoverPendingCounter(t.Context(), journal, original)
				outcome, recovered, declared := again.Declaration(original)
				if err != nil || declared != nil || outcome != risk.CounterCommitted || !reflect.DeepEqual(recovered, snapshot) || exact != 1 {
					t.Fatal("the original command did not get its normal result", err)
				}
			case "receipt_absent", "receipt_pending", "transport_error", "oversized_field":
				if !errors.Is(err, ErrUnavailable) || errors.Is(err, risk.ErrInvalidCounterCommand) || len(retained) != 0 {
					t.Fatal("a missing or pending receipt resolved the row", err)
				}
			case "foreign_tenant":
				if !errors.Is(err, risk.ErrInvalidVelocityRecovery) || len(retained) != 0 {
					t.Fatal("a recorded binding for another tenant was read", err)
				}
			default:
				// A binding this configuration can never plan is a permanent
				// refusal, distinct from the resolved row's error.
				if !errors.Is(err, risk.ErrInvalidVelocityRecovery) || errors.Is(err, risk.ErrInvalidCounterCommand) || len(retained) != 0 {
					t.Fatal("an inadmissible recorded binding reached the receipt or looked resolved", err)
				}
			}
		})
	}
}

// bindRecordedJournal stands in for the primary journal: the original command
// binds its exact attempt, and any other command binds the recorded binding,
// as a journal holding the attempt under another fingerprint does.
func bindRecordedJournal(t *testing.T, f *confirmationFixture, chain velocity.CurrentChain, original risk.CounterCommand, recorded risk.CounterBinding, exact *int, retained *[][]risk.Counter) velocity.Journal {
	t.Helper()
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
		if c.Bindings().Fingerprint == original.Bindings().Fingerprint {
			return velocity.BindAttempt(original, func(context.Context, risk.CounterResult) error { *exact++; return nil })
		}
		return velocity.BindRecordedAttempt(recorded, func(_ context.Context, s []risk.Counter) error {
			*retained = append(*retained, s)
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	verifier, _ := f.native.Verifier()
	journal, err = velocity.BindCurrentJournal(t.Context(), journal, f.owner.reader, verifier, chain)
	if err != nil {
		t.Fatal(err)
	}
	return journal
}

// The motivating case: a discovery attempt committed natively while the
// policy narrowed it, left pending in the journal, then recovered after the
// operator turned that discovery off. The rebuilt command now carries the
// full profile, so only the recorded discovery binding finds the receipt.
func TestPendingRecoveryResolvesDiscoveryHistoryAfterDiscoveryIsTurnedOff(t *testing.T) {
	config := func() risk.PolicyConfig {
		return risk.PolicyConfig{Version: 3, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}, Profiles: []risk.Profile{
			{Class: risk.Authentication, Phase: risk.BeforeCredential, Dimensions: []risk.Dimension{risk.TenantDimension, risk.NetworkDimension, risk.DeviceDimension, risk.IdentifierDimension}, Window: 5 * time.Minute, Limit: 10, ThresholdAction: risk.Throttle, EvidenceTTL: 5 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
			{Class: risk.CredentialMutation, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectDimension, risk.SessionDimension, risk.NetworkDimension}, Window: 15 * time.Minute, Limit: 5, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
			{Class: risk.Privileged, Phase: risk.ReserveWithCommand, Dimensions: []risk.Dimension{risk.TenantDimension, risk.ActorDimension, risk.ResourceDimension, risk.NetworkDimension}, Window: time.Hour, Limit: 20, ThresholdAction: risk.Deny, EvidenceTTL: 15 * time.Minute, Unknown: risk.DenyUnknown, MaxCounters: 4, RequiredSignals: []string{"velocity"}},
			{Class: risk.StateNeutralRead, Phase: risk.BeforeReturn, Dimensions: []risk.Dimension{risk.TenantDimension, risk.SubjectOrNetworkDimension}, Window: time.Minute, Limit: 120, ThresholdAction: risk.Throttle, EvidenceTTL: time.Minute, Unknown: risk.StepUpWithIndependentFactor, MaxCounters: 2, RequiredSignals: []string{"velocity"}},
		}}
	}
	policy := func(build func(risk.PolicyConfig) (risk.Policy, error), passkey bool) risk.Policy {
		c := config()
		c.PasskeyDiscovery = passkey
		p, err := build(c)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, tc := range map[string]struct {
		on, off risk.Policy
		op      risk.Action
	}{
		"passkey discovery": {policy(risk.NewPolicy, true), policy(risk.NewPolicy, false), "identity.passkey.signin-options"},
		"sso discovery":     {policy(risk.NewSSODiscoveryPolicy, false), policy(risk.NewPolicy, false), "identity.sso.discover"},
	} {
		t.Run(name, func(t *testing.T) {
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
			prepare := func(p risk.Policy, subject risk.Subject) risk.CounterCommand {
				coordinator, err := risk.NewCounterCoordinator(risk.CounterCoordinatorConfig{Policy: p, Keys: f.owner.layout.keys, Store: unusedStore{}, Clock: func() time.Time { return time.UnixMicro(f.db.now) }, Timeout: time.Second})
				if err != nil {
					t.Fatal(err)
				}
				c, err := coordinator.Prepare(risk.Context{Tenant: "tenant", Operation: tc.op, Attempt: "flag-flip-attempt"}, subject, risk.BeforeCredential)
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			f.owner.layout.policy = tc.on
			original := prepare(tc.on, risk.Subject{Network: "192.0.2.1", Device: "private-device"})
			if len(original.Bindings().Targets) != 3 {
				t.Fatal("the original command was not a discovery command", len(original.Bindings().Targets))
			}
			committed, err := f.owner.mutateCurrent(t.Context(), original, f.lease, f.closure, f.publication, f.confirmation, ack, eligible)
			if err != nil {
				t.Fatal("the discovery command did not commit natively", err)
			}
			_, snapshot, err := committed.Declaration(original)
			if err != nil {
				t.Fatal(err)
			}
			// The operator turns discovery off; the retry is prepared afresh.
			f.owner.layout.policy = tc.off
			rebuilt := original
			if tc.op != "identity.sso.discover" {
				rebuilt = prepare(tc.off, risk.Subject{Network: "192.0.2.1", Device: "private-device", IdentifierDigest: strings.Repeat("a", 64)})
				if len(rebuilt.Bindings().Targets) != 4 {
					t.Fatal("the rebuilt command did not carry the full profile")
				}
			}
			var retained [][]risk.Counter
			exact := 0
			journal := bindRecordedJournal(t, f, chain, original, original.Bindings(), &exact, &retained)
			if tc.op == "identity.sso.discover" {
				// Live SSO discovery is denied now, so no command is rebuilt.
				// Its history, which journal replay restores, is still admitted.
				if _, err := f.owner.layout.prepare(original, [16]byte{1}); err == nil {
					t.Fatal("a live SSO discovery command was planned with SSO discovery off")
				}
				if err := f.owner.layout.admitsRecorded(original.Bindings()); err != nil {
					t.Fatal("SSO discovery history was refused after SSO discovery was turned off", err)
				}
				return
			}
			result, err := owner.RecoverPendingCounter(t.Context(), journal, rebuilt)
			if result != (risk.CounterResult{}) || !errors.Is(err, risk.ErrInvalidCounterCommand) || errors.Is(err, risk.ErrInvalidVelocityRecovery) || len(retained) != 1 || !reflect.DeepEqual(retained[0], snapshot) {
				t.Fatal("the discovery receipt was not resolved by its recorded binding", err, len(retained))
			}
		})
	}
}
