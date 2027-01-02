package velocity

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

func TestPendingRecoveryRetainsOnlyOwnedOriginalCommit(t *testing.T) {
	for _, mode := range []string{"commit", "retain_failure", "missing_attempt", "zero_attempt", "native_pending", "native_error", "invalidated", "invalidated_after_read", "canceled", "cancel_attempt", "cancel_native", "cancel_retain", "native_unknown", "native_noncommit", "zero_result", "check_failure", "check_failure_after_attempt", "zero_command", "journal_unhealthy"} {
		t.Run(mode, func(t *testing.T) {
			f, old := newFixture(t, "result_rollback", false)
			chain, reader, issuer, lost, _ := currentFixture(t, [32]byte{1})
			v, _ := issuer.Verifier()
			reads, retains := 0, 0
			var cancelRecovery context.CancelFunc
			j, err := BindPendingRecovery(old.state.journal, func(ctx context.Context, c risk.CounterCommand) (Attempt, error) {
				if mode == "cancel_attempt" {
					cancelRecovery()
					return Attempt{}, risk.ErrVelocityRecoveryUnavailable
				}
				if mode == "missing_attempt" {
					return Attempt{}, risk.ErrVelocityRecoveryUnavailable
				}
				if mode == "zero_attempt" {
					return Attempt{}, nil
				}
				return BindAttempt(c, func(ctx context.Context, result risk.CounterResult) error {
					retains++
					if mode == "cancel_retain" {
						cancelRecovery()
						return risk.ErrVelocityRecoveryUnavailable
					}
					if mode == "retain_failure" {
						return risk.ErrVelocityRecoveryUnavailable
					}
					f.retained = result
					return nil
				})
			})
			if err != nil {
				t.Fatal(err)
			}
			j, err = BindCurrentJournal(context.Background(), j, reader, v, chain)
			if err != nil {
				t.Fatal(err)
			}
			native, err := BindCurrentNative(context.Background(), j, issuer, old.state.native.state.validate, old.state.native.state.check, old.state.native.state.mutate)
			if err != nil {
				t.Fatal(err)
			}
			store, _ := NewStore(j, native, time.Second)
			original, err := store.Mutate(context.Background(), f.command)
			if err == nil || f.writes != 1 {
				t.Fatal("fixture did not conserve real original known commit after retention rollback")
			}
			if _, err := store.Mutate(context.Background(), f.command); err == nil || f.writes != 1 {
				t.Fatal("pending retry resent")
			}
			if mode == "invalidated" {
				lost.Store(true)
			}
			if mode == "journal_unhealthy" {
				f.mu.Lock()
				f.healthy = false
				f.mu.Unlock()
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancelRecovery = cancel
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			checks := 0
			check := func(ctx context.Context, c risk.CounterCommand) error {
				checks++
				if mode == "check_failure" || mode == "check_failure_after_attempt" && checks > 1 {
					return risk.ErrVelocityRecoveryUnavailable
				}
				return native.state.check(ctx, c)
			}
			command := f.command
			if mode == "zero_command" {
				command = risk.CounterCommand{}
			}
			result, err := RecoverPending(ctx, j, issuer, command, time.Second, check, func(context.Context, risk.CounterCommand) (risk.CounterResult, error) {
				reads++
				if mode == "cancel_native" {
					cancel()
					return risk.CounterResult{}, risk.ErrVelocityRecoveryUnavailable
				}
				if mode == "invalidated_after_read" {
					lost.Store(true)
				}
				if mode == "native_unknown" {
					return risk.NewCounterResult(f.command, risk.CounterUnknown, nil)
				}
				if mode == "native_noncommit" {
					return risk.NewCounterResult(f.command, risk.CounterNotCommitted, nil)
				}
				if mode == "zero_result" {
					return risk.CounterResult{}, nil
				}
				if mode == "native_pending" {
					return risk.CounterResult{}, risk.ErrVelocityRecoveryUnavailable
				}
				if mode == "native_error" {
					return original, risk.ErrVelocityRecoveryUnavailable
				}
				return original, nil
			})
			outcome, _, declarationErr := result.Declaration(f.command)
			if mode == "commit" {
				if err != nil || declarationErr != nil || outcome != risk.CounterCommitted || retains != 1 {
					t.Fatal("original terminal readback not retained", err)
				}
			} else if err == nil {
				t.Fatal("invalid recovery succeeded", mode)
			}
			if (mode == "retain_failure" || mode == "cancel_retain" || mode == "invalidated_after_read") && (declarationErr != nil || outcome != risk.CounterCommitted) {
				t.Fatal("known commit erased after retain failure")
			}
			if mode != "commit" && mode != "retain_failure" && mode != "cancel_retain" && retains != 0 {
				t.Fatal("invalid native/current custody retained")
			}
			if (mode == "invalidated" || mode == "canceled" || mode == "cancel_attempt" || mode == "missing_attempt" || mode == "zero_attempt" || mode == "check_failure" || mode == "check_failure_after_attempt" || mode == "zero_command" || mode == "journal_unhealthy") && reads != 0 {
				t.Fatal("invalid original custody reached native read")
			}
			if (mode == "canceled" || mode == "cancel_attempt" || mode == "cancel_native" || mode == "cancel_retain") && !errors.Is(err, context.Canceled) {
				t.Fatal("original cancellation lost")
			}
			if f.writes != 1 {
				t.Fatal("recovery resent native effect")
			}
		})
	}
}

// A row journaled under a different fingerprint, such as before a policy
// change altered its dimension set, resolves from the journal's recorded
// binding. The caller's differing command still gets no result.
func TestPendingRecoveryResolvesTheRecordedBinding(t *testing.T) {
	shapes := map[string]func([]risk.Counter){
		"foreign_kind":   func(s []risk.Counter) { s[0].Kind = "subject" },
		"duplicate_kind": func(s []risk.Counter) { s[1].Kind = s[0].Kind },
		"zero_times": func(s []risk.Counter) {
			s[0].ObservedAt, s[0].WindowStartedAt, s[0].WindowExpiresAt = time.Time{}, time.Time{}, time.Time{}
		},
		"zero_count":       func(s []risk.Counter) { s[0].Value = 0 },
		"short_window":     func(s []risk.Counter) { s[0].WindowExpiresAt = s[0].WindowExpiresAt.Add(-time.Second) },
		"observed_outside": func(s []risk.Counter) { s[0].ObservedAt = s[0].WindowExpiresAt },
		"split_observed":   func(s []risk.Counter) { s[1].ObservedAt = s[1].ObservedAt.Add(time.Microsecond) },
		"sub_microsecond":  func(s []risk.Counter) { s[0].ObservedAt = s[0].ObservedAt.Add(time.Nanosecond) },
	}
	for shape, corrupt := range shapes {
		t.Run("malformed_"+shape, func(t *testing.T) { recordedPendingRow(t, "receipt_malformed", corrupt) })
	}
	for _, mode := range []string{"commit", "without_recorded_reader", "receipt_missing", "receipt_incomplete", "retain_failure", "invalidated", "invalidated_at_attempt", "invalidated_after_read", "nil_recorded_reader", "same_fingerprint", "foreign_tenant", "zero_binding", "uppercase_fingerprint", "five_targets"} {
		t.Run(mode, func(t *testing.T) { recordedPendingRow(t, mode, nil) })
	}
}

func recordedPendingRow(t *testing.T, mode string, corrupt func([]risk.Counter)) {
	t.Helper()
	f, old := newFixture(t, "result_rollback", false)
	chain, reader, issuer, lost, _ := currentFixture(t, [32]byte{1})
	v, _ := issuer.Verifier()
	recorded := f.command.Bindings()
	recorded.Fingerprint = strings.Repeat("b", 64)
	switch mode {
	case "same_fingerprint":
		recorded.Fingerprint = f.command.Bindings().Fingerprint
	case "foreign_tenant":
		recorded.Tenant = "other"
	case "zero_binding":
		recorded = risk.CounterBinding{}
	case "uppercase_fingerprint":
		recorded.Fingerprint = strings.Repeat("B", 64)
	case "five_targets":
		recorded.Targets = append(recorded.Targets, recorded.Targets...)[:5]
	}
	observed := time.Date(2026, 10, 7, 12, 0, 1, 0, time.UTC)
	snapshot := make([]risk.Counter, len(recorded.Targets))
	for i, target := range recorded.Targets {
		snapshot[i] = risk.Counter{Kind: string(target.Dimension), Value: 1, ObservedAt: observed, WindowStartedAt: observed.Add(-time.Second), WindowExpiresAt: observed.Add(recorded.Window - time.Second)}
	}
	malformed := slices.Clone(snapshot)
	if corrupt != nil {
		corrupt(malformed)
	}
	var retained [][]risk.Counter
	j, err := BindPendingRecovery(old.state.journal, func(context.Context, risk.CounterCommand) (Attempt, error) {
		if mode == "invalidated_at_attempt" {
			lost.Store(true)
		}
		return BindRecordedAttempt(recorded, func(_ context.Context, s []risk.Counter) error {
			retained = append(retained, s)
			if mode == "retain_failure" {
				return risk.ErrVelocityRecoveryUnavailable
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	j, err = BindCurrentJournal(context.Background(), j, reader, v, chain)
	if err != nil {
		t.Fatal(err)
	}
	native, err := BindCurrentNative(context.Background(), j, issuer, old.state.native.state.validate, old.state.native.state.check, old.state.native.state.mutate)
	if err != nil {
		t.Fatal(err)
	}
	if mode == "invalidated" {
		lost.Store(true)
	}
	reads, recordedReads := 0, 0
	read := func(context.Context, risk.CounterCommand) (risk.CounterResult, error) {
		reads++
		return risk.CounterResult{}, risk.ErrVelocityRecoveryUnavailable
	}
	readRecorded := func(_ context.Context, b risk.CounterBinding) ([]risk.Counter, error) {
		recordedReads++
		if b.Fingerprint != recorded.Fingerprint {
			t.Fatal("the receipt was not addressed by the recorded binding")
		}
		switch mode {
		case "receipt_missing":
			return nil, risk.ErrVelocityRecoveryUnavailable
		case "receipt_incomplete":
			return snapshot[:1], nil
		case "receipt_malformed":
			return malformed, nil
		case "invalidated_after_read":
			lost.Store(true)
		}
		return snapshot, nil
	}
	var result risk.CounterResult
	if mode == "without_recorded_reader" {
		result, err = RecoverPending(context.Background(), j, issuer, f.command, time.Second, native.state.check, read)
	} else if mode == "nil_recorded_reader" {
		result, err = RecoverRecordedPending(context.Background(), j, issuer, f.command, time.Second, native.state.check, read, nil)
	} else {
		result, err = RecoverRecordedPending(context.Background(), j, issuer, f.command, time.Second, native.state.check, read, readRecorded)
	}
	if _, _, declared := result.Declaration(f.command); declared == nil {
		t.Fatal("a result was returned for a command the journal does not hold", mode)
	}
	if reads != 0 || f.writes != 0 {
		t.Fatal("the caller's command was read or sent", reads, f.writes)
	}
	switch mode {
	case "commit":
		if !errors.Is(err, risk.ErrInvalidCounterCommand) || errors.Is(err, risk.ErrVelocityRecoveryUnavailable) || len(retained) != 1 || !reflect.DeepEqual(retained[0], snapshot) {
			t.Fatal("the recorded row was not resolved with its complete receipt", err, len(retained))
		}
	case "retain_failure":
		if !errors.Is(err, risk.ErrInvalidCounterCommand) || !errors.Is(err, risk.ErrVelocityRecoveryUnavailable) || len(retained) != 1 {
			t.Fatal("a failed retention was not reported", err)
		}
	case "receipt_missing", "receipt_incomplete", "receipt_malformed":
		if !errors.Is(err, risk.ErrVelocityRecoveryUnavailable) || len(retained) != 0 || recordedReads != 1 {
			t.Fatal("a missing or incomplete receipt resolved the row", err, len(retained))
		}
	case "invalidated_after_read":
		if err == nil || errors.Is(err, risk.ErrInvalidCounterCommand) || len(retained) != 0 || recordedReads != 1 {
			t.Fatal("a receipt read after authority was lost resolved the row", err)
		}
	case "zero_binding", "uppercase_fingerprint", "five_targets", "nil_recorded_reader":
		if !errors.Is(err, risk.ErrInvalidVelocityRecovery) || recordedReads != 0 {
			t.Fatal("a malformed recorded binding was bound", mode, err)
		}
	default:
		if err == nil || errors.Is(err, risk.ErrInvalidCounterCommand) || len(retained) != 0 || recordedReads != 0 {
			t.Fatal("a refused recorded row reached the native receipt", mode, err, recordedReads)
		}
	}
}
