package velocity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

func TestPendingRecoveryRetainsOnlyOwnedOriginalCommit(t *testing.T) {
	for _, mode := range []string{"commit", "retain_failure", "missing_attempt", "zero_attempt", "native_pending", "native_error", "invalidated", "invalidated_after_read", "canceled", "cancel_attempt", "cancel_native", "cancel_retain", "native_unknown", "native_noncommit", "zero_result"} {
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
			ctx, cancel := context.WithCancel(context.Background())
			cancelRecovery = cancel
			defer cancel()
			if mode == "canceled" {
				cancel()
			}
			result, err := RecoverPending(ctx, j, issuer, f.command, time.Second, native.state.check, func(context.Context, risk.CounterCommand) (risk.CounterResult, error) {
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
			if (mode == "invalidated" || mode == "canceled" || mode == "cancel_attempt" || mode == "missing_attempt" || mode == "zero_attempt") && reads != 0 {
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
