package hibp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

func TestSignalProviderCancellationDuringCachedNormalizationPreservesPrivateObservation(t *testing.T) {
	for _, count := range []uint64{0, 17} {
		t.Run(fmt.Sprintf("count-%d", count), func(t *testing.T) {
			const raw = "synthetic-normalization-candidate"
			request := requestFor(t, raw)
			request.OperationID = "identity.password.signup"
			request.Action = risk.Action(request.OperationID)
			candidate, err := deriveCandidate(context.Background(), request.Candidate, testConfig().MaxCandidateBytes)
			if err != nil {
				t.Fatal(err)
			}
			defer candidate.clear()
			var reads atomic.Int32
			borrowed, original := checkerFixture(t, func(w http.ResponseWriter, _ *http.Request) {
				reads.Add(1)
				fmt.Fprintf(w, "%s:%d\n", candidate.suffix[:], count)
			})
			base := original.Now()
			var nowNanos atomic.Int64
			nowNanos.Store(base.UnixNano())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var armed atomic.Bool
			var observations atomic.Int32
			wall := boundaryClock(func() time.Time {
				// With provider data already cached, Assess observes once before
				// Check, Check observes twice, then normalization observes last.
				if armed.Load() && observations.Add(1) == 4 {
					cancel()
				}
				return time.Unix(0, nowNanos.Load()).UTC()
			})
			checker, err := New(testConfig(), borrowed.http, wall)
			if err != nil {
				t.Fatal(err)
			}
			client := checker.(*Client)
			t.Cleanup(func() { _ = client.Close(context.Background()) })
			provider, err := NewSignalProvider(client, adapterPolicy(t, time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			first, err := client.Check(context.Background(), request)
			if err != nil || first.BreachCount != count {
				t.Fatal("could not establish private provider observation", err)
			}

			nowNanos.Store(base.Add(time.Minute).UnixNano())
			armed.Store(true)
			signal, err := provider.Assess(ctx, request)
			var checkErr *CheckError
			if !errors.Is(err, context.Canceled) || !errors.As(err, &checkErr) || checkErr.Outcome != OutcomeCancelled || signal != (risk.Signal{}) {
				t.Fatal("cancellation during neutral normalization became evidence or lost its classification", err)
			}
			if err := request.Candidate.Use(func(candidate []byte) error {
				if string(candidate) != raw {
					t.Fatal("cancelled normalization changed the caller-owned candidate")
				}
				return nil
			}); err != nil {
				t.Fatal("cancelled normalization retained borrowed candidate custody", err)
			}

			armed.Store(false)
			retryAt := base.Add(2 * time.Minute)
			nowNanos.Store(retryAt.UnixNano())
			retry := requestFor(t, raw)
			retry.OperationID = request.OperationID
			retry.Action = request.Action
			signal, err = provider.Assess(context.Background(), retry)
			wantState := risk.SignalClean
			if count > 0 {
				wantState = risk.SignalPositive
			}
			if err != nil || signal.State != wantState || signal.BreachCount != count || signal.Trust != risk.ServerVerified || signal.Attempt != string(retry.ReplayID) || signal.Tenant != string(retry.TenantID) || signal.Operation != retry.Action {
				t.Fatal("fresh caller lost its own binding or the provider fact after another caller cancelled", err)
			}
			if signal.ObservedAt != first.CheckedAt || signal.ProviderValidUntil != first.ProviderValidUntil || signal.CheckedAt != retryAt || reads.Load() != 1 {
				t.Fatal("normalization cancellation invalidated or renewed the private provider observation")
			}
		})
	}
}
