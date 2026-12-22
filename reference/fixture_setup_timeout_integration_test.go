//go:build integration

package reference_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/reference"
)

// referenceFixtureSetupTimeout is the one budget for account-graph fixture
// setup: the selected operator migration plan, check and apply, which the
// stores bound with Velocity.PrimaryTimeout. Setup is not under test, so it
// gets a generous default that survives a loaded machine; the live journey
// budgets (HTTP rate, native read and execution deadlines) are set separately
// and stay tight. IDENTITY_REFERENCE_FIXTURE_SETUP_TIMEOUT overrides it with a
// Go duration from 1s to 60s, the most the stores accept.
//
// Velocity.PrimaryTimeout also caps the live counter and velocity primary
// work, so raising it to this budget loosens those live calls too. That is
// acceptable in fixtures only because HTTP.HandlerTimeout (4s) still bounds
// every HTTP request; a journey that bypasses HTTP must not rely on it.
func referenceFixtureSetupTimeout(t testing.TB) time.Duration {
	t.Helper()
	value := os.Getenv("IDENTITY_REFERENCE_FIXTURE_SETUP_TIMEOUT")
	if value == "" {
		return time.Minute
	}
	d, err := time.ParseDuration(value)
	if err != nil || d < time.Second || d > time.Minute {
		t.Fatal("IDENTITY_REFERENCE_FIXTURE_SETUP_TIMEOUT must be a duration from 1s to 60s", value)
	}
	return d
}

// referenceSetupReadiness repeats the unchanged readiness probe until it is
// ready, the fixture setup budget elapses or ctx ends. Each probe keeps the
// server's own per-probe budget; only setup waits longer for a loaded machine.
// It retries only transient codes: a probe that timed out or found the primary
// busy. Any other code, such as schema_incompatible or not_initialized, is a
// real fixture defect and returns at once.
func referenceSetupReadiness(ctx context.Context, t testing.TB, server *reference.Server) reference.Readiness {
	t.Helper()
	return referenceRetryReadiness(ctx, t, referenceFixtureSetupTimeout(t), server.Readiness)
}

func referenceRetryReadiness(ctx context.Context, t testing.TB, budget time.Duration, probe func(context.Context) reference.Readiness) reference.Readiness {
	t.Helper()
	deadline := time.Now().Add(budget)
	for {
		r := probe(ctx)
		if r.Ready || !referenceReadinessTransient(r) || ctx.Err() != nil || !time.Now().Before(deadline) {
			return r
		}
		t.Log("fixture readiness not yet available, retrying", r.Failures)
		select {
		case <-ctx.Done():
			return r
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// referenceReadinessTransient reports whether every failure is one a loaded
// machine can cause and a later probe can clear.
func referenceReadinessTransient(r reference.Readiness) bool {
	if len(r.Failures) == 0 {
		return false
	}
	for _, code := range r.Failures {
		if code != "schema_unavailable" && code != "native_unavailable" {
			return false
		}
	}
	return true
}

func TestReferenceSetupReadinessRetriesOnlyTransientCodes(t *testing.T) {
	for _, c := range []struct {
		code   reference.ReadinessCode
		probes int
	}{
		{"schema_unavailable", 3},
		{"native_unavailable", 3},
		{"schema_incompatible", 1},
		{"not_initialized", 1},
	} {
		probes := 0
		r := referenceRetryReadiness(t.Context(), t, time.Minute, func(context.Context) reference.Readiness {
			probes++
			if probes == 3 {
				return reference.Readiness{Ready: true}
			}
			return reference.Readiness{Failures: []reference.ReadinessCode{c.code}}
		})
		if probes != c.probes || r.Ready != (c.probes == 3) {
			t.Fatal("readiness retry classification changed", c.code, probes, r.Ready)
		}
	}
}
