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
func referenceSetupReadiness(ctx context.Context, t testing.TB, server *reference.Server) reference.Readiness {
	t.Helper()
	deadline := time.Now().Add(referenceFixtureSetupTimeout(t))
	for {
		r := server.Readiness(ctx)
		if r.Ready || ctx.Err() != nil || !time.Now().Before(deadline) {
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
