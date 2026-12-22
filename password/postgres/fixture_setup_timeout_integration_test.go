//go:build integration

package passwordpostgres

import (
	"os"
	"testing"
	"time"
)

// passwordFixtureSetupTimeout is the one budget for this harness's fixture
// setup and teardown: creating and dropping the isolated database, pool
// construction, and the migration and install statements. Setup is not under
// test, so it gets a generous default that survives a loaded machine; the
// native service and journey budgets stay as configured.
// IDENTITY_REFERENCE_FIXTURE_SETUP_TIMEOUT overrides it with a Go duration
// from 1s to 60s, matching the Reference fixtures.
func passwordFixtureSetupTimeout(t testing.TB) time.Duration {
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
