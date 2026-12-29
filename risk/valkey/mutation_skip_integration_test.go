//go:build integration

package valkey

import (
	"os"
	"testing"
)

// skipUnderMutation skips a live row in the scheduled mutation run, which
// sets IDENTITY_RISK_VALKEY_MUTATION and holds only the standalone and
// replicated fixtures. These rows need another fixture lease or disturb the
// replicated pair for every later mutant; the units cover the same code.
// The required integration job never sets the variable, so it runs them.
func skipUnderMutation(t *testing.T) {
	t.Helper()
	if os.Getenv("IDENTITY_RISK_VALKEY_MUTATION") != "" {
		t.Skip("needs another fixture lease or disturbs the shared pair; skipped in the mutation run")
	}
}
