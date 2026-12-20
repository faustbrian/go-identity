//go:build integration

package reference_test

import (
	"os"
	"testing"
)

// TestReferencePostgresToolkitAuthHeaders reuses the genuine public signup,
// organization creation and isolated external-consumer seam. The child checks
// reusable header fixtures against native current bearer authorization and
// anonymous denial; Reference never imports the testing module.
func TestReferencePostgresToolkitAuthHeaders(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ORGANIZATION_LIST_BINARY") == "" {
		t.Skip("no isolated identitytest header-fixture consumer supplied")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, postgresBaseline: true})
}
