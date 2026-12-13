//go:build integration

package reference_test

import (
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestReferencePostgresUserAnonymizationNativeTOTPReplacementNumericOutputErasure(t *testing.T) {
	runReferenceNativeTOTPReplacementOutputErasure(t, kernel.UserAnonymizeTOTPReplacementOutputNumericMigrationSource{Version: 1, ValidationVersion: 2})
}
