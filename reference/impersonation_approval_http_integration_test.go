//go:build integration

package reference_test

import "testing"

func TestReferencePostgresImpersonationKeyedApprovalHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, impersonationKeyedApproval: true,
	}, true)
}
