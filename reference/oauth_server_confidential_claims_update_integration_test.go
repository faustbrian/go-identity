//go:build integration

package reference_test

import "testing"

func TestReferencePostgresConfidentialEmailClientUpdateHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthConfidentialOIDCEmail: true,
		oauthOIDCClientUpdate: &referenceOIDCClientUpdateWitness{selected: true, email: true},
	})
}
