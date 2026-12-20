//go:build integration

package reference_test

import "testing"

func TestReferencePostgresManagedConfidentialOIDCPhoneHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, oauthConfidentialOIDCPhone: true,
	}, true)
}
