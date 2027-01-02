package otphttp

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// OverrideRequestTenant makes the check and signin routes build their native
// request with tenant until t ends, bypassing the network resolver's bound.
// It replaces a package variable, so a test that uses it must not call
// t.Parallel.
func OverrideRequestTenant(t testing.TB, tenant identity.TenantID) {
	t.Helper()
	original := requestTenant
	requestTenant = func(identityhttp.NetworkFacts) identity.TenantID { return tenant }
	t.Cleanup(func() { requestTenant = original })
}

// OverrideSigninDecodedStep runs step just after the signin body is decoded,
// until t ends. Tests using it must not call t.Parallel().
func OverrideSigninDecodedStep(t testing.TB, step func()) {
	t.Helper()
	original := signinDecodedStep
	signinDecodedStep = step
	t.Cleanup(func() { signinDecodedStep = original })
}
