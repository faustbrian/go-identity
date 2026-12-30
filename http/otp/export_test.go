package otphttp

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// OverrideRequestTenant makes the check and signin routes build their native
// request with tenant until t ends, bypassing the network resolver's bound.
func OverrideRequestTenant(t testing.TB, tenant identity.TenantID) {
	t.Helper()
	original := requestTenant
	requestTenant = func(identityhttp.NetworkFacts) identity.TenantID { return tenant }
	t.Cleanup(func() { requestTenant = original })
}
