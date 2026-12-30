package otphttp

import (
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// requestTenant is the tenant the check and signin routes put in their
// native request. It is the resolved tenant; tests replace it to prove the
// request bound still refuses a tenant the resolver would never admit.
var requestTenant = func(facts identityhttp.NetworkFacts) identity.TenantID { return facts.TenantID() }
