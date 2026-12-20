package organizationhttp

import (
	"errors"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestSSODomainRateRejectsUnknownOperationAndUnconfiguredOwner(t *testing.T) {
	for _, limiter := range []*AdminRateLimiter{nil, {}} {
		for _, operation := range []string{"identity.sso.domain-challenge", "identity.sso.domain-verify", "identity.sso.provider.update", "other"} {
			retry, err := limiter.AdmitSSODomainChallenge(t.Context(), identityhttp.NetworkFacts{}, operation, "actor")
			if !errors.Is(err, identityhttp.ErrInvalidInput) || retry != 0 {
				t.Fatal("unknown or unconfigured domain budget admitted", err)
			}
		}
	}
}
