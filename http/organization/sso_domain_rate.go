package organizationhttp

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

// AdmitSSODomainChallenge admits only the catalog's rate.admin challenge
// operation through this owner's existing atomic actor/tenant/full-IP budgets.
// Verification is intentionally rejected: its canonical rate.provider belongs
// to AuthRateLimiter and a real configured provider. Every HTTP retry debits a
// fresh attempt; failed denial auditing and backend ambiguity fail closed.
func (l *AdminRateLimiter) AdmitSSODomainChallenge(ctx context.Context, facts identityhttp.NetworkFacts, operation string, user identity.UserID) (time.Duration, error) {
	if operation != "identity.sso.domain-challenge" || !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, organization.Operation(operation), user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}
