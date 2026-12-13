package organizationhttp

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// AdmitAPIKeyDeleteExpired admits exactly identity.apikey.delete-expired
// through this owner's existing atomic actor, tenant and trusted full-IP
// budgets selected by http/catalog.json's rate.admin. The caller must supply
// resolver-owned tenant facts and the actual current authenticated user;
// admission grants no API-key deletion authority. Each call charges a fresh
// attempt, including a keyed retry. Nil error means admitted; an audited limit
// returns ErrRateLimited and bounded ceiling seconds in retryAfter. Backend
// ambiguity or failed denial auditing returns ErrRateUnavailable without a
// retry hint. Invalid inputs and nil/closed owners return ErrInvalidInput
// before backend access. Denial audits retain this exact operation without
// broadening other admission methods.
func (l *AdminRateLimiter) AdmitAPIKeyDeleteExpired(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (retryAfter time.Duration, err error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.apikey.delete-expired", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}
