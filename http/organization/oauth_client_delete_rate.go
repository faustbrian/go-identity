package organizationhttp

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// AdmitOAuthClientDelete admits exactly identity.oauth-server.client-delete
// through this owner's existing atomic actor, tenant and trusted full-IP budgets,
// as required by http/catalog.json's rate.admin selection. The caller must supply
// resolver-owned HTTPS tenant facts and the actual current authenticated user;
// admission grants no client deletion authority. Each call charges a fresh
// attempt, including a repeat or retry; it accepts no idempotency key. Nil error
// means admitted; an audited limit returns ErrRateLimited with bounded ceiling
// seconds in retryAfter. Backend ambiguity or failed auditing returns
// ErrRateUnavailable without a retry hint. Invalid inputs and nil/closed owners
// return ErrInvalidInput before backend access. Denial audits retain the exact
// client-delete operation; no operation override or process-local fallback is
// accepted.
func (l *AdminRateLimiter) AdmitOAuthClientDelete(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (retryAfter time.Duration, err error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.oauth-server.client-delete", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}
