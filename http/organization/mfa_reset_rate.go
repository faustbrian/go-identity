package organizationhttp

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// AdmitMFAReset admits only identity.admin.mfa-reset through this owner's
// existing atomic actor, tenant and trusted full-IP budgets selected by
// http/catalog.json's rate.admin. The caller must supply resolver-owned HTTPS
// tenant facts and the actual current authenticated administrator, not the
// target user. This transport quota grants no reset authority and does not
// replace fresh authorization or independent approval. Each call charges a
// fresh attempt, including a keyed retry. Nil error means admitted; an
// audited limit returns ErrRateLimited and bounded ceiling seconds in
// retryAfter. Backend ambiguity or failed auditing returns ErrRateUnavailable
// without a retry hint. Invalid inputs and nil/closed owners return
// ErrInvalidInput before backend access. It has the same concurrency and
// ownership contract as AdminRateLimiter.
func (l *AdminRateLimiter) AdmitMFAReset(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (retryAfter time.Duration, err error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.admin.mfa-reset", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}
