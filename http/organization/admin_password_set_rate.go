package organizationhttp

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// AdmitAdminPasswordSet admits only identity.admin.user-password-set through
// this owner's unchanged atomic actor/tenant/trusted-IP administrative budgets.
// Callers supply resolver-owned HTTPS tenant facts and the current native actor.
// Every request, including receipt retry, charges a fresh administrative attempt.
// No permission or password authority follows. Limits are audited under the exact
// operation; ambiguity/audit failure denies without a retry hint or local fallback.
func (l *AdminRateLimiter) AdmitAdminPasswordSet(ctx context.Context, facts identityhttp.NetworkFacts, user identity.UserID) (time.Duration, error) {
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || !boundedID(string(user)) {
		return 0, identityhttp.ErrInvalidInput
	}
	out, err := l.admitOperation(ctx, facts, "identity.admin.user-password-set", user)
	if err != nil {
		return out.RetryAfter, err
	}
	if !out.Allowed {
		return 0, identityhttp.ErrRateUnavailable
	}
	return 0, nil
}
