package identityhttp

import (
	"context"

	identity "github.com/faustbrian/go-identity"
)

// AdmitOAuthConsentDeleteIP charges the shared secret IP10/10m bucket before
// primary session lookup for one own-consent withdrawal attempt. It selects only
// canonical repeat consent deletion and uses a fresh server debit correlation
// for every call, never a client retry key or native mutation command. Follow
// successful admission with the current authenticated subject's admission.
// Admission grants no session, consent ownership or fresh-action authority.
func (l *KeyedSecretRateLimiter) AdmitOAuthConsentDeleteIP(ctx context.Context, facts NetworkFacts) (AuthRateResult, error) {
	return l.AdmitInspectionIP(ctx, facts, "identity.oauth-server.consent-delete")
}

// AdmitOAuthConsentDeleteSubject charges only the shared tenant/subject10/10m
// bucket after the same attempt's IP admission and primary authentication. User
// must be the current authenticated subject, not a submitted consent owner.
// Every call has an independent fresh rate-debit correlation, including repeat
// withdrawals. No challenge, request key, mutation command or fallback is added;
// the native consent owner retains mutation, authorization and dedupe custody.
// Errors, cancellation, deadlines and Close follow the shared secret limiter.
func (l *KeyedSecretRateLimiter) AdmitOAuthConsentDeleteSubject(ctx context.Context, facts NetworkFacts, user identity.UserID) (AuthRateResult, error) {
	const operation = "identity.oauth-server.consent-delete"
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != RealmTenant || !l.inspectionOperations[operation] || !ascii(string(user), 128, false) {
		return AuthRateResult{}, ErrInvalidInput
	}
	command, err := identity.NewCommandID()
	if err != nil {
		return AuthRateResult{}, ErrRateUnavailable
	}
	correlation := l.digest("inspection-subject", l.config.Namespace, string(facts.TenantID()), operation, string(command))
	return l.admitSecretBuckets(ctx, facts, user, "", 0, correlation, false, true)
}
