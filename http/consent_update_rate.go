package identityhttp

import (
	"context"
	"encoding/hex"

	identity "github.com/faustbrian/go-identity"
)

// AdmitOAuthConsentUpdateIP charges the shared secret IP10/10m bucket before
// primary session lookup for one own-consent narrowing attempt. Every call uses
// a fresh server debit correlation, independently of any client retry key or
// native command. Follow admission with the verified subject's admission; this
// establishes no session, consent ownership or fresh-action authority.
func (l *KeyedSecretRateLimiter) AdmitOAuthConsentUpdateIP(ctx context.Context, facts NetworkFacts) (AuthRateResult, error) {
	return l.admitSessionSecretIP(ctx, facts, "identity.oauth-server.consent-update", "oauth-consent-update-ip")
}

// AdmitOAuthConsentUpdateSubject charges only the shared tenant/subject10/10m
// bucket after this attempt's IP admission and primary authentication. User is
// the verified current subject, never a submitted consent owner. The original
// key preserves subject-debit identity across retries, including a changed IP;
// its purpose is distinct from combined secret admission. No IP recount,
// challenge or fallback is added. Native consent work retains command, intent,
// authorization and recovery custody. Errors, cancellation and Close follow
// the shared secret limiter; an admission is not mutation authority.
func (l *KeyedSecretRateLimiter) AdmitOAuthConsentUpdateSubject(ctx context.Context, facts NetworkFacts, user identity.UserID, key identity.IdempotencyKey) (AuthRateResult, error) {
	const operation = "identity.oauth-server.consent-update"
	if !l.Configured() || ctx == nil || !facts.Valid() || facts.Realm() != RealmTenant || !l.operations[operation] || !ascii(string(user), 128, false) {
		return AuthRateResult{}, ErrInvalidInput
	}
	digest, err := key.Digest(l.config.Key)
	if err != nil {
		return AuthRateResult{}, ErrInvalidInput
	}
	correlation := l.digest("oauth-consent-update-subject", l.config.Namespace, string(facts.TenantID()), string(user), operation, hex.EncodeToString(digest[:]))
	return l.admitSecretBuckets(ctx, facts, user, "", 0, correlation, false, true)
}
