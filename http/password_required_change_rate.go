package identityhttp

import "context"

// AdmitRequiredPasswordChangeIP charges every change-only ingress against the
// existing shared secret IP budget before native capability/browser admission.
// An unauthenticated key cannot suppress this debit. The native original Work
// must separately authenticate and charge its bound capability/user counters;
// this admission grants no mutation authority and introduces no other operation.
func (l *KeyedSecretRateLimiter) AdmitRequiredPasswordChangeIP(ctx context.Context, facts NetworkFacts) (AuthRateResult, error) {
	return l.admitSessionSecretIP(ctx, facts, "identity.password.change", "required-password-change-ip")
}
