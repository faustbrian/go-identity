package identityhttp

import "context"

// AdmitOAuthAuthorizationPreloginIP applies the catalog's shared rate.auth
// IP-only 20/10m bucket before selected signed-context client display. A client
// ID is not a user identifier or authenticated subject. This preserves the
// existing anonymous auth key/budget and fail-closed admission, not a second
// limiter or a grant to read/consume a flow. The native owner independently
// verifies the actual signed context, cookie and current client/flow policy.
func (l *AuthRateLimiter) AdmitOAuthAuthorizationPreloginIP(ctx context.Context, facts NetworkFacts) (AuthRateResult, error) {
	return l.admitAnonymousAuthIP(ctx, facts)
}
