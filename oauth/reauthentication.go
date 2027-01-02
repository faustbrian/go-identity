package oauth

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// ReauthenticationAuthorization opts the strict generic OIDC code/query/S256
// provider into exactly max_age=0, preserving original state, nonce, PKCE and
// immutable profile. OIDC Core 3.1.2.1 requires explicit auth_time when max_age
// is requested (https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest).
// No option map, prompt selection or other protocol is admitted. Ordinary
// Authorization and Provider remain unchanged; Google Accounts' issuer-variant
// selection is outside this strict generic profile. The native owner must bind
// original purpose, current session, provider and subject; this URL does not.
func (p *OIDCProvider) ReauthenticationAuthorization(ctx context.Context, a AuthorizationParameters) (AuthorizationRequest, error) {
	if p == nil || p.googleAccounts {
		return AuthorizationRequest{}, failure(InvalidInput, ctx)
	}
	request, err := p.Authorization(ctx, a)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	// Ordinary Authorization renders the complete fixed query and configuration
	// forbids an endpoint query, so this cannot duplicate or replace caller input.
	request.url += "&max_age=0"
	return request, nil
}

// ReauthenticationExchange performs the existing validated original code/nonce
// exchange once, returning only verified provider identity/evidence. startedAt
// and deadline must come from the trusted native original transaction, never
// browser input or a renewed window. Zero, inverted, future or expired windows
// deny before provider IO. Remaining duration against the configured trusted
// clock bounds active exchange along with provider and earlier caller deadlines.
//
// Success additionally requires explicit signed auth_time at/after the exact
// startedAt and not after trusted current time, with original deadline and signed
// ID-token exp still live. Token iat is not authentication. startedAt comes from
// another clock, such as database time, so the window is judged at
// identity.DeadlineInstant(now, startedAt), and auth_time may precede startedAt
// by at most identity.MaximumStampLead; an earlier auth_time is refused. No other
// skew is allowed: auth_time after trusted current time is refused, and
// whole-second providers may still need the next second. EvidenceExpiresAt is capped by deadline and original
// signed exp; signed ID-token times are never rewritten or renewed.
//
// Received tokens are destroyed on every return and never exposed. Native state
// admission, current session/subject/provider binding, one-use custody and proof
// issuance remain outside this edge. There is no retry, fallback, link or local
// session. Provider errors retain their classification, including Unknown; a
// window closing after successful exchange cannot imply an unattempted code.
// The caller retains callback/PKCE destruction. Concurrency/lifetime are Exchange's.
func (p *OIDCProvider) ReauthenticationExchange(ctx context.Context, input identity.OAuthCallbackInput, verifier PKCEVerifier, nonce string, startedAt, deadline time.Time) (ProviderIdentity, error) {
	if ctx == nil || !p.ready() || p.googleAccounts || startedAt.IsZero() || deadline.IsZero() || !startedAt.Before(deadline) {
		return ProviderIdentity{}, failure(InvalidInput, ctx)
	}
	if ctx.Err() != nil {
		return ProviderIdentity{}, failure(Unavailable, ctx)
	}
	now := p.config.Clock.Now()
	at, err := identity.DeadlineInstant(now, startedAt)
	if err != nil || !at.Before(deadline) {
		return ProviderIdentity{}, failure(InvalidInput, ctx)
	}
	bounded, cancel := context.WithTimeout(ctx, deadline.Sub(now))
	defer cancel()
	result, err := p.Exchange(bounded, input, verifier, nonce)
	defer result.Tokens.Destroy()
	if err != nil {
		return ProviderIdentity{}, err
	}
	cancellationCheckpoint(ctx, checkpointReauthExchanged)
	if bounded.Err() != nil {
		return ProviderIdentity{}, failure(Unknown, bounded)
	}
	now = p.config.Clock.Now()
	at, err = identity.DeadlineInstant(now, startedAt)
	authenticatedAt, explicit := result.Identity.AuthenticationTime()
	expiresAt := result.Identity.IDTokenExpiresAt()
	if !explicit || err != nil || reauthenticatedBeforeStart(authenticatedAt, startedAt) || authenticatedAt.After(now) || !at.Before(deadline) || expiresAt.IsZero() || !at.Before(expiresAt) {
		return ProviderIdentity{}, failure(InvalidProof, bounded)
	}
	result.Identity.evidenceExpiresAt = deadline
	if expiresAt.Before(deadline) {
		result.Identity.evidenceExpiresAt = expiresAt
	}
	return result.Identity, nil
}

// reauthenticatedBeforeStart reports whether a provider authentication time
// precedes a reauthentication start by more than identity.MaximumStampLead.
// The start is stamped on another clock, such as database time, so an
// auth_time within the lead before it is a fresh reauthentication, and an
// earlier one is not.
func reauthenticatedBeforeStart(authenticatedAt, startedAt time.Time) bool {
	return authenticatedAt.IsZero() || authenticatedAt.Add(identity.MaximumStampLead).Before(startedAt)
}
