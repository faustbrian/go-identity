package session

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// OAuthAuthorizationPreAuthAction is the sole action of the OAuth authorization
// transaction profile. It cannot issue, replace or link an identity session.
const OAuthAuthorizationPreAuthAction = "identity.oauth-server.authorize"

// API_OPERATIONS.md's access contract fixes pre-auth transactions at five minutes.
const oauthAuthorizationPreAuthTTL = 5 * time.Minute

// OAuthAuthorizationPreAuthScope freezes the OAuth owner's already-validated
// issuer/environment, exact client registration/version and registered redirect.
// RequestDigest is that owner's nonzero commitment to the complete immutable
// authorization request, including scopes, resource, response type/mode, state,
// nonce and PKCE. The OAuth owner must validate and derive it from its typed
// request; a caller-selected digest, client ID or this projection is not authority.
// Session owns the flow cookie and original transaction lifetime, not OAuth
// request semantics, signing, client policy or authorization continuations.
type OAuthAuthorizationPreAuthScope struct {
	Issuer, Environment, ClientID string
	ClientVersion                 uint64
	RedirectURI                   string
	RequestDigest                 [32]byte
}

// Validate checks bounded structural OAuth scope, not registration, redirect
// allowlisting, request semantics, durable activity or possession of a cookie.
func (s OAuthAuthorizationPreAuthScope) Validate() error {
	if !strings.HasPrefix(s.Issuer, "https://") || !preAuthURL(s.Issuer, true) ||
		!authorityKey(s.Environment, 128) || !authorityKey(s.ClientID, 128) ||
		s.ClientVersion == 0 ||
		!preAuthURL(s.RedirectURI, false) || s.RequestDigest == ([32]byte{}) {
		return ErrInvalidPreAuthTransaction
	}
	return nil
}

func (s OAuthAuthorizationPreAuthScope) validateBinding(b PreAuthBinding) error {
	if s.Validate() != nil || b.Intent.Purpose != PreAuthOAuthAuthorization ||
		b.Intent.Origin != s.Issuer || b.Intent.CallbackURL != s.RedirectURI {
		return ErrInvalidPreAuthTransaction
	}
	return nil
}

// OAuthAuthorizationPreAuthTransactionSpec is the complete private storage
// projection. Native activation requires an explicit compatible scoped issuer
// and persistence owner that retain it losslessly and atomically fence current
// state/version, original flow-cookie possession and consumption. No existing
// ordinary issuer, session-issuance or recovery projection selects this profile.
type OAuthAuthorizationPreAuthTransactionSpec struct {
	Transaction PreAuthTransactionSpec
	Scope       OAuthAuthorizationPreAuthScope
}

// NewOAuthAuthorizationPreAuthTransaction reconstructs immutable structural
// state without issuing a cookie, signing a context, reading policy or creating
// durable authority. The OAuth owner must check current client/version and exact
// validated request before using the original transaction for its selected action.
func NewOAuthAuthorizationPreAuthTransaction(s OAuthAuthorizationPreAuthTransactionSpec) (PreAuthTransaction, error) {
	if s.Scope.validateBinding(s.Transaction.Binding) != nil {
		return PreAuthTransaction{}, ErrInvalidPreAuthTransaction
	}
	p, err := newPreAuthTransaction(s.Transaction)
	if err != nil {
		return PreAuthTransaction{}, err
	}
	p.state.oauthAuthorization = OAuthAuthorizationPreAuthScope{
		Issuer: strings.Clone(s.Scope.Issuer), Environment: strings.Clone(s.Scope.Environment),
		ClientID: strings.Clone(s.Scope.ClientID), ClientVersion: s.Scope.ClientVersion,
		RedirectURI: strings.Clone(s.Scope.RedirectURI), RequestDigest: s.Scope.RequestDigest,
	}
	return p, nil
}

// OAuthAuthorizationBindings returns the original complete private projection.
// Ordinary, provider, recovery and transfer flows have no OAuth projection.
func (p PreAuthTransaction) OAuthAuthorizationBindings() (OAuthAuthorizationPreAuthTransactionSpec, error) {
	if p.state == nil || p.state.oauthAuthorization == (OAuthAuthorizationPreAuthScope{}) {
		return OAuthAuthorizationPreAuthTransactionSpec{}, ErrInvalidPreAuthTransaction
	}
	return OAuthAuthorizationPreAuthTransactionSpec{Transaction: p.state.spec, Scope: p.state.oauthAuthorization}, nil
}

// CheckOAuthAuthorization compares the complete original request scope, flow
// binding, independently derived cookie digest and exclusive lifetime. It grants
// no authentication or active/one-use proof and never consumes or renews a flow.
// The native owner must sample authoritative time after locking current state,
// check current client policy and atomically perform the selected consumption.
func (p PreAuthTransaction) CheckOAuthAuthorization(now time.Time, expected PreAuthBinding, scope OAuthAuthorizationPreAuthScope, cookie TokenDigest) error {
	if p.state == nil || p.state.oauthAuthorization == (OAuthAuthorizationPreAuthScope{}) || scope != p.state.oauthAuthorization {
		return ErrPreAuthDenied
	}
	return p.state.check(now, expected, cookie)
}

// OAuthAuthorizationPreAuthDigest uses the existing pre-auth cookie framing and
// dedicated lookup key with domain golib-preauth-cookie-oauth-authorization-v1
// NUL. It omits Remember and identifier commitments, appending length-prefixed
// issuer, environment, client and redirect, uint64 client version and the exact
// 32-byte request commitment before token size/bytes. It authenticates neither
// OAuth input nor durable activity and does not sign a public authorize context.
func (t Token) OAuthAuthorizationPreAuthDigest(k DigestKey, b PreAuthBinding, scope OAuthAuthorizationPreAuthScope) (TokenDigest, error) {
	if scope.validateBinding(b) != nil {
		return TokenDigest{}, ErrInvalidPreAuthTransaction
	}
	return t.preAuthDigestWithOAuth(k, b, PreAuthProviderBinding{}, SSORecoveryPreAuthScope{}, scope)
}

func (OAuthAuthorizationPreAuthScope) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "session.OAuthAuthorizationPreAuthScope(redacted)")
}
func (OAuthAuthorizationPreAuthScope) MarshalJSON() ([]byte, error) {
	return nil, ErrSecretSerialization
}
func (OAuthAuthorizationPreAuthScope) MarshalText() ([]byte, error) {
	return nil, ErrSecretSerialization
}
func (OAuthAuthorizationPreAuthTransactionSpec) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "session.OAuthAuthorizationPreAuthTransactionSpec(redacted)")
}
func (OAuthAuthorizationPreAuthTransactionSpec) MarshalJSON() ([]byte, error) {
	return nil, ErrSecretSerialization
}
func (OAuthAuthorizationPreAuthTransactionSpec) MarshalText() ([]byte, error) {
	return nil, ErrSecretSerialization
}
