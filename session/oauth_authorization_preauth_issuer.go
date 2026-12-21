package session

import (
	"net/http"
	"strings"
	"time"
)

// OAuthAuthorizationPreAuthCookieName is the fixed host-only OAuth transaction
// cookie. It is separate from the ordinary login flow cookie so signing in
// cannot overwrite the original OAuth authorization transaction's custody.
const OAuthAuthorizationPreAuthCookieName = "__Host-identity_oauth_authorization_flow"

// NewOAuthAuthorizationPreAuthIssuer explicitly selects the existing issuer's
// original entropy, immutable preparation, sole-attempt and commit-gated cookie
// delivery for one exact trusted OAuth authorization scope. The OAuth owner must
// already validate current client/version, registered redirect and its complete
// request commitment. This constructor does no I/O, signing or authentication.
//
// Purpose/action, issuer/redirect and the root's five-minute lifetime must match;
// Cookie must be zero. The separate Secure/HttpOnly host cookie uses SameSite=Lax
// for the top-level authorization journey, as the reference cookie policy
// requires. Remember policy and identifier binding remain absent. The native
// executor must explicitly support this exact schema-4 scope with the existing
// pre-auth issue coordinator, audit, outbox and recovery; this selection grants
// no client-policy, signing, session issuance or flow-consumption authority.
func NewOAuthAuthorizationPreAuthIssuer(executor PreAuthIssuanceExecutor, c PreAuthIssuerConfig, scope OAuthAuthorizationPreAuthScope) (*PreAuthIssuer, error) {
	if scope.Validate() != nil || c.Purpose != PreAuthOAuthAuthorization || c.Action != OAuthAuthorizationPreAuthAction ||
		c.Origin != scope.Issuer || c.CallbackURL != scope.RedirectURI || c.FlowTTL != oauthAuthorizationPreAuthTTL || c.Cookie != (CookiePolicy{}) {
		return nil, ErrInvalidIssuer
	}
	scope.Issuer, scope.Environment, scope.ClientID, scope.RedirectURI = strings.Clone(scope.Issuer), strings.Clone(scope.Environment), strings.Clone(scope.ClientID), strings.Clone(scope.RedirectURI)
	c.Cookie = CookiePolicy{name: OAuthAuthorizationPreAuthCookieName, sameSite: http.SameSiteLaxMode}
	return newPreAuthIssuerWithOAuth(executor, c, FrontchannelCookiePolicy{}, PreAuthProviderBinding{}, PreAuthIssueOperation(), scope)
}

// PrepareOAuthAuthorization creates one original flow ID, nonce and cookie for
// the issuer's exact already-validated OAuth scope. Input supplies only trusted
// command, tenant and correlation; Remember and IdentifierBinding must be zero.
// Retain the preparation unchanged across uncertainty. Issue alone may deliver
// its cookie after an exact fresh known commit; Recover remains outcome-only.
func (s *PreAuthIssuer) PrepareOAuthAuthorization(input PreAuthPrepareInput) (PreparedPreAuthIssuance, error) {
	if s == nil || s.config.Purpose != PreAuthOAuthAuthorization || s.oauthAuthorization == (OAuthAuthorizationPreAuthScope{}) {
		return PreparedPreAuthIssuance{}, ErrInvalidIssuance
	}
	return s.prepare(input, "", nil, SSORecoveryPreAuthScope{})
}

// Dispatch only the explicit OAuth selection here; all original constructors
// and their provider/recovery owners keep their existing projections unchanged.
func (s *PreAuthIssuer) newOwnedPreAuthRecord(spec PreAuthTransactionSpec, recovery SSORecoveryPreAuthScope) (PreAuthTransaction, error) {
	if s.config.Purpose == PreAuthOAuthAuthorization {
		if s.provider != (PreAuthProviderBinding{}) || s.frontchannel != (FrontchannelCookiePolicy{}) || recovery != (SSORecoveryPreAuthScope{}) || s.oauthAuthorization == (OAuthAuthorizationPreAuthScope{}) {
			return PreAuthTransaction{}, ErrInvalidPreAuthTransaction
		}
		return NewOAuthAuthorizationPreAuthTransaction(OAuthAuthorizationPreAuthTransactionSpec{Transaction: spec, Scope: s.oauthAuthorization})
	}
	return s.newPreAuthRecord(spec, recovery)
}

func (s *PreAuthIssuer) projectOwnedPreAuthRecord(record PreAuthTransaction) (PreAuthTransactionSpec, error) {
	if s.config.Purpose == PreAuthOAuthAuthorization {
		bound, err := record.OAuthAuthorizationBindings()
		if err != nil || bound.Scope != s.oauthAuthorization {
			return PreAuthTransactionSpec{}, ErrInvalidPreAuthTransaction
		}
		return bound.Transaction, nil
	}
	return s.projectPreAuthRecord(record)
}

func (s *PreAuthIssuer) checkOwnedPreAuthRecord(record PreAuthTransaction, now time.Time, spec PreAuthTransactionSpec) error {
	if s.config.Purpose == PreAuthOAuthAuthorization {
		return record.CheckOAuthAuthorization(now, spec.Binding, s.oauthAuthorization, spec.Cookie)
	}
	return s.checkPreAuthRecord(record, now, spec)
}
