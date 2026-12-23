package oauth

import (
	"context"
	"fmt"
	"net/url"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// SigninStartRequest binds the selected existing-account signin to an original
// preauth browser transaction. FlowID/cookie and Remember must match that exact
// primary record; neither their shape nor Caller grants authentication or flow
// possession. Caller is the configured login service acting on that flow, never
// a user selected before provider verification. The native owner authenticates
// original intent, current configuration, policy and risk before issuing state.
// SignupDisabled is required by this profile. Cookie custody is borrowed for
// the bounded call and must not be logged or retained for recovery.
type SigninStartRequest struct {
	TenantID                identity.TenantID
	Provider                ProviderID
	Callback, ErrorCallback ValidatedCallbackURL
	Scopes                  ScopeSet
	SignupDisabled          bool
	// TokenMode selects the direct-token profile: the result returns State and
	// Nonce for a platform client instead of a provider redirect, and only
	// SigninToken can complete the transaction. Redirect-mode transactions are
	// never completed by SigninToken, nor token-mode ones by the callback.
	// Callback and ErrorCallback stay required and validated in token mode:
	// the original preauth intent binds the callback, and the issued signin
	// result carries it as its allowlisted destination.
	TokenMode bool
	// Popup, when nonzero, selects popup delivery: the provider callback in
	// the popup window yields only a sealed result for the opener, and only
	// PopupComplete with the PopupAcknowledgement hashing to this commitment
	// can complete the transaction. It is exclusive with TokenMode, and
	// redirect-mode or token-mode transactions never complete by popup.
	Popup          PopupCommitment
	IdempotencyKey identity.IdempotencyKey
	FlowID         identity.PreAuthTransactionID
	FlowCookie     auth.BearerCredential
	Remember       session.RememberPolicy
	Caller         authorization.DecisionContext
	// Device is the bounded browser identity established by trusted transport,
	// never a provider claim or arbitrary request-body override. It remains a
	// separate abuse dimension from this one login flow's random identifier.
	Origin, Network, Device string
}

// Validate checks bounded original shape only, without IO, cookie verification,
// authority reads, state issuance or consumption. Remember must already be
// resolved; default inference or lifetime renewal at callback is forbidden.
func (r SigninStartRequest) Validate() error {
	if !identifier(string(r.Provider)) || r.Callback.raw == "" || r.ErrorCallback.raw == "" || !r.Scopes.Valid() || !r.SignupDisabled || r.IdempotencyKey == (identity.IdempotencyKey{}) || !visible(r.Device, 1, 128) || r.TokenMode && r.Popup != (PopupCommitment{}) {
		return failure(InvalidInput, nil)
	}
	if _, err := identity.ParsePreAuthTransactionID(string(r.FlowID)); err != nil {
		return failure(InvalidInput, nil)
	}
	if _, err := r.Remember.Bindings(); err != nil {
		return failure(InvalidInput, nil)
	}
	if err := validateRPBrowser(r.TenantID, r.FlowCookie, r.Origin, r.Network); err != nil {
		return err
	}
	c := r.Caller
	if c.Validate() != nil || c.Request.Tenant != authorization.TenantID(r.TenantID) || c.Request.Subject.Kind != authorization.SubjectServiceAccount || c.Request.Action != "identity.oauth.signin-start" || c.Request.Resource.Type != "identity.anonymous-flow" || string(c.Request.Resource.ID) != string(r.FlowID) {
		return failure(InvalidInput, nil)
	}
	return nil
}

// SigninStartResult transfers one durably issued original authorization
// transaction to its browser. It is not provider authentication or a session.
// RedirectURI carries original state/nonce; never log it. Expiry is not renewed
// by replay or delivery. No raw browser cookie is returned by this operation.
// A token-mode start returns State and Nonce instead and leaves RedirectURI
// zero: the platform client asks the provider for an ID token bound to Nonce
// and presents it with State to SigninToken. Both are one-use secrets.
// A popup start returns RedirectURI for the popup window and Channel, the
// popup result channel the opener listens on.
// A form_post start also returns FormPostCorrelation, the secret that binds
// the provider's cross-site POST to this browser for this one transaction.
// The transport delivers it only in the path-scoped frontchannel cookie and
// never returns or logs it otherwise; it is zero for every other mode.
type SigninStartResult struct {
	RedirectURI         url.URL
	State, Nonce        string
	Channel             PopupChannel
	FormPostCorrelation auth.BearerCredential
	TransactionID       string
	ExpiresAt           time.Time
}

// SigninStarter supplies native existing-account initiation. Implementations
// preserve original request custody and preauth/Remember binding under bounded
// cancellation-aware calls; they do not delegate domain stores to applications.
type SigninStarter interface {
	SigninStart(context.Context, SigninStartRequest) (SigninStartResult, error)
}

// Format refuses implicit disclosure of browser and original intent custody.
func (SigninStartRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.SigninStartRequest(redacted)"))
}

// MarshalJSON rejects accidental export of borrowed browser custody.
func (SigninStartRequest) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText rejects implicit original intent and credential export.
func (SigninStartRequest) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// Format redacts original state and nonce in the authorization URL.
func (SigninStartResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.SigninStartResult(redacted)"))
}

// MarshalJSON requires transport to project its explicit authorization result.
func (SigninStartResult) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText rejects implicit authorization URL export.
func (SigninStartResult) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// SigninTokenRequest completes a token-mode signin-start with a provider ID
// token presented directly by a platform client. State selects the original
// transaction, whose one-use nonce the token must carry; the caller cannot
// supply a nonce, user, flow, Remember choice or callback. FlowCookie must be
// the original preauth cookie. Origin, Network and Device are trusted transport
// attribution. The caller owns Credential.IDToken and clears it after the call.
//
// IdempotencyKey keys the operation together with the one-use state: an exact
// retry with the same key and token replays the original outcome without
// redisclosing credentials, while another key or token for a consumed
// transaction is SigninTokenReplayedError.
type SigninTokenRequest struct {
	TenantID                identity.TenantID
	Provider                ProviderID
	State                   string
	Credential              TokenCredential
	IdempotencyKey          identity.IdempotencyKey
	FlowCookie              auth.BearerCredential
	Origin, Network, Device string
}

// Validate checks bounded shape only, without IO, state lookup or token
// verification.
func (r SigninTokenRequest) Validate() error {
	if !identifier(string(r.Provider)) || !canonical32(r.State) || len(r.Credential.IDToken) < 1 || len(r.Credential.IDToken) > 16<<10 || !visible(r.Credential.Audience, 1, 1024) || !visible(r.Device, 1, 128) || r.IdempotencyKey == (identity.IdempotencyKey{}) {
		return failure(InvalidInput, nil)
	}
	return validateRPBrowser(r.TenantID, r.FlowCookie, r.Origin, r.Network)
}

// SigninTokenReplayedError is the definite identity.oauth.signin-token.replayed
// outcome: the transaction was already consumed, by a committed signin or by a
// refused token, under another idempotency key or token, and no session or
// credential is returned. An exact retry with the same key and token replays
// the original outcome, still without redisclosing session credentials; the
// nonce is one-use.
type SigninTokenReplayedError struct{}

func (SigninTokenReplayedError) Error() string { return "oauth: signin-token transaction replayed" }

// SigninTokenCompleter supplies native direct-token signin completion. A token
// that fails verification consumes its transaction and is refused definitely;
// any later attempt on it returns SigninTokenReplayedError.
type SigninTokenCompleter interface {
	SigninToken(context.Context, SigninTokenRequest) (SigninCallbackResult, error)
}

// Format redacts the credential, state and browser custody.
func (SigninTokenRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.SigninTokenRequest(redacted)"))
}

// MarshalJSON rejects export of the credential and browser custody.
func (SigninTokenRequest) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText rejects text export of the credential and browser custody.
func (SigninTokenRequest) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }
