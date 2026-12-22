package postgres

import (
	"context"
	"fmt"
	"net/netip"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/oauth/onetap"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

type oneTapCredentialProfile uint8

const (
	oneTapGoogleCredential oneTapCredentialProfile = iota + 1
	oneTapSignedAssertion
)

// NewAssertionOneTapStartService explicitly selects callback-only generic OIDC
// direct assertions. The exact trusted provider, issuer/client, browser nonce
// and policy remain in the original durable One Tap command. No exchange or
// named-provider driver is selected; existing Google constructors are unchanged.
func NewAssertionOneTapStartService(pool *database.Pool, c OneTapStartConfig) (*OneTapStartService, error) {
	return newSelectedOneTapStartService(pool, c, session.PreAuthProviderCallback, oneTapSignedAssertion)
}

// NewAssertionOneTapCompletionService selects only the neutral start owner's
// exact existing-linked-account profile. It does not select signup, account
// linking, redirect, mailbox identity mapping or an MFA bypass.
func NewAssertionOneTapCompletionService(start *OneTapStartService, c OneTapCompletionConfig) (*OneTapCompletionService, error) {
	if start == nil || start.credentialProfile != oneTapSignedAssertion || start.signup != nil || c.HostedDomain != "" {
		return nil, identity.InvalidInputError{Field: "oauth_onetap_completion"}
	}
	return newOneTapCompletionService(start, c, session.PreAuthProviderCallback)
}

// OneTapAssertionCallbackRequest borrows one direct assertion and exact original
// browser cookie. Network and Device come from trusted transport, not raw claims.
// Do not retain, log or mutate input while AssertionCallback is running.
type OneTapAssertionCallbackRequest struct {
	FlowID     identity.PreAuthTransactionID
	FlowCookie auth.BearerCredential
	Callback   onetap.AssertionCallback
	Network    netip.Addr
	Device     string
}

// AssertionCallback verifies the configured strict generic issuer and original
// nonce/browser/CSRF, then commits the existing linked account's session with
// original one-use flow/grant consumption. Only a fresh commit delivers custody;
// unknown outcomes use receipt-only recovery, never a new assertion attempt.
func (s *OneTapCompletionService) AssertionCallback(ctx context.Context, r OneTapAssertionCallbackRequest) (OneTapCallbackResult, error) {
	if s == nil || s.start == nil || s.start.credentialProfile != oneTapSignedAssertion {
		return OneTapCallbackResult{}, identity.InvalidInputError{Field: "oauth_onetap_callback"}
	}
	return s.callback(ctx, oneTapCallbackRequest{FlowID: r.FlowID, FlowCookie: r.FlowCookie, Network: r.Network, Device: r.Device, Callback: oneTapSubmittedCallback{Origin: r.Callback.Origin, CSRFCookies: r.Callback.CSRFCookies, CSRFBody: r.Callback.CSRFBody, Credential: r.Callback.Assertion}})
}

type oneTapSubmittedCallback struct {
	Origin, Redirect      string
	CSRFCookies, CSRFBody []string
	Credential            oauth.SignedAssertion
}
type oneTapCallbackRequest struct {
	FlowID     identity.PreAuthTransactionID
	FlowCookie auth.BearerCredential
	Callback   oneTapSubmittedCallback
	Network    netip.Addr
	Device     string
}

func oneTapLegacySubmission(c onetap.Callback) oneTapSubmittedCallback {
	return oneTapSubmittedCallback{Origin: c.Origin, Redirect: c.Redirect, CSRFCookies: c.CSRFCookies, CSRFBody: c.CSRFBody, Credential: oauth.SignedAssertion{IDToken: c.Credential.IDToken}}
}
func oneTapLegacyRequest(r OneTapCallbackRequest) oneTapCallbackRequest {
	return oneTapCallbackRequest{FlowID: r.FlowID, FlowCookie: r.FlowCookie, Callback: oneTapLegacySubmission(r.Callback), Network: r.Network, Device: r.Device}
}

//sumtype:decl
type oneTapCallbackValidator interface {
	validate(context.Context, onetap.ProviderBoundAdapterBinding, oneTapSubmittedCallback) (onetap.ProviderBoundResult, error)
	oneTapValidator()
}
type oneTapGoogleValidator struct {
	validator *onetap.ProviderBoundValidator
}
type oneTapAssertionValidator struct{ validator *onetap.AssertionValidator }

func (oneTapGoogleValidator) oneTapValidator()    {}
func (oneTapAssertionValidator) oneTapValidator() {}
func (v oneTapGoogleValidator) validate(ctx context.Context, b onetap.ProviderBoundAdapterBinding, c oneTapSubmittedCallback) (onetap.ProviderBoundResult, error) {
	return v.validator.Validate(ctx, b, onetap.Callback{Origin: c.Origin, Redirect: c.Redirect, CSRFCookies: c.CSRFCookies, CSRFBody: c.CSRFBody, Credential: oauth.GoogleCredential{IDToken: c.Credential.IDToken}})
}
func (v oneTapAssertionValidator) validate(ctx context.Context, b onetap.ProviderBoundAdapterBinding, c oneTapSubmittedCallback) (onetap.ProviderBoundResult, error) {
	if c.Redirect != "" {
		return onetap.ProviderBoundResult{}, identity.ForbiddenError{}
	}
	return v.validator.Validate(ctx, b, onetap.AssertionCallback{Origin: c.Origin, CSRFCookies: c.CSRFCookies, CSRFBody: c.CSRFBody, Assertion: c.Credential})
}

func (s *OneTapStartService) preAuthCommitment(record session.PreAuthTransaction) (identity.FeatureField, error) {
	if s.link != nil {
		return sessionpg.OneTapLinkStartPreAuthField(record)
	}
	if s.credentialProfile == oneTapSignedAssertion {
		return sessionpg.AssertionOneTapStartPreAuthField(record)
	}
	return sessionpg.OneTapStartPreAuthField(record)
}
func (s *OneTapStartService) stagePreAuth(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, record session.PreAuthTransaction) error {
	if s.credentialProfile == oneTapSignedAssertion {
		return sessionpg.StageAssertionOneTapStartPreAuth(ctx, w, owner, command, s.config().Session, record, s.selected)
	}
	return sessionpg.StageOneTapStartPreAuth(ctx, w, owner, command, s.config().Session, record, s.selected)
}
func (s *OneTapStartService) requirePreAuth(ctx context.Context, w kernel.Work, record session.PreAuthTransaction) error {
	if s.credentialProfile == oneTapSignedAssertion {
		return sessionpg.RequireAssertionOneTapPreAuth(ctx, w, s.config().Session, record, s.selected)
	}
	return sessionpg.RequireProviderPreAuth(ctx, w, s.config().Session, record, s.selected)
}

// Format redacts original assertion and browser custody.
func (OneTapAssertionCallbackRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("[REDACTED]"))
}

// MarshalJSON refuses accidental private input export.
func (OneTapAssertionCallbackRequest) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText refuses accidental private input export.
func (OneTapAssertionCallbackRequest) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
