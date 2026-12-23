package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// SignupServiceConfig explicitly selects first-account creation for one strict
// generic OIDC provider. PolicyVersion versions the caller's opt-in permission;
// it must change when signup or mailbox policy changes. Provider is borrowed,
// must be Start.Providers' sole provider, and must project the signed email and
// email_verified claims with NewOIDCProviderWithClaims. Address and Domain must
// match the identifier comparison/reuse policy used by other registrations.
// Install kernel account/identifier/retired-subject history, the OAuth session
// suffix, and MFA OAuthSignupMigrationSource before enabling this profile.
// Existing signin is never broadened. No account is linked by mailbox equality.
type SignupServiceConfig struct {
	Start         SigninServiceConfig
	Completion    SigninCompletionConfig
	Provider      *oauth.OIDCProvider
	Address       email.AddressParser
	Domain        kernel.OAuthSignupDomainConfig
	PolicyVersion uint64
}

// SignupService owns explicit first-account signup using the existing native
// state, provider exchange, risk, transaction and session owners. It starts no
// resources. Borrowed dependencies must outlive concurrent bounded calls.
type SignupService struct{ complete *SigninCompletionService }

type signupState struct {
	domain     *kernel.OAuthSignupDomain
	address    email.AddressParser
	comparison string
	policy     uint64
}

// NewSignupService freezes the explicit profile without IO or migrations. A
// private profile commitment separates its state from ordinary signin, including
// when the caller uses the same base configuration ID and provider.
func NewSignupService(pool *database.Pool, c SignupServiceConfig) (*SignupService, error) {
	invalid := identity.InvalidInputError{Field: "oauth_signup_configuration"}
	if c.Provider == nil || c.PolicyVersion == 0 || len(c.Start.Providers) != 1 || c.Start.Providers[0] != c.Provider {
		return nil, invalid
	}
	if _, err := c.Address.Parse(email.AddressInput("signup-policy-probe@example.test")); err != nil {
		return nil, invalid
	}
	start, err := NewSigninService(pool, c.Start)
	if err != nil {
		return nil, err
	}
	domain, err := kernel.NewOAuthSignupDomain(start.directory, c.Domain)
	if err != nil {
		return nil, err
	}
	frame, err := json.Marshal(struct {
		Start               [32]byte
		Profile, Comparison string
		Policy              uint64
	}{start.profile, "generic-oidc-first-account-v1", c.Domain.ComparisonProfile, c.PolicyVersion})
	if err != nil {
		return nil, invalid
	}
	start.profile = sha256.Sum256(frame)
	clear(frame)
	completion, err := NewSigninCompletionService(start, c.Completion)
	if err != nil {
		return nil, err
	}
	completion.signup = &signupState{domain: domain, address: c.Address, comparison: c.Domain.ComparisonProfile, policy: c.PolicyVersion}
	return &SignupService{complete: completion}, nil
}

// SignupStart authenticates the original preauth browser and issues state only
// for this explicit creation profile. SignupDisabled must remain true: implicit
// creation through ordinary signin is not selected by this operation. The
// direct-token and popup modes are not selected for signup and are refused.
func (s *SignupService) SignupStart(ctx context.Context, r oauth.SigninStartRequest) (oauth.SigninStartResult, error) {
	if s == nil || s.complete == nil || r.TokenMode || r.Popup != (oauth.PopupCommitment{}) {
		return oauth.SigninStartResult{}, identity.InvalidInputError{Field: "oauth_signup_start"}
	}
	return s.complete.start.SigninStart(ctx, r)
}

// SigninStart implements existing initiation transport for this explicitly
// selected signup owner. It does not broaden ordinary SigninService behavior.
func (s *SignupService) SigninStart(ctx context.Context, r oauth.SigninStartRequest) (oauth.SigninStartResult, error) {
	return s.SignupStart(ctx, r)
}

// SigninCallbackRateSource authenticates original signup state/browser metadata
// without consuming state, exchanging a code or selecting an identity.
func (s *SignupService) SigninCallbackRateSource(ctx context.Context, r oauth.SigninCallbackRequest) (oauth.CallbackRateContext, error) {
	if s == nil || s.complete == nil {
		return oauth.CallbackRateContext{}, identity.InvalidInputError{Field: "oauth_signup_callback"}
	}
	return s.complete.start.SigninCallbackRateSource(ctx, r)
}

// Callback creates one new user, verified mailbox and provider credential and
// issues its original session atomically. Occupied or retired mailboxes/subjects,
// unverified email and every failed authority check deny; existing users are
// never selected or linked. The result describes the resulting authenticated
// signin. Retried commits disclose no bearer or CSRF and never exchange again.
func (s *SignupService) Callback(ctx context.Context, r oauth.SigninCallbackRequest) (oauth.SigninCallbackResult, error) {
	if s == nil || s.complete == nil {
		return oauth.SigninCallbackResult{}, identity.InvalidInputError{Field: "oauth_signup_callback"}
	}
	return s.complete.Callback(ctx, r)
}

// Format redacts configuration and borrowed provider/identifier custody.
func (SignupServiceConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.SignupServiceConfig(redacted)"))
}
func (SignupServiceConfig) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (SignupServiceConfig) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (*SignupService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.SignupService(redacted)"))
}
func (*SignupService) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}
func (*SignupService) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

// FormPostCallbackRateSource implements oauth.FormPostSignin for this
// explicitly selected signup owner.
func (s *SignupService) FormPostCallbackRateSource(ctx context.Context, r oauth.FormPostCallbackRequest) (oauth.CallbackRateContext, error) {
	if s == nil || s.complete == nil {
		return oauth.CallbackRateContext{}, identity.InvalidInputError{Field: "oauth_signup_form_post"}
	}
	return s.complete.FormPostCallbackRateSource(ctx, r)
}

// FormPostCallback completes a form_post callback through this signup owner,
// with the same front-channel proof as signin.
func (s *SignupService) FormPostCallback(ctx context.Context, r oauth.FormPostCallbackRequest) (oauth.SigninCallbackResult, error) {
	if s == nil || s.complete == nil {
		return oauth.SigninCallbackResult{}, identity.InvalidInputError{Field: "oauth_signup_form_post"}
	}
	return s.complete.FormPostCallback(ctx, r)
}

var _ oauth.FormPostSignin = (*SignupService)(nil)
