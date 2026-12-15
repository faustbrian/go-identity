package reference

import (
	"context"
	"fmt"
	"slices"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const phoneSignupAction = "identity.phone.verify"

// PhoneSignupConfiguration opts into public SMS signup, including the original
// number-bound preparation, neutral SMS Send and atomic account/session Verify.
// It borrows the graph's OTP signer, session policy and authorization. Use
// the legacy flags only for histories already installed by the deployment.
type PhoneSignupConfiguration struct {
	Policy                                *phone.NumberPolicy
	CodePolicy                            otp.AttemptPolicy
	RequestKeys                           kernel.RequestKeyConfig
	TemplateID                            string
	TemplateVersion                       uint32
	ProviderVersion                       uint64
	LocaleChain                           []string
	Domain                                kernel.PhoneEnrollmentDomainConfig
	ExistingLegacyOTPCustody              bool
	ExistingLegacyPhonePurpose            bool
	ExistingLegacyIdentifierNormalization bool
}

// Format redacts configured keys and deployment policy.
func (PhoneSignupConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.PhoneSignupConfiguration(redacted)"))
}

// MarshalJSON denies implicit runtime configuration export.
func (PhoneSignupConfiguration) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// MarshalText denies implicit runtime configuration export.
func (PhoneSignupConfiguration) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

type phoneSignupState struct {
	send                *otppg.PhoneSignupSendService
	verify              *otppg.PhoneSignupVerifyService
	preauth             *session.PreAuthIssuer
	bind                func(context.Context, identity.TenantID, string) ([32]byte, error)
	policy              *phone.NumberPolicy
	provider            uint64
	legacyCustody       bool
	legacyPhonePurpose  bool
	legacyNormalization bool
}

func composePhoneSignup(c StoreConfiguration, d ReferenceDependencies, send otppg.SendConfig, crypto *envelope.Service) (*phoneSignupState, error) {
	x, o := c.PhoneSignup, c.OTP
	if x == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_phone_signup"}
	if x.Policy == nil || o == nil || o.Signin == nil || o.PreAuth == nil || c.Session == nil || d.PostgreSQL == nil ||
		x.RequestKeys.Namespace == o.RequestKeys.Namespace || x.RequestKeys.Policy.PolicyVersion != o.RequestKeys.Policy.PolicyVersion ||
		!sameServerAuthorization(x.RequestKeys.Policy.Authorization, o.RequestKeys.Policy.Authorization) {
		return nil, invalid
	}
	signin := *o.Signin
	query := signin.Coordinator.QueryPolicy
	if query == nil || query.PolicyVersion != x.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(query.Authorization, x.RequestKeys.Policy.Authorization) {
		return nil, invalid
	}
	// Verify reads the committed original Send through the selected sender's
	// coordinator, not the consuming coordinator. Install the same explicit
	// query policy on this sender; the shared Send-only profile stays untouched.
	sendQuery := *query
	send.Coordinator.QueryPolicy = &sendQuery
	policy := *x.Policy
	send.Session, send.PreAuthAction = nil, phoneSignupAction
	send.RequestKeys, send.Policy = x.RequestKeys, x.CodePolicy
	send.TemplateID, send.TemplateVersion = x.TemplateID, x.TemplateVersion
	send.ProviderVersion, send.LocaleChain = x.ProviderVersion, slices.Clone(x.LocaleChain)
	sender, err := otppg.NewPhoneSignupSendService(d.PostgreSQL, otppg.PhoneSignupSendConfig{Send: send, Numbers: &policy, Domain: x.Domain}, crypto)
	if err != nil {
		return nil, err
	}
	signin.RequireKnownEmptyFactors = false // A prospective user has no factor account to look up.
	verifier, err := otppg.NewPhoneSignupVerifyService(sender, signin)
	if err != nil {
		return nil, err
	}
	original := *o
	original.PreAuthAction, original.RequestKeys = send.PreAuthAction, x.RequestKeys
	preauth, err := composeOTPPreAuth(d.PostgreSQL, original)
	if err != nil {
		return nil, err
	}
	key := o.IdentifierKey
	return &phoneSignupState{send: sender, verify: verifier, preauth: preauth, policy: &policy, provider: x.ProviderVersion, legacyCustody: x.ExistingLegacyOTPCustody, legacyPhonePurpose: x.ExistingLegacyPhonePurpose, legacyNormalization: x.ExistingLegacyIdentifierNormalization,
		bind: func(ctx context.Context, tenant identity.TenantID, raw string) ([32]byte, error) {
			number, err := policy.Canonicalize(ctx, raw)
			if err != nil {
				return [32]byte{}, invalid
			}
			return phone.SignupIdentifierBinding(number, tenant, key[:])
		}}, nil
}

// PhoneSignupService is the selected native signup owner. Recovery never
// redelivers credentials; HTTP selection is separate.
type PhoneSignupService interface {
	otp.Service
	phone.SignupVerifier
}

// PhoneSignup returns the admitted native signup owner when explicitly enabled.
func (f FeatureSet) PhoneSignup() (PhoneSignupService, error) {
	p, err := f.selectedPhoneSignup()
	if err != nil {
		return nil, err
	}
	return guardedPhoneSignup{state: f.state, owner: p}, nil
}

// PhoneSignupPreAuth returns the original number-bound native preparation owner.
func (f FeatureSet) PhoneSignupPreAuth() (IdentifierBoundPreAuthService, error) {
	p, err := f.selectedPhoneSignup()
	if err != nil {
		return nil, err
	}
	return composedPhonePreAuth{composedPreAuth: composedPreAuth{state: f.state, issuer: p.preauth}, bind: p.bind}, nil
}

func (f FeatureSet) selectedPhoneSignup() (*phoneSignupState, error) {
	s := f.state
	if s == nil {
		return nil, identity.UnavailableError{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.phoneSignup == nil {
		return nil, identity.UnavailableError{}
	}
	return s.features.phoneSignup, nil
}

type guardedPhoneSignup struct {
	state *storeState
	owner *phoneSignupState
}

func (s guardedPhoneSignup) Send(ctx context.Context, r otp.SendRequest) (otp.SendResult, error) {
	w, done, err := (composedPasswordReset{state: s.state}).enter(ctx, r.TenantID)
	if err != nil {
		return otp.SendResult{}, err
	}
	defer done()
	return s.owner.send.Send(w, r)
}

func (s guardedPhoneSignup) Verify(ctx context.Context, r phone.SignupVerifyRequest) (otp.SigninResult, error) {
	w, done, err := (composedPasswordReset{state: s.state}).enter(ctx, r.TenantID)
	if err != nil {
		return otp.SigninResult{}, err
	}
	defer done()
	return s.owner.verify.Verify(w, r)
}

func (s guardedPhoneSignup) ResolvePhoneSignupVerifySource(ctx context.Context, r phone.SignupVerifySourceRequest) (phone.SignupVerifySource, error) {
	w, done, err := (composedPasswordReset{state: s.state}).enter(ctx, r.TenantID)
	if err != nil {
		return phone.SignupVerifySource{}, err
	}
	defer done()
	return s.owner.verify.ResolvePhoneSignupVerifySource(w, r)
}

func (s guardedPhoneSignup) RecoverVerify(ctx context.Context, r otp.SigninRecoveryRequest) (otp.SigninResult, error) {
	w, done, err := (composedPasswordReset{state: s.state}).enter(ctx, r.TenantID)
	if err != nil {
		return otp.SigninResult{}, err
	}
	defer done()
	return s.owner.verify.RecoverVerify(w, r)
}
