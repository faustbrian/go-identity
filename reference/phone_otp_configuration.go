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
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// PhoneOTPSigninConfiguration independently selects verified-phone SMS-code
// signin, never phone/password login or enrollment. OTP.Signin and OTP.PreAuth
// supply the common session, authority and original-flow policies. CodePolicy
// explicitly selects a consuming-only signin code profile. The
// selected native owner always requires known-empty current factor authority.
// RequestKeys needs its own namespace and the same authorization/revision as
// OTP; SMS template/provider/locales are explicit, not the email defaults.
// Construction freezes configuration without IO; dependencies remain borrowed.
type PhoneOTPSigninConfiguration struct {
	Policy          *phone.NumberPolicy
	CodePolicy      otp.AttemptPolicy
	RequestKeys     kernel.RequestKeyConfig
	TemplateID      string
	TemplateVersion uint32
	ProviderVersion uint64
	LocaleChain     []string
	// TOTP explicitly selects a non-final MFA continuation for recipients
	// with confirmed TOTP and its native completion owner. Nil keeps the
	// known-empty-factor single-factor profile. Only TOTP is supported; no
	// recovery-code, second SMS or trusted-device fallback follows selection.
	TOTP *PhoneOTPTOTPConfiguration
}

// PhoneOTPTOTPConfiguration selects the SMS-code primary's MFA challenge and
// its TOTP completion. Completion retains MagicLinkTOTPConfiguration's bounded
// counter, encryption and comparison-key semantics; the graph injects the
// original OTP signin coordinator, session, issuer and browser keys.
type PhoneOTPTOTPConfiguration struct {
	Challenge  otppg.PhoneMFAChallengeConfig
	Completion MagicLinkTOTPConfiguration
}

// Format redacts signing, comparison and envelope configuration.
func (PhoneOTPTOTPConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.PhoneOTPTOTPConfiguration(redacted)"))
}

// MarshalJSON denies implicit configuration export.
func (PhoneOTPTOTPConfiguration) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// MarshalText denies implicit configuration export and map-key use.
func (PhoneOTPTOTPConfiguration) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// Format redacts deployment keys and borrowed policy.
func (PhoneOTPSigninConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.PhoneOTPSigninConfiguration(redacted)"))
}

// MarshalJSON denies implicit configuration export.
func (PhoneOTPSigninConfiguration) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// MarshalText denies implicit configuration export and map-key use.
func (PhoneOTPSigninConfiguration) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

type phoneOTPSigninState struct {
	owner    *otppg.PhoneSigninService
	preauth  *session.PreAuthIssuer
	bind     func(context.Context, identity.TenantID, string) ([32]byte, error)
	policy   *phone.NumberPolicy
	provider uint64
	totp     *magicLinkTOTPService
}

func composePhoneOTPSignin(c StoreConfiguration, d ReferenceDependencies, send otppg.SendConfig, crypto *envelope.Service, evaluator risk.Evaluator) (*phoneOTPSigninState, error) {
	if c.PhoneOTPSignin == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_phone_otp_signin"}
	selected, o := c.PhoneOTPSignin, c.OTP
	if selected.Policy == nil || o == nil || o.Signin == nil || o.PreAuth == nil || c.Session == nil || d.PostgreSQL == nil || selected.RequestKeys.Namespace == o.RequestKeys.Namespace || selected.RequestKeys.Policy.PolicyVersion != o.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(selected.RequestKeys.Policy.Authorization, o.RequestKeys.Policy.Authorization) {
		return nil, invalid
	}
	policy := *selected.Policy
	send.Session, send.PreAuthAction = nil, "identity.phone.signin"
	send.RequestKeys = selected.RequestKeys
	send.Policy = selected.CodePolicy
	send.TemplateID, send.TemplateVersion = selected.TemplateID, selected.TemplateVersion
	send.ProviderVersion, send.LocaleChain = selected.ProviderVersion, slices.Clone(selected.LocaleChain)
	native := otppg.PhoneSigninConfig{Policy: &policy, Send: send, Signin: *o.Signin}
	if native.Signin.LastLoginMethod != nil || native.Signin.LastLoginMethodID != "" {
		return nil, identity.InvalidInputError{Field: "reference_phone_otp_last_login"}
	}
	if phoneOTPLastLoginSelected(c) {
		lastLogin := *c.Session.LastLoginMethod
		native.Signin.LastLoginMethod, native.Signin.LastLoginMethodID = &lastLogin, PhoneOTPLoginMethod
	}
	var owner *otppg.PhoneSigninService
	var err error
	if selected.TOTP == nil {
		owner, err = otppg.NewPhoneSigninService(d.PostgreSQL, native, crypto)
	} else {
		owner, err = otppg.NewPhoneMFASigninService(d.PostgreSQL, native, selected.TOTP.Challenge, crypto)
	}
	if err != nil {
		return nil, err
	}
	totp, err := composePhoneOTPTOTP(c, d, owner, evaluator)
	if err != nil {
		return nil, err
	}
	original := *o
	original.PreAuthAction, original.RequestKeys = send.PreAuthAction, selected.RequestKeys
	preauth, err := composeOTPPreAuth(d.PostgreSQL, original)
	if err != nil {
		return nil, err
	}
	key := o.IdentifierKey
	return &phoneOTPSigninState{owner: owner, preauth: preauth, policy: &policy, provider: selected.ProviderVersion, totp: totp, bind: func(ctx context.Context, tenant identity.TenantID, raw string) ([32]byte, error) {
		number, err := policy.Canonicalize(ctx, raw)
		if err != nil {
			return [32]byte{}, invalid
		}
		return phone.OTPSigninIdentifierBinding(number, tenant, key[:])
	}}, nil
}

// composePhoneOTPTOTP derives completion custody only from the selected OTP
// signin graph: its coordinator, session store, issuer, CSRF key and original
// browser keys. Counters must use the graph's durable risk namespace/policy.
func composePhoneOTPTOTP(c StoreConfiguration, d ReferenceDependencies, primary *otppg.PhoneSigninService, evaluator risk.Evaluator) (*magicLinkTOTPService, error) {
	t := c.PhoneOTPSignin.TOTP
	if t == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_phone_otp_totp"}
	o := c.OTP
	// The continuation records the OTP signin command policy version, which
	// completion compares; an unset version would match nothing real.
	if o == nil || o.PolicyVersion == 0 {
		return nil, identity.InvalidInputError{Field: "reference_phone_otp_totp_policy_version"}
	}
	keys, ok := d.EnvelopeKeys.(*keyring.Provider)
	if !ok || keys == nil || primary == nil || o.Signin == nil {
		return nil, invalid
	}
	n, s := t.Completion, *o.Signin
	if n.MaximumDuration <= 0 || n.MaximumDuration > o.Timeout || n.Counters.Schema != c.Velocity.Schema || n.Counters.CommandCounters == nil || n.Counters.CommandCounters.Policy != c.Velocity.Native.Policy {
		return nil, invalid
	}
	admitted, err := n.Counters.CommandCounters.Policy.Admit("identity.mfa.totp-verify")
	if err != nil || admitted.PolicyVersion != n.Counters.PolicyVersion {
		return nil, invalid
	}
	cookies := make(map[uint32]session.DigestKey, len(o.Store.PreAuthCookieKeys))
	for version, raw := range o.Store.PreAuthCookieKeys {
		key, err := session.NewDigestKey(version, raw)
		if err != nil {
			return nil, invalid
		}
		cookies[version] = key
	}
	config := MagicLinkTOTPCompletionConfig{
		MaximumDuration: n.MaximumDuration, ConfigurationID: n.ConfigurationID, PolicyID: n.PolicyID,
		Coordinator: s.Coordinator, Issuer: t.Challenge.Issuer, Session: s.Session,
		Profile:       sessionpg.MagicLinkAdmissionConfig(s.Profile),
		SessionIssuer: s.Issuer, CSRF: s.CSRFKey, CookieKeys: cookies,
		Risk:     risk.ProtectedProviderAdmissionCustodyConfig{Evaluation: evaluator, ConfigurationID: n.ConfigurationID, Keys: n.RiskKeys},
		Counters: n.Counters, ComparisonKey: n.ComparisonKey, ComparisonKeyVersion: n.ComparisonKeyVersion, ActiveEnvelopeKeyID: n.ActiveEnvelopeKeyID,
	}
	service, err := newPhoneOTPTOTPService(d.PostgreSQL, primary, config, keys)
	if err != nil {
		return nil, err
	}
	service.state().phonePolicyVersion = o.PolicyVersion
	return service, nil
}

// PhoneOTPSigninService adds original code-free source resolution for trusted
// rate admission to the native phone workflow. Resolution grants no login
// authority and its sensitive projection must never be returned to a client.
type PhoneOTPSigninService interface {
	phone.SigninService
	otp.SigninSourceService
}

// PhoneOTPSignin returns the explicitly selected native SMS-code workflow.
// Obtaining a handle does no IO. Every call retains startup, tenant, bounded
// cancellation and shutdown guards; retained handles deny after graph Close.
func (f FeatureSet) PhoneOTPSignin() (PhoneOTPSigninService, error) {
	s, err := f.selectedPhoneOTPSignin()
	if err != nil {
		return nil, err
	}
	return composedPhoneOTPSignin{state: f.state, owner: s.owner}, nil
}

// PhoneOTPSigninPreAuth returns the separately target-bound original SMS-login
// flow issuer. Canonical binding uses the exact native number policy and key,
// without looking up an account or claiming number possession.
func (f FeatureSet) PhoneOTPSigninPreAuth() (IdentifierBoundPreAuthService, error) {
	s, err := f.selectedPhoneOTPSignin()
	if err != nil {
		return nil, err
	}
	return composedPhonePreAuth{composedPreAuth: composedPreAuth{state: f.state, issuer: s.preauth}, bind: s.bind}, nil
}

func (f FeatureSet) selectedPhoneOTPSignin() (*phoneOTPSigninState, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_phone_otp_signin"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.phoneOTPSignin == nil {
		return nil, identity.UnavailableError{}
	}
	return s.features.phoneOTPSignin, nil
}

type composedPhoneOTPSignin struct {
	state *storeState
	owner *otppg.PhoneSigninService
}

func (f composedPhoneOTPSignin) SendSignin(ctx context.Context, r phone.SigninSendRequest) (otp.SendResult, error) {
	i, err := r.Bindings()
	if err != nil {
		return otp.SendResult{}, err
	}
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, i.TenantID)
	if err != nil {
		return otp.SendResult{}, err
	}
	defer done()
	return f.owner.SendSignin(w, r)
}

// KeyedSendSigninReplay forwards the native phone committed-replay probe; see
// composedOTP.KeyedSendReplay.
func (f composedPhoneOTPSignin) KeyedSendSigninReplay(ctx context.Context, r phone.SigninSendRequest) (bool, error) {
	i, err := r.Bindings()
	if err != nil {
		return false, err
	}
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, i.TenantID)
	if err != nil {
		return false, err
	}
	defer done()
	return f.owner.KeyedSendSigninReplay(w, r)
}

func (f composedPhoneOTPSignin) Signin(ctx context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return otp.SigninResult{}, err
	}
	defer done()
	return f.owner.Signin(w, r)
}

func (f composedPhoneOTPSignin) ResolveSigninSource(ctx context.Context, r otp.SigninSourceRequest) (otp.SigninSource, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return otp.SigninSource{}, err
	}
	defer done()
	return f.owner.ResolveSigninSource(w, r)
}

func (f composedPhoneOTPSignin) RecoverSignin(ctx context.Context, r otp.SigninRecoveryRequest) (otp.SigninResult, error) {
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, r.TenantID)
	if err != nil {
		return otp.SigninResult{}, err
	}
	defer done()
	return f.owner.RecoverSignin(w, r)
}
