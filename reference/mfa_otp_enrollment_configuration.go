package reference

import (
	"fmt"
	"log/slog"
	"slices"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// MFAOTPEnrollmentConfiguration selects native pending OTP enrollment, delivered
// confirmation and original recovery. It enables no HTTP route or login method.
// Native.Primary and Native.Risk.Evaluation must be absent: the graph supplies
// its actual password proof and counted risk owners. Policy must select consuming
// MFA challenges; templates and SessionKeys must match this graph's delivery and
// password-session owners. FreshnessLimit cannot renew original session custody.
// Configuration and borrowed dependencies must remain immutable during use.
type MFAOTPEnrollmentConfiguration struct {
	// ActiveStepUp separately selects authenticated OTP factor-update evidence;
	// it enables no HTTP route and requires selected password/OTP sessions.
	ActiveStepUp *MFAOTPActiveStepUpConfiguration
	// Listing independently selects safe native TOTP/OTP inventory. HTTP still
	// requires HTTPMFAList; selecting inventory enables no factor mutation.
	Listing           bool
	Native            mfapg.OTPEnrollmentConfig
	Primary           passwordpg.MFAEnablePrimaryConfig
	CSRFKeys          []session.CSRFKey
	AllowedOrigins    []string
	SessionKeys       map[uint32][]byte
	FreshnessLimit    time.Duration
	Policy            otp.AttemptPolicy
	AttemptKeyVersion uint32
	TemplateID        string
	TemplateVersion   uint32
	LocaleChain       []string
	// UseStoredLocale selects the authenticated account's stored preference
	// for fresh pending enrollment delivery only. The preference must be in
	// LocaleChain; authoritative absence uses the configured default. Native
	// replay restores the original delivery without a new lookup.
	UseStoredLocale bool
}

type mfaOTPEnrollmentState struct {
	enable       *mfapg.OTPEnrollmentService
	send         *mfapg.OTPEnrollmentSendService
	confirm      *mfapg.OTPEnrollmentConfirmationService
	issuer       *otppg.MFAEnrollmentIssuer
	active       *mfapg.OTPActiveStepUpService
	activeIssuer *otppg.MFAActiveIssuer
	manage       *mfapg.FactorUpdateService
	disable      *mfapg.DisableService
	regenerate   *mfapg.RecoveryRegenerationService
	replacement  *mfaOTPReplacementState
	// organizationActions reports that the OTP step-up issues organization
	// owner action proofs, which select their proof-purpose history.
	organizationActions bool
}

func composeMFAOTPEnrollment(c StoreConfiguration, d ReferenceDependencies, verification *passwordVerificationState, evaluation risk.Evaluator, reset *passwordpg.ResetService, locales *localePreferenceState) (*mfaOTPEnrollmentState, error) {
	if c.MFAOTPEnrollment == nil {
		return nil, nil
	}
	// Only organization deletion spends a delete proof, so the OTP step-up
	// issues one only beside it.
	if active := c.MFAOTPEnrollment.ActiveStepUp; active != nil && slices.Contains(active.Native.OrganizationActions, auth.Purpose("identity.organization.delete")) && (c.Organization == nil || c.Organization.Deletion == nil) {
		return nil, identity.InvalidInputError{Field: "reference_mfa_otp_organization_delete"}
	}
	// The graph supplies the one shared FactorProfiles selection.
	if c.MFAOTPEnrollment.Native.Profiles != (mfapg.FactorProfiles{}) {
		return nil, identity.InvalidInputError{Field: "reference_mfa_factor_profiles"}
	}
	invalid := identity.InvalidInputError{Field: "reference_mfa_otp_enrollment"}
	keys, ok := d.EnvelopeKeys.(*keyring.Provider)
	if !ok || keys == nil || d.PostgreSQL == nil || c.PasswordVerification == nil || verification == nil || verification.native == nil || c.OTP == nil || c.Delivery == nil || c.Session == nil {
		return nil, invalid
	}
	p, o := c.MFAOTPEnrollment, c.OTP
	if p.UseStoredLocale && !locales.hasPasswordStore() {
		return nil, invalid
	}
	n := p.Native
	if n.Primary != nil || n.Risk.Evaluation != (risk.Evaluator{}) || n.MaximumDuration > o.Timeout || n.Counters.Schema != c.Velocity.Schema || n.Counters.CommandCounters == nil || n.Counters.CommandCounters.Policy != c.Velocity.Native.Policy || n.RequestKeys.Namespace == o.RequestKeys.Namespace || n.RequestKeys.Policy.PolicyVersion != o.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(n.RequestKeys.Policy.Authorization, o.RequestKeys.Policy.Authorization) || !emailOTPSessionKeysMatch(c, p.SessionKeys) {
		return nil, invalid
	}
	for _, policy := range []*kernel.CommandQueryPolicy{n.Coordinator.QueryPolicy, n.Coordinator.AdmissionPolicy} {
		if policy == nil || policy.PolicyVersion != o.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(policy.Authorization, o.RequestKeys.Policy.Authorization) {
			return nil, invalid
		}
	}
	for _, action := range []risk.Action{"identity.mfa.enable", "identity.mfa.otp-send", "identity.mfa.otp-verify"} {
		profile, err := n.Counters.CommandCounters.Policy.Admit(action)
		if err != nil || profile.Profile.Class != risk.CredentialMutation || profile.PolicyVersion != n.Counters.PolicyVersion {
			return nil, invalid
		}
	}
	primary, err := passwordpg.NewMFAEnablePrimarySource(verification.native, p.Primary)
	if err != nil {
		return nil, invalid
	}
	primary, err = passwordpg.NewCookieMFAEnablePrimarySource(primary, p.CSRFKeys)
	if err != nil {
		return nil, invalid
	}
	n.Primary, n.Risk.Evaluation, n.Profiles = primary, evaluation, c.factorProfiles()
	enable, err := mfapg.NewOTPEnrollmentService(d.PostgreSQL, n, keys)
	if err != nil {
		return nil, invalid
	}
	codec, err := otppg.NewAttemptCodec(o.Codec)
	if err != nil {
		return nil, invalid
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		return nil, invalid
	}
	delivery, err := deliverypg.NewContributor(c.Delivery.Enqueue.Custody, crypto)
	if err != nil {
		return nil, invalid
	}
	store := o.Store
	store.Codec, store.PreAuth, store.PreAuthCookieKeys = codec, sessionpg.Config{}, nil
	issuerConfig := otppg.MFAEnrollmentIssuerConfig{
		Store: store, Delivery: delivery, Policy: p.Policy,
		Session:    otppg.SessionAdmissionConfig{Store: c.Session.Native.Execution.Repository, Profile: c.PasswordSignin.Native.Profile, RetainedTokenKeys: p.SessionKeys, FreshnessLimit: p.FreshnessLimit},
		TemplateID: p.TemplateID, TemplateVersion: p.TemplateVersion, ProviderVersion: o.ProviderVersion,
		LocaleChain: p.LocaleChain, Templates: c.Delivery.Templates,
	}
	createSend := mfapg.NewOTPEnrollmentSendService
	var issuer *otppg.MFAEnrollmentIssuer
	if p.UseStoredLocale {
		issuer, err = otppg.NewMFAEnrollmentIssuerWithPreferredLocale(issuerConfig, locales.preferredEmailOTPLocale)
		createSend = mfapg.NewOTPEnrollmentSendServiceWithPreparedGeneration
	} else {
		issuer, err = otppg.NewMFAEnrollmentIssuer(issuerConfig)
	}
	if err != nil {
		return nil, invalid
	}
	send, err := createSend(enable, mfapg.OTPEnrollmentSendConfig{Primary: primary, Issuance: issuer, AllowedOrigins: p.AllowedOrigins})
	if err != nil {
		return nil, invalid
	}
	confirm, err := mfapg.NewOTPEnrollmentConfirmationService(send, mfapg.OTPEnrollmentConfirmationConfig{Primary: primary, AttemptKeyVersion: p.AttemptKeyVersion})
	if err != nil {
		return nil, invalid
	}
	state := &mfaOTPEnrollmentState{enable: enable, send: send, confirm: confirm, issuer: issuer}
	if p.ActiveStepUp != nil {
		if err := composeMFAOTPActiveStepUp(c, d, state, issuerConfig, primary, reset, locales); err != nil {
			return nil, invalid
		}
	}
	return state, nil
}

// Format hides native key, session and policy custody.
func (MFAOTPEnrollmentConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.MFAOTPEnrollmentConfiguration(redacted)"))
}

// MarshalJSON rejects implicit export of secret-bearing startup configuration.
func (MFAOTPEnrollmentConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText rejects implicit textual export of startup custody.
func (MFAOTPEnrollmentConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// LogValue redacts startup configuration in structured logs.
func (MFAOTPEnrollmentConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.MFAOTPEnrollmentConfiguration(redacted)")
}

// confirmationConsumerRecoverer is the anonymization recoverer for the OTP
// confirmation route, which the enrollment and replacement confirmations
// share exactly; one recoverer routes each pending confirmation to its owner
// by the factor it names.
func (m *mfaOTPEnrollmentState) confirmationConsumerRecoverer() (otppg.UserAnonymizeOTPConsumerRecoverer, error) {
	if m == nil || m.confirm == nil {
		return nil, identity.InvalidInputError{Field: "reference_mfa_otp_confirmation_recoverer"}
	}
	// Always route through the dispatcher: without the replacement owner it
	// refuses a leftover replacement confirmation by name instead of
	// settling it as an enrollment.
	var replacement *mfapg.OTPEnrollmentConfirmationService
	if m.replacement != nil {
		replacement = m.replacement.confirm
	}
	return mfapg.NewOTPConfirmationConsumerRecoverer(m.confirm, replacement)
}
