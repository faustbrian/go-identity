package reference

import (
	"fmt"
	"io"

	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// PasswordSignupConfiguration selects required-email-verification registration
// and confirmation without HTTP. Native supplies immutable policy and keys;
// its evaluator, verification issuer/codec/counters and delivery owner/renderer
// must be absent. This graph constructs those actual owners together, retaining
// the same issuer for preparation and confirmation. Counters owns protected
// command admission, not the external velocity projection. Borrowed callbacks
// must be bounded and concurrent-safe; construction performs no IO.
type PasswordSignupConfiguration struct {
	Native      passwordpg.SignupConfig
	Issuer      issuerpg.IssuerConfig
	Preparation issuerpg.IssuancePreparationConfig
	Counters    riskpg.Config
	// Captcha opts email/password registration into native one-use CAPTCHA.
	// Leave Native.Captcha unset; Reference builds it from this profile.
	Captcha *PasswordSignupCaptchaConfiguration
	// PreAuth selects fixed signup initiation using Native's keys and policy.
	// Nil disables initiation, without disabling direct signup/confirmation.
	PreAuth *PasswordPreAuthConfiguration
	// VerificationSignin independently selects original-browser registration
	// confirmation followed by native email-possession signin. Nil preserves
	// verification-only behavior. It enables no HTTP route; Session must select
	// compatible primary read/logout. Enrolled MFA requires explicit TOTP
	// selection; unknown factor authority always denies.
	VerificationSignin *passwordpg.VerificationSigninConfig
	// VerificationTOTP selects completion of the explicitly TOTP-enabled
	// verification-signin primary. It enables no HTTP route or other MFA method.
	VerificationTOTP *VerificationTOTPConfiguration
	// VerificationSessionLineage pins the installed session-migration order,
	// not an authentication policy. Pin it when enabling verification TOTP and
	// retain it through later feature selection. Zero preserves legacy selection
	// only; new verification-TOTP composition requires an explicit lineage.
	VerificationSessionLineage VerificationSessionLineage
}

// VerificationSessionLineage identifies immutable shipped session history.
// Choosing the wrong lineage fails migration compatibility; it never rewrites
// an applied checksum or infers history from current authentication toggles.
type VerificationSessionLineage uint8

const (
	// VerificationBeforeMFA retains the verification-only v7 issuance prefix,
	// then adds a new forward MFA session suffix. Use for verification-first DBs.
	VerificationBeforeMFA VerificationSessionLineage = iota + 1
	// MFABeforeVerification retains the shipped MFA v6 then verification v7
	// sequence. Use only for databases originally installed in that order.
	MFABeforeVerification
)

func composeVerificationSignin(c StoreConfiguration, signup *passwordpg.SignupService) (*passwordpg.VerificationSigninService, error) {
	if c.PasswordSignup == nil || c.PasswordSignup.VerificationSignin == nil {
		return nil, nil
	}
	if signup == nil || c.Session == nil || c.PasswordSignin == nil || c.PasswordSignup.Native.Session != c.Session.Native.Execution.Repository {
		return nil, identity.InvalidInputError{Field: "reference_verification_signin"}
	}
	lineage := c.PasswordSignup.VerificationSessionLineage
	if lineage > MFABeforeVerification || c.PasswordSignup.VerificationSignin.TOTP != nil && lineage == 0 {
		return nil, identity.InvalidInputError{Field: "reference_verification_session_lineage"}
	}
	return passwordpg.NewVerificationSigninService(signup, *c.PasswordSignup.VerificationSignin)
}

func composePasswordSignup(c StoreConfiguration, d ReferenceDependencies, evaluation risk.Evaluator) (*passwordpg.SignupService, error) {
	if c.PasswordSignup == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_password_signup"}
	keys, ok := d.EnvelopeKeys.(*keyring.Provider)
	if !ok || keys == nil || d.PostgreSQL == nil || c.OTP == nil || c.Delivery == nil {
		return nil, invalid
	}
	p, o := c.PasswordSignup, c.OTP
	n := p.Native
	n.Hooks = c.OperationHooks.signupRunner(n.Username)
	if n.Captcha != nil {
		return nil, invalid
	}
	// The reference profile must produce the authority its existing login graph
	// consumes. Registration-only native profiles remain available outside it.
	if n.AuthorizationNamespace == "" || n.AuthorizationNamespace != o.Store.UserPolicyNamespace {
		return nil, invalid
	}
	if n.Coordinator.QueryPolicy == nil || n.Coordinator.AdmissionPolicy == nil || n.Risk.Evaluation != (risk.Evaluator{}) || n.Verification.Issuer != nil || n.Verification.Codec != nil || n.Verification.Counters != nil || n.Delivery.Owner != nil || n.Delivery.Renderer != nil || n.Session.Schema != o.Store.PreAuth.Schema || n.Repository.MaximumDuration > o.Timeout || n.Session.MaximumDuration > o.Timeout || n.Coordinator.MaximumDuration > o.Timeout || n.Delivery.ProviderVersion != o.ProviderVersion || p.Counters.Schema != c.Velocity.Schema || p.Counters.CommandCounters == nil || p.Counters.PolicyVersion != o.RequestKeys.Policy.PolicyVersion {
		return nil, invalid
	}
	if n.Delivery.RequestLocales && !hasEmailDeliveryLocaleTemplates(n.Delivery, c.Delivery.Templates) {
		return nil, invalid
	}
	for _, policy := range []*kernel.CommandQueryPolicy{n.Coordinator.QueryPolicy, n.Coordinator.AdmissionPolicy, &n.RequestKeys.Policy} {
		if policy.PolicyVersion != o.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(policy.Authorization, o.RequestKeys.Policy.Authorization) {
			return nil, invalid
		}
	}
	issuer, err := issuerpg.NewIssuer(p.Issuer)
	if err != nil {
		return nil, invalid
	}
	codec, err := issuerpg.NewIssuancePreparationCodec(issuer, p.Preparation)
	if err != nil {
		return nil, invalid
	}
	counters, err := riskpg.NewRepository(p.Counters)
	if err != nil {
		return nil, invalid
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		return nil, invalid
	}
	owner, err := deliverypg.NewContributor(c.Delivery.Enqueue.Custody, crypto)
	if err != nil {
		return nil, invalid
	}
	renderer, err := delivery.NewTemplateRenderer(c.Delivery.Templates)
	if err != nil {
		return nil, invalid
	}
	n.Verification.Issuer, n.Verification.Codec, n.Verification.Counters = issuer, codec, counters
	n.Delivery.Owner, n.Delivery.Renderer = owner, renderer
	n.Risk.Evaluation = evaluation
	if p.Captcha != nil {
		if err := composePasswordSignupCaptcha(*p.Captcha, &n, c.Velocity.Native.Policy); err != nil {
			return nil, err
		}
	}
	return passwordpg.NewSignupService(d.PostgreSQL, n, keys)
}

// With negotiation there may be only one eligible locale after exclusions.
// A supported locale must therefore have a template for the selected delivery,
// rather than requiring the renderer to ignore an exclusion to find content.
func hasEmailDeliveryLocaleTemplates(c passwordpg.SignupDeliveryConfig, templates []delivery.Template) bool {
	if len(c.Locales) == 0 || len(c.Locales) > 8 {
		return false
	}
	for _, locale := range c.Locales {
		found := false
		for _, candidate := range templates {
			if candidate.ID == c.TemplateID && candidate.Version == uint64(c.TemplateVersion) && candidate.Channel == delivery.ChannelEmail && candidate.Locale == locale {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// Format redacts native secret-bearing configuration.
func (PasswordSignupConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.PasswordSignupConfiguration(redacted)")
}

// MarshalJSON denies implicit configuration export.
func (PasswordSignupConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

// MarshalText denies implicit text/map-key export.
func (PasswordSignupConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
