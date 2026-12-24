package risk

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"time"
)

// PolicyBinding identifies an actual immutable core definition, not an asserted
// version label or current native authority. It contains no key material,
// source handles, observations or expiry. Zero is invalid; copies are immutable.
type PolicyBinding struct {
	version uint64
	digest  [32]byte
}

// Valid reports construction from an actual policy, not current selection.
func (b PolicyBinding) Valid() bool { return b.version > 0 && b.digest != ([32]byte{}) }

// Version is the immutable core policy revision, not the native selection generation.
func (b PolicyBinding) Version() uint64 { return b.version }

// Digest identifies the complete semantic settings independently of Version.
// It is non-secret metadata and cannot authorize evaluation or renew evidence.
func (b PolicyBinding) Digest() [32]byte { return b.digest }

// Binding derives stable metadata from this actual immutable definition without
// IO or mutation. Profile and HIBP-operation set ordering is normalized, while
// RequiredSignals order is retained because it controls evaluation/early denial.
// Every selected core profile and optional admission arm is included. Future
// semantic settings must extend this definition before native selection. A
// version-only revision preserves Digest, unlike an actual settings change.
func (p Policy) Binding() PolicyBinding {
	if p.state == nil {
		return PolicyBinding{}
	}
	s := p.state
	definition := policyBindingDefinition{Domain: "identity-risk-policy-binding-v1", Limits: s.limits, HIBPTTL: s.hibpTTL}
	for _, profile := range s.profiles {
		profile.Dimensions = slices.Clone(profile.Dimensions)
		profile.RequiredSignals = slices.Clone(profile.RequiredSignals)
		definition.Profiles = append(definition.Profiles, profile)
	}
	slices.SortFunc(definition.Profiles, func(a, b Profile) int { return int(a.Class) - int(b.Class) })
	for operation, enabled := range s.hibpOperations {
		if enabled {
			definition.HIBPOperations = append(definition.HIBPOperations, operation)
		}
	}
	slices.Sort(definition.HIBPOperations)
	for _, selection := range []struct {
		name    string
		enabled bool
	}{
		{"passkey-discovery", s.passkeyDiscovery}, {"oauth-discovery", s.oauthDiscovery},
		{"sso-discovery", s.ssoDiscovery}, {"sso-domain-challenge", s.ssoDomainChallenge},
		{"oauth-proxy-forward", s.oauthProxyForward}, {"oauth-reauthentication", s.oauthReauthentication},
		{"password-signup-captcha", s.passwordSignupCaptcha}, {"username-signup-captcha", s.usernameSignupCaptcha},
		{"password-reset-request-captcha", s.passwordResetRequestCaptcha}, {"magic-link-request-captcha", s.magicLinkRequestCaptcha},
		{"anonymous-signin-captcha", s.anonymousSigninCaptcha}, {"password-signin-captcha", s.passwordSigninCaptcha},
		{"phone-password-signin-captcha", s.phonePasswordSigninCaptcha}, {"username-password-signin-captcha", s.usernamePasswordSigninCaptcha},
		{"passkey-signin-captcha", s.passkeySigninCaptcha}, {"otp-signin-captcha", s.otpSigninCaptcha},
		{"otp-send-captcha", s.otpSendCaptcha}, {"phone-otp-signin-captcha", s.phoneOTPSigninCaptcha},
	} {
		if selection.enabled {
			definition.Selections = append(definition.Selections, selection.name)
		}
	}
	wire, err := json.Marshal(definition)
	if err != nil {
		return PolicyBinding{}
	}
	return PolicyBinding{version: s.version, digest: sha256.Sum256(wire)}
}

// These scalar/slice fields contain only validated non-secret policy settings.
// The domain and field names form the persisted binding-v1 encoding contract.
type policyBindingDefinition struct {
	Domain         string
	Limits         VelocityLimits
	Profiles       []Profile
	HIBPTTL        time.Duration
	HIBPOperations []Action
	Selections     []string
}

// PolicyBinding returns the actual immutable evaluator definition owned by this
// issuer. Native composition must match it to current primary selection; the
// projection alone is not current permission or evidence authority.
func (s PhoneEvidenceIssuer) PolicyBinding() PolicyBinding {
	if s.state == nil {
		return PolicyBinding{}
	}
	return s.state.evaluation.state.policy.Binding()
}

// EvidenceKeyVersion identifies the issuer's actual highest retained integrity/
// linkage key version without revealing either independent secret. It does not
// rotate keys or attest native selection. Zero issuer returns zero.
func (s PhoneEvidenceIssuer) EvidenceKeyVersion() uint32 {
	if s.state == nil {
		return 0
	}
	return s.state.current.version
}
