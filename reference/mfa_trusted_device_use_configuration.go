package reference

import (
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// PasswordTrustedDeviceUseConfiguration explicitly selects remembered-device
// password completion, separately from issuance and all HTTP routes. It reuses
// the selected password/TOTP graph's real primary, original-browser, bounded
// coordinator, session issuer and counted risk owners. Device keys must be
// independent; retain original keys/profiles for live commands and credentials.
// ConfigurationID and PolicyID version the exact use semantics, not the primary.
type PasswordTrustedDeviceUseConfiguration struct {
	ConfigurationID, PolicyID string
	// IntentKey is independent keyed submitted-input custody. Keep it pinned
	// for live command history; changing device lookup keys must not change it.
	IntentKey         session.DigestKey
	LookupKeys        map[uint32]session.TrustedDeviceLookupKey
	CurrentKeyVersion uint32
}

type passwordTrustedDeviceUseService struct {
	state func() *passwordTrustedDeviceUseState
}
type passwordTrustedDeviceUseState struct {
	base    *magicLinkTOTPState
	config  PasswordTrustedDeviceUseConfiguration
	devices *mfapg.TrustedDeviceCompletion
	effect  *sessionpg.TrustedDeviceCompletionEffect
	custody risk.ProtectedProviderAdmissionCustody
}

func composePasswordTrustedDeviceUse(c StoreConfiguration, original *magicLinkTOTPService) (*passwordTrustedDeviceUseService, error) {
	if c.PasswordSignin == nil || c.PasswordSignin.TrustedDeviceUse == nil {
		return nil, nil
	}
	if original == nil || original.state == nil || c.PasswordSignin.TrustedDevice == nil {
		return nil, invalidTrustedDeviceUse()
	}
	base := original.state()
	if base == nil || base.password == nil || c.PasswordSignin.Native.Phone == nil && base.trustedDevice == nil {
		return nil, invalidTrustedDeviceUse()
	}
	n := *c.PasswordSignin.TrustedDeviceUse
	for _, value := range []string{n.ConfigurationID, n.PolicyID} {
		if _, err := identity.ParseIdentifierID(value); err != nil {
			return nil, invalidTrustedDeviceUse()
		}
	}
	probe, err := session.ParseToken(strings.Repeat("A", 43))
	if err != nil {
		return nil, invalidTrustedDeviceUse()
	}
	if _, err = probe.Digest(n.IntentKey, "identity.mfa.trusted-device-use"); err != nil {
		return nil, invalidTrustedDeviceUse()
	}
	selected := *c.PasswordSignin.TrustedDevice
	if selected.Lifetime != 30*24*time.Hour || selected.RotateAfter != 24*time.Hour {
		return nil, invalidTrustedDeviceUse()
	}
	admitted, err := base.config.Counters.CommandCounters.Policy.Admit("identity.mfa.trusted-device-use")
	if err != nil || admitted.PolicyVersion != base.config.Counters.PolicyVersion {
		return nil, invalidTrustedDeviceUse()
	}
	policy, err := mfa.NewTrustedDevicePolicy(selected.Lifetime, selected.RotateAfter)
	if err != nil {
		return nil, invalidTrustedDeviceUse()
	}
	n.LookupKeys = maps.Clone(n.LookupKeys)
	devices, err := mfapg.NewTrustedDeviceCompletion(mfapg.TrustedDeviceCompletionConfig{Deployment: selected.Deployment, SessionSchema: base.config.Session.Schema, Policy: policy, LookupKeys: n.LookupKeys, CurrentKeyVersion: n.CurrentKeyVersion, MaximumDuration: base.config.MaximumDuration})
	if err != nil {
		return nil, err
	}
	// Durable last-login history records the remembered-device sign-in's
	// primary method when the policy allows it.
	var history *session.LastLoginMethodPolicy
	if c.Session != nil && c.Session.LastLoginMethodHistory && c.Session.LastLoginMethod != nil {
		history = c.Session.LastLoginMethod
	}
	var effect *sessionpg.TrustedDeviceCompletionEffect
	if phone := c.PasswordSignin.Native.Phone; phone != nil {
		profile := phone.Profile()
		if history != nil && history.Allows(PhonePasswordLoginMethod) {
			effect, err = sessionpg.NewTrustedDevicePhonePasswordCompletionEffectWithLastLoginMethod(base.config.Session, sessionpg.TrustedDevicePhonePasswordAdmissionConfig{Profile: c.PasswordSignin.Native.Profile, NormalizationProfile: profile.ID, NormalizationVersion: profile.Version}, base.password, devices, base.config.CookieKeys, *history)
		} else {
			effect, err = sessionpg.NewTrustedDevicePhonePasswordCompletionEffect(base.config.Session, sessionpg.TrustedDevicePhonePasswordAdmissionConfig{Profile: c.PasswordSignin.Native.Profile, NormalizationProfile: profile.ID, NormalizationVersion: profile.Version}, base.password, devices, base.config.CookieKeys)
		}
	} else if history != nil && (history.Allows("password") || history.Allows(UsernameLoginMethod)) {
		effect, err = sessionpg.NewTrustedDeviceCompletionEffectWithLastLoginMethod(base.config.Session, c.PasswordSignin.Native.Profile, base.password, devices, base.config.CookieKeys, *history)
	} else {
		effect, err = sessionpg.NewTrustedDeviceCompletionEffect(base.config.Session, c.PasswordSignin.Native.Profile, base.password, devices, base.config.CookieKeys)
	}
	if err != nil {
		return nil, err
	}
	riskConfig := base.config.Risk
	riskConfig.ConfigurationID = n.ConfigurationID
	custody, err := risk.NewProtectedProviderAdmissionCustody(riskConfig)
	if err != nil {
		return nil, err
	}
	if _, err = session.NewTrustedDeviceSessionIssuerWithCSRF(&trustedDeviceUseDelivery{}, base.config.SessionIssuer, base.config.CSRF); err != nil {
		return nil, err
	}
	s := &passwordTrustedDeviceUseState{base: base, config: n, devices: devices, effect: effect, custody: custody}
	return &passwordTrustedDeviceUseService{state: func() *passwordTrustedDeviceUseState { return s }}, nil
}

// Format redacts key custody and correlated startup configuration.
func (PasswordTrustedDeviceUseConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.PasswordTrustedDeviceUseConfiguration(redacted)"))
}

// MarshalJSON denies implicit key configuration disclosure.
func (PasswordTrustedDeviceUseConfiguration) MarshalJSON() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// MarshalText denies implicit key configuration disclosure.
func (PasswordTrustedDeviceUseConfiguration) MarshalText() ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

// LogValue redacts key configuration.
func (PasswordTrustedDeviceUseConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.PasswordTrustedDeviceUseConfiguration(redacted)")
}
