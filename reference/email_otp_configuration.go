package reference

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	"github.com/faustbrian/go-identity/i18n"
	i18npg "github.com/faustbrian/go-identity/i18n/postgres"
	"github.com/faustbrian/go-identity/otp"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// EmailOTPVerificationConfiguration selects native pending-email OTP separately
// from link management and HTTP. Policy is explicitly email verification.
// SessionKeys must read the graph's current password issuer and may contain only
// graph-readable retained versions. FreshnessLimit is explicit and cannot renew
// the session owner's earlier freshness/lifetime. RequestKeys uses a dedicated
// namespace with the same authoritative policy/revision as OTP. Native pools,
// risk evaluator, codec/delivery owners and migrations come from this graph.
type EmailOTPVerificationConfiguration struct {
	Policy                   otp.AttemptPolicy
	Domain                   kernel.EmailAttachmentDomainConfig
	SessionKeys              map[uint32][]byte
	FreshnessLimit           time.Duration
	CurrentAttemptKeyVersion uint32
	RequestKeys              kernel.RequestKeyConfig
	IntentKey, IdentifierKey [32]byte
	TemplateID               string
	TemplateVersion          uint32
	LocaleChain              []string
	// UseStoredLocale reads the original signed-in user's preference through
	// LocalePreferences. Only locales in LocaleChain are eligible. An
	// authorized absence uses the configured default; other read errors do not.
	UseStoredLocale bool
	// VerificationHooks is explicit completion policy/observation, not delivery
	// or send policy. Each OTP workflow selects it independently; nil disables.
	VerificationHooks *email.VerificationHooks
}

func composeEmailOTPVerification(c StoreConfiguration, d ReferenceDependencies, base otppg.SendConfig, crypto *envelope.Service, locales *localePreferenceState) (*otppg.EmailVerificationService, error) {
	invalid := identity.InvalidInputError{Field: "reference_email_otp"}
	if c.Email == nil || c.Email.OTPVerification == nil {
		return nil, invalid
	}
	n := *c.Email.OTPVerification
	base, err := emailOTPSendConfig(c, n, base, "identity.otp.email-verify")
	if err != nil {
		return nil, err
	}
	selected := otppg.EmailVerificationConfig{Send: base, Domain: n.Domain, CurrentAttemptKeyVersion: n.CurrentAttemptKeyVersion, VerificationHooks: n.VerificationHooks}
	if n.UseStoredLocale {
		if !locales.hasPasswordStore() {
			return nil, invalid
		}
		selected.PreferredLocale = locales.preferredEmailOTPLocale
	}
	return otppg.NewEmailVerificationService(d.PostgreSQL, selected, crypto)
}

func (s *localePreferenceState) preferredEmailOTPLocale(ctx context.Context, tenant identity.TenantID, user identity.UserID, bearer authentication.BearerCredential) (string, error) {
	prefs, err := s.store.ForSession(i18npg.PreferenceCredentials{Bearer: bearer})
	if err != nil {
		return "", err
	}
	preference, err := prefs.GetPreference(ctx, i18n.PreferenceKey{TenantID: tenant, SubjectID: user})
	if errors.As(err, new(i18n.PreferenceNotFoundError)) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return preference.Locale, nil
}

func emailOTPSendConfig(c StoreConfiguration, n EmailOTPVerificationConfiguration, base otppg.SendConfig, action string) (otppg.SendConfig, error) {
	invalid := identity.InvalidInputError{Field: "reference_email_otp"}
	if c.Session == nil || c.PasswordSignin == nil || c.OTP == nil {
		return otppg.SendConfig{}, invalid
	}
	if n.RequestKeys.Namespace == c.OTP.RequestKeys.Namespace || n.RequestKeys.Policy.PolicyVersion != c.OTP.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(n.RequestKeys.Policy.Authorization, c.OTP.RequestKeys.Policy.Authorization) || !emailOTPSessionKeysMatch(c, n.SessionKeys) {
		return otppg.SendConfig{}, invalid
	}
	base.Policy, base.TemplateID, base.TemplateVersion = n.Policy, n.TemplateID, n.TemplateVersion
	base.LocaleChain = append([]string(nil), n.LocaleChain...)
	base.RequestKeys, base.IntentKey, base.IdentifierKey = n.RequestKeys, n.IntentKey, n.IdentifierKey
	for _, policy := range []*kernel.CommandQueryPolicy{base.Coordinator.QueryPolicy, base.Coordinator.AdmissionPolicy} {
		if policy != nil && (policy.PolicyVersion != n.RequestKeys.Policy.PolicyVersion || !sameServerAuthorization(policy.Authorization, n.RequestKeys.Policy.Authorization)) {
			return otppg.SendConfig{}, invalid
		}
	}
	policy := n.RequestKeys.Policy
	base.Coordinator.QueryPolicy, base.Coordinator.AdmissionPolicy = &policy, &policy
	base.Store.PreAuth, base.Store.PreAuthCookieKeys = sessionpg.Config{}, nil
	base.Session = &otppg.SessionAdmissionConfig{Store: c.Session.Native.Execution.Repository, Profile: c.PasswordSignin.Native.Profile, RetainedTokenKeys: n.SessionKeys, FreshnessLimit: n.FreshnessLimit}
	base.PreAuthAction = action
	return base, nil
}

func emailOTPSessionKeysMatch(c StoreConfiguration, keys map[uint32][]byte) bool {
	if c.Session == nil || c.PasswordSignin == nil || len(keys) == 0 || len(keys) > 16 {
		return false
	}
	probe, err := session.ParseToken("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
	if err != nil {
		return false
	}
	issuer, err := probe.Digest(c.PasswordSignin.Native.Issuance.LookupKey, "reference-email-otp-keys")
	if err != nil {
		return false
	}
	current := false
	for version, material := range keys {
		key, err := session.NewDigestKey(version, material)
		if err != nil {
			return false
		}
		actual, err := probe.Digest(key, "reference-email-otp-keys")
		if err != nil {
			return false
		}
		matched := false
		for _, retained := range c.Session.Native.Validation.LookupKeys {
			expected, err := probe.Digest(retained, "reference-email-otp-keys")
			if err == nil && actual.KeyVersion == expected.KeyVersion && subtle.ConstantTimeCompare(actual.Sum[:], expected.Sum[:]) == 1 {
				matched = true
			}
		}
		if !matched {
			return false
		}
		if actual.KeyVersion == issuer.KeyVersion && subtle.ConstantTimeCompare(actual.Sum[:], issuer.Sum[:]) == 1 {
			current = true
		}
	}
	return current
}

// Format redacts retained session and request-key configuration.
func (EmailOTPVerificationConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.EmailOTPVerificationConfiguration(redacted)"))
}

// MarshalJSON rejects configuration export.
func (EmailOTPVerificationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}

// MarshalText rejects configuration export.
func (EmailOTPVerificationConfiguration) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
