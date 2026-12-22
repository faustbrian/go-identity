package reference

import (
	"fmt"
	"log/slog"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// SecurityKeyConfiguration selects security-key MFA factor storage for the
// whole graph. One selection sets FactorProfiles.SecurityKeys on every MFA
// owner the graph composes (TOTP and OTP enrollment budgets, disable, the
// email-OTP reset fences and administrative reset), installs the security-key
// MFA and WebAuthn histories, and gives administrative reset the native
// WebAuthn store to revoke security-key credentials. PolicyID and
// PolicyVersion identify the WebAuthn protocol store's command policy. It
// selects no enrollment or sign-in route by itself.
type SecurityKeyConfiguration struct {
	PolicyID      string
	PolicyVersion uint64
}

// Format prevents accidental configuration disclosure.
func (SecurityKeyConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.SecurityKeyConfiguration(redacted)"))
}

// LogValue emits only a fixed redacted marker.
func (SecurityKeyConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.SecurityKeyConfiguration(redacted)")
}

// factorProfiles is the one security-key selection every MFA owner receives.
// OTP stays as each owner already counts it: OTP enrollment and email-OTP
// reset always count OTP storage, and TOTP enrollment does not.
func (c StoreConfiguration) factorProfiles() mfapg.FactorProfiles {
	return mfapg.FactorProfiles{SecurityKeys: c.SecurityKeys != nil}
}

// composeSecurityKeyStore builds the native WebAuthn store administrative reset uses
// to revoke security-key credentials, or nil when security keys are unselected.
func composeSecurityKeyStore(c StoreConfiguration, d ReferenceDependencies) (*webauthnpg.Store, error) {
	if c.SecurityKeys == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_security_keys"}
	if d.PostgreSQL == nil || c.OTP == nil || c.SecurityKeys.PolicyID == "" || c.SecurityKeys.PolicyVersion == 0 {
		return nil, invalid
	}
	store, err := webauthnpg.New(d.PostgreSQL, webauthnpg.Config{Coordinator: c.OTP.Coordinator, PolicyID: c.SecurityKeys.PolicyID, PolicyVersion: c.SecurityKeys.PolicyVersion})
	if err != nil {
		return nil, invalid
	}
	return store, nil
}
