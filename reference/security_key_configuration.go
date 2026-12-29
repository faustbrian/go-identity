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
// selects no enrollment or sign-in route by itself; Enrollment selects native
// security-key second-factor enrollment.
type SecurityKeyConfiguration struct {
	PolicyID      string
	PolicyVersion uint64
	Enrollment    *SecurityKeyEnrollmentConfiguration
	// Assertion selects security-key assertion options for password-MFA
	// continuations; see SecurityKeyAssertionConfiguration.
	Assertion *SecurityKeyAssertionConfiguration
	// Completion selects security-key completion of password-MFA
	// continuations, with session issuance; it requires Assertion. See
	// SecurityKeyCompletionConfiguration.
	Completion *SecurityKeyCompletionConfiguration
	// StepUp selects security-key step-up proofs for organization owner
	// actions; see SecurityKeyStepUpConfiguration.
	StepUp *SecurityKeyStepUpConfiguration
	// Removal selects the account holder's own removal of a confirmed
	// security key; see SecurityKeyRemovalConfiguration. It requires StepUp
	// with Native.FactorUpdate, and Native.FactorUpdate requires it.
	Removal *SecurityKeyRemovalConfiguration
	// Disable selects the account holder's own MFA disable over their sole
	// confirmed security key; see SecurityKeyDisableConfiguration. It
	// requires StepUp with Native.Disable, and Native.Disable requires it,
	// and the removal history, selected or retained.
	Disable *SecurityKeyDisableConfiguration
	// RetainedStepUp erases the proofs a deselected step-up left behind; see
	// SecurityKeyStepUpRetention. It requires RetainSecurityKeyStepUpHistory
	// and no StepUp.
	RetainedStepUp *SecurityKeyStepUpRetention
}

// Format prevents accidental configuration disclosure.
func (SecurityKeyConfiguration) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.SecurityKeyConfiguration(redacted)"))
}

// LogValue emits only a fixed redacted marker.
func (SecurityKeyConfiguration) LogValue() slog.Value {
	return slog.StringValue("reference.SecurityKeyConfiguration(redacted)")
}

// installsOTPFactorStorage reports whether the graph installs native OTP
// factor storage (identity_mfa_otp). The migration catalog checks the same
// fact, so the shared selection cannot drift from the installed storage.
func (c StoreConfiguration) installsOTPFactorStorage() bool {
	return c.MFAOTPEnrollment != nil || c.PasswordSignin != nil && c.PasswordSignin.OTP != nil || c.EmailOTPReset != nil ||
		c.AdminMFAReset != nil || c.RetainAdminMFAResetHistory || c.AdminMFARecoveryIssue != nil || c.RetainAdminMFARecoveryIssueHistory ||
		c.SecurityKeys != nil
}

// factorProfiles is the one FactorProfiles value every MFA owner receives, so
// the shared limit of eight pending factors counts every installed method.
func (c StoreConfiguration) factorProfiles() mfapg.FactorProfiles {
	return mfapg.FactorProfiles{OTP: c.installsOTPFactorStorage(), SecurityKeys: c.SecurityKeys != nil}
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
