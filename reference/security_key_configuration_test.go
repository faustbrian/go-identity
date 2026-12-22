package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// The graph supplies the one shared FactorProfiles selection, so a caller-set
// Native.Profiles on either enrollment owner is refused before composition.
func TestEnrollmentRefusesCallerFactorProfiles(t *testing.T) {
	profiles := identity.InvalidInputError{Field: "reference_mfa_factor_profiles"}
	refused := func(err error) bool {
		var invalid identity.InvalidInputError
		return errors.As(err, &invalid) && invalid == profiles
	}
	for _, selected := range []mfapg.FactorProfiles{{SecurityKeys: true}, {OTP: true}} {
		totp := StoreConfiguration{MFAEnrollment: &MFAEnrollmentConfiguration{Native: mfapg.TOTPEnrollmentConfig{Profiles: selected}}}
		if _, err := composeMFAEnrollment(totp, ReferenceDependencies{}, nil, risk.Evaluator{}, nil); !refused(err) {
			t.Fatal("TOTP enrollment accepted caller profiles", err)
		}
		otp := StoreConfiguration{MFAOTPEnrollment: &MFAOTPEnrollmentConfiguration{Native: mfapg.OTPEnrollmentConfig{Profiles: selected}}}
		if _, err := composeMFAOTPEnrollment(otp, ReferenceDependencies{}, nil, risk.Evaluator{}, nil, nil); !refused(err) {
			t.Fatal("OTP enrollment accepted caller profiles", err)
		}
	}
	zero := StoreConfiguration{MFAEnrollment: &MFAEnrollmentConfiguration{}, MFAOTPEnrollment: &MFAOTPEnrollmentConfiguration{}}
	if _, err := composeMFAEnrollment(zero, ReferenceDependencies{}, nil, risk.Evaluator{}, nil); err == nil || refused(err) {
		t.Fatal("zero profiles were refused as caller profiles", err)
	}
	if _, err := composeMFAOTPEnrollment(zero, ReferenceDependencies{}, nil, risk.Evaluator{}, nil, nil); err == nil || refused(err) {
		t.Fatal("zero OTP profiles were refused as caller profiles", err)
	}
}

// One graph-wide selection: every owner counts OTP pending factors exactly
// when the graph installs OTP factor storage, so the limit of eight is shared.
func TestFactorProfilesCountOTPWhenInstalled(t *testing.T) {
	for _, c := range []struct {
		config StoreConfiguration
		otp    bool
	}{
		{StoreConfiguration{MFAEnrollment: &MFAEnrollmentConfiguration{}}, false},
		{StoreConfiguration{MFAEnrollment: &MFAEnrollmentConfiguration{}, MFAOTPEnrollment: &MFAOTPEnrollmentConfiguration{}}, true},
		{StoreConfiguration{MFAEnrollment: &MFAEnrollmentConfiguration{}, EmailOTPReset: &EmailOTPResetConfiguration{}}, true},
		{StoreConfiguration{MFAEnrollment: &MFAEnrollmentConfiguration{}, AdminMFAReset: &AdminMFAResetConfiguration{}}, true},
		{StoreConfiguration{MFAEnrollment: &MFAEnrollmentConfiguration{}, SecurityKeys: &SecurityKeyConfiguration{}}, true},
		{StoreConfiguration{MFAEnrollment: &MFAEnrollmentConfiguration{}, PasswordSignin: &PasswordSigninConfiguration{OTP: &PasswordOTPConfiguration{}}}, true},
		{StoreConfiguration{MFAEnrollment: &MFAEnrollmentConfiguration{}, PasswordSignin: &PasswordSigninConfiguration{}}, false},
		{StoreConfiguration{MFAEnrollment: &MFAEnrollmentConfiguration{}, RetainAdminMFAResetHistory: true}, true},
		{StoreConfiguration{MFAEnrollment: &MFAEnrollmentConfiguration{}, AdminMFARecoveryIssue: &AdminMFARecoveryIssueConfiguration{}}, true},
		{StoreConfiguration{MFAEnrollment: &MFAEnrollmentConfiguration{}, RetainAdminMFARecoveryIssueHistory: true}, true},
	} {
		if got := c.config.factorProfiles(); got.OTP != c.otp || got.SecurityKeys != (c.config.SecurityKeys != nil) {
			t.Fatal("shared factor profiles do not follow installed storage", got, c.otp)
		}
	}
}

// A composed graph whose OTP storage and shared selection disagree is refused
// at migration planning, so the selection cannot drift from the schema.
func TestFactorProfilesDriftRefused(t *testing.T) {
	c := featureMigrationConfig{otpSchema: "otp_store", sessionSchema: "session_store", resetSchema: "session_store", global: "deployment"}
	state := &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}, features: &featureState{migrations: c, composed: true, emailOTPReset: &emailOTPResetState{config: EmailOTPResetConfiguration{MigrationPhase: EmailOTPResetExpand}}}}
	var invalid identity.InvalidInputError
	if _, err := (StoreSet{state: state}).migrationCatalog(t.Context()); !errors.As(err, &invalid) || invalid.Field != "reference_mfa_factor_profiles" {
		t.Fatal("OTP storage installed without the shared OTP selection", err)
	}
	state.features.otpFactorStorage = true
	if _, err := (StoreSet{state: state}).migrationCatalog(t.Context()); err != nil {
		t.Fatal(err)
	}
}
