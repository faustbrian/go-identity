package reference

import (
	"database/sql"
	"testing"

	"github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
)

func TestSSORecoveryAnonymizationReusesOriginalStorageHistory(t *testing.T) {
	const schema = "identity_sessions"
	existing, err := requiredSSOMigrationCatalog(t.Context(), nil, schema)
	if err != nil {
		t.Fatal(err)
	}
	session := &sessionState{ssoRecoveryHistorySchema: schema}
	stores := StoreSet{state: &storeState{features: &featureState{composed: true, session: session, userAnonymization: &userAnonymizationState{}}}}
	if _, err := stores.UserAnonymizationSSORecoverySessionMigrationSource(); err == nil {
		t.Fatal("original SSO history alone exposed a cleanup index")
	}
	base, err := stores.ssoRecoveryAnonymizationMigrationCatalog(t.Context(), nil)
	if err != nil || len(base) != 1 || migrationSourceDigest(base[0]) != migrationSourceDigest(existing[len(existing)-1]) {
		t.Fatal("independent retention must reuse existing recovery and one-use history", err)
	}
	session.ssoRecoveryAnonymization = true
	selected, err := stores.ssoRecoveryAnonymizationMigrationCatalog(t.Context(), existing)
	if err != nil || len(selected) != len(existing)+2 {
		t.Fatal("cleanup must not register the original history twice", err)
	}
	for i, old := range existing {
		if migrationSourceDigest(selected[i]) != migrationSourceDigest(old) {
			t.Fatal("cleanup changed a published required-SSO ledger", i)
		}
	}
	disposition, index := selected[len(existing)], selected[len(existing)+1]
	if len(disposition.history) != 2 || disposition.nativeOnly || len(index.history) != 1 || !index.nativeOnly || !index.nativeAfterReference ||
		index.history[0].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("only the recipient index belongs outside the transactional plan")
	}
	backend, err := migrationdb.New(new(sql.DB))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []migrationHistory{disposition, index} {
		if _, err := backend.ForNamespace(h.namespace); err != nil {
			t.Fatal("native migration ledger rejected the selected namespace", err)
		}
	}
	if worker, err := (FeatureSet{state: stores.state}).UserAnonymizationSSORecoverySessions(); err == nil || worker != nil {
		t.Fatal("keeping history enabled the cleanup worker")
	}
}

func TestSSORecoveryAnonymizationRequiresMatchingHistory(t *testing.T) {
	c := StoreConfiguration{
		UserAnonymization:    &UserAnonymizationConfiguration{PolicyID: "test", EnableSSORecoverySessionSweep: true, WebAuthn: &UserAnonymizationWebAuthnConfig{}, Passkey: &UserAnonymizationPasskeyConfig{}},
		PasswordVerification: &PasswordVerificationConfiguration{}, Session: &SessionConfiguration{},
		PasswordSignin: &PasswordSigninConfiguration{TOTP: &PasswordTOTPConfiguration{}}, OTP: &OTPSendConfiguration{},
		MFAEnrollment: &MFAEnrollmentConfiguration{}, Passkey: &PasskeyConfiguration{},
	}
	c.PasswordSignin.Native.Transport = password.CookieSignin
	c.PasswordSignin.Native.Session.Schema = "identity_sessions"
	c.OTP.Store.UserPolicyNamespace = "identity-self"
	c.Session.Native.Execution.Repository.Schema = "identity_sessions"
	c.Session.SSORecoverySessionAnonymizationHistory = true
	if err := validateUserAnonymizationSelection(c); err == nil {
		t.Fatal("cleanup selected without original storage history")
	}
	c.Session.SSORecoverySessionHistory = true
	if err := validateUserAnonymizationSelection(c); err != nil {
		t.Fatal("cleanup must not enable an enforcement profile or route", err)
	}
	c.Session.Native.Execution.Repository.Schema = "unrelated_sessions"
	if err := validateUserAnonymizationSelection(c); err == nil {
		t.Fatal("cleanup accepted a different session schema")
	}
}

func TestSSOPreAuthAnonymizationRetainsHistorySeparatelyFromCleanup(t *testing.T) {
	state := &sessionState{ssoRecoveryHistorySchema: "identity_sessions"}
	stores := StoreSet{state: &storeState{features: &featureState{composed: true, session: state, userAnonymization: &userAnonymizationState{}}}}
	if src, err := stores.UserAnonymizationSSOPreAuthMigrationSource(); err == nil || src != nil {
		t.Fatal("original SSO history alone exposed a browser cleanup index")
	}
	base, err := stores.ssoRecoveryAnonymizationMigrationCatalog(t.Context(), nil)
	if err != nil || len(base) != 1 {
		t.Fatal("browser cleanup depends on the original SSO history, not recovery-session disposal", err)
	}
	state.ssoRecoveryPreAuthAnonymization = true
	selected, err := stores.ssoPreAuthAnonymizationMigrationCatalog(t.Context(), base)
	if err != nil || len(selected) != 3 || migrationSourceDigest(selected[0]) != migrationSourceDigest(base[0]) {
		t.Fatal("browser cleanup changed the original history", err)
	}
	disposition, index := selected[1], selected[2]
	if len(disposition.history) != 3 || disposition.nativeOnly || len(index.history) != 1 || !index.nativeOnly || !index.nativeAfterReference ||
		index.history[0].TransactionMode() != migrations.TransactionModeNone || index.namespace != UserAnonymizationSSOPreAuthMigrationNamespace {
		t.Fatal("browser disposition and projection must precede the concurrent recipient index")
	}
	if worker, err := (FeatureSet{state: stores.state}).UserAnonymizationSSOPreAuth(); err == nil || worker != nil {
		t.Fatal("keeping history enabled the browser cleanup worker")
	}
}
