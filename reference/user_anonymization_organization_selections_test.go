package reference

import (
	"database/sql"
	"testing"

	"github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
)

func TestOrganizationSelectionSnapshotHistoryDoesNotActivateWorker(t *testing.T) {
	session := &sessionState{organizationSelectionSchema: "identity_sessions"}
	s := StoreSet{state: &storeState{features: &featureState{composed: true, session: session, userAnonymization: &userAnonymizationState{}}}}
	base, err := s.organizationSelectionMigrationCatalog(t.Context(), nil)
	if err != nil || len(base) != 1 || len(base[0].history) != 1 {
		t.Fatal("existing organization selection base history changed", err)
	}
	if _, err := s.UserAnonymizationOrganizationSelectionMigrationSource(); err == nil {
		t.Fatal("original selection history exposed the unselected subject index")
	}
	session.organizationSelectionAnonymization = true
	selected, err := s.organizationSelectionAnonymizationMigrationCatalog(t.Context(), base)
	if err != nil || len(selected) != 3 || len(selected[1].history) != 2 || len(selected[2].history) != 1 || !selected[2].nativeOnly || !selected[2].nativeAfterReference || selected[2].history[0].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("expected separate transactional disposition and native-only index", err)
	}
	backend, err := migrationdb.New(new(sql.DB))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range selected[1:] {
		if _, err := backend.ForNamespace(h.namespace); err != nil {
			t.Fatal("native migration ledger rejected the selected namespace", err)
		}
	}
	if worker, err := (FeatureSet{state: s.state}).UserAnonymizationOrganizationSelections(); err == nil || worker != nil {
		t.Fatal("retaining cleanup history enabled worker access")
	}
}

func TestOrganizationSelectionSnapshotWorkerRequiresMatchingRetainedHistory(t *testing.T) {
	c := StoreConfiguration{
		UserAnonymization:    &UserAnonymizationConfiguration{PolicyID: "test", EnableOrganizationSelectionSweep: true, WebAuthn: &UserAnonymizationWebAuthnConfig{}, Passkey: &UserAnonymizationPasskeyConfig{}},
		PasswordVerification: &PasswordVerificationConfiguration{}, Session: &SessionConfiguration{},
		PasswordSignin: &PasswordSigninConfiguration{TOTP: &PasswordTOTPConfiguration{}}, OTP: &OTPSendConfiguration{},
		MFAEnrollment: &MFAEnrollmentConfiguration{}, Passkey: &PasskeyConfiguration{},
	}
	c.PasswordSignin.Native.Transport = password.CookieSignin
	c.PasswordSignin.Native.Session.Schema = "identity_sessions"
	c.OTP.Store.UserPolicyNamespace = "identity-self"
	c.Session.Native.Execution.Repository.Schema = "identity_sessions"
	if err := validateUserAnonymizationSelection(c); err == nil {
		t.Fatal("worker selected without disposition and original history")
	}
	c.Session.OrganizationSelectionAnonymizationHistory = true
	if err := validateUserAnonymizationSelection(c); err == nil {
		t.Fatal("worker selected without original history")
	}
	c.Session.OrganizationSelectionHistory = true
	if err := validateUserAnonymizationSelection(c); err != nil {
		t.Fatal("matching retirement history must not require active organization selection", err)
	}
	c.Session.Native.Execution.Repository.Schema = "unrelated_sessions"
	if err := validateUserAnonymizationSelection(c); err == nil {
		t.Fatal("worker allowed a schema other than the original signin profile")
	}
}
