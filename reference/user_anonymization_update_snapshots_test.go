package reference

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUpdateSnapshotAnonymizationHistoryIsIndependentOfWorker(t *testing.T) {
	session := &sessionState{deviceHistorySchema: "identity_sessions"}
	s := StoreSet{state: &storeState{features: &featureState{session: session}}}
	base, err := s.sessionDeviceMigrationCatalog(t.Context(), nil)
	if err != nil || len(base) != 1 || len(base[0].history) != 2 {
		t.Fatal("existing device history changed before enabling snapshot disposition", err)
	}
	if _, err := s.UserAnonymizationUpdateSnapshotMigrationSource(); err == nil {
		t.Fatal("device history automatically selected the sweep index")
	}
	session.updateSnapshotAnonymization = true
	selected, err := s.sessionDeviceMigrationCatalog(t.Context(), nil)
	if err != nil || len(selected) != 2 || len(selected[0].history) != 4 {
		t.Fatal("retained snapshot disposition was not composed after device history", err)
	}
	for i, old := range base[0].history {
		step := selected[0].history[i]
		if old.Version() != step.Version() || old.UpSQL() != step.UpSQL() {
			t.Fatal("snapshot cleanup rewrote an existing device migration")
		}
	}
	for i, step := range selected[0].history[2:] {
		if step.Version() != migrations.Version(3+i) || step.TransactionMode() != migrations.TransactionModeDefault || selected[0].owners[step.Version()] != "identity/session/postgres" {
			t.Fatal("snapshot disposition lost its forward transactional owner")
		}
	}
	index := selected[1]
	if index.namespace != UserAnonymizationUpdateSnapshotMigrationNamespace || !index.nativeOnly || !index.nativeAfterReference ||
		len(index.history) != 1 || index.history[0].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("concurrent subject index leaked into Reference application")
	}
	source, err := s.UserAnonymizationUpdateSnapshotMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	steps, err := source.Load(t.Context())
	if err != nil || len(steps) != 1 || steps[0].UpSQL() != index.history[0].UpSQL() {
		t.Fatal("selected native source did not expose the exact catalog migration", err)
	}
	if worker, err := (FeatureSet{state: s.state}).UserAnonymizationUpdateSnapshots(); err == nil || worker != nil {
		t.Fatal("retained history enabled worker access")
	}
}

func TestUpdateSnapshotWorkerRequiresSelectedMatchingHistory(t *testing.T) {
	c := StoreConfiguration{
		UserAnonymization:    &UserAnonymizationConfiguration{PolicyID: "test", EnableUpdateSnapshotSweep: true, WebAuthn: &UserAnonymizationWebAuthnConfig{}, Passkey: &UserAnonymizationPasskeyConfig{}},
		PasswordVerification: &PasswordVerificationConfiguration{},
		Session:              &SessionConfiguration{},
		PasswordSignin:       &PasswordSigninConfiguration{TOTP: &PasswordTOTPConfiguration{}},
		OTP:                  &OTPSendConfiguration{},
		MFAEnrollment:        &MFAEnrollmentConfiguration{},
		Passkey:              &PasskeyConfiguration{},
	}
	c.PasswordSignin.Native.Transport = password.CookieSignin
	c.PasswordSignin.Native.Session.Schema = "identity_sessions"
	c.Session.Native.Execution.Repository.Schema = "identity_sessions"
	c.OTP.Store.UserPolicyNamespace = "identity-self"
	for _, tc := range []struct {
		name, schema string
		base, suffix bool
		wantError    bool
	}{
		{"missing device history", "identity_sessions", false, true, true},
		{"missing disposition history", "identity_sessions", true, false, true},
		{"different signin schema", "other_sessions", true, true, true},
		{"matching history without HTTP", "identity_sessions", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.Session.DeviceHistory = tc.base
			c.Session.UpdateSnapshotAnonymizationHistory = tc.suffix
			c.Session.Native.Execution.Repository.Schema = tc.schema
			err := validateUserAnonymizationSelection(c)
			var invalid identity.InvalidInputError
			if tc.wantError && (!errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_update_snapshots") || !tc.wantError && err != nil {
				t.Fatal("unexpected worker selection result", err)
			}
		})
	}
}
