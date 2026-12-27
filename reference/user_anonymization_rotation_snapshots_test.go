package reference

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
)

func TestRotationSnapshotHistoryKeepsNativeIndexesSeparate(t *testing.T) {
	const owner ModuleID = "identity/session/postgres"
	session := &sessionState{}
	stores := StoreSet{state: &storeState{features: &featureState{composed: true, session: session, userAnonymization: &userAnonymizationState{}}}}
	if got, err := stores.rotationSnapshotAnonymizationMigrationCatalog(t.Context(), nil); err != nil || len(got) != 0 {
		t.Fatal("unselected rotation snapshot history expanded the catalog", err)
	}
	if _, err := stores.UserAnonymizationRotationSnapshotMigrationSource(); err == nil {
		t.Fatal("unselected rotation snapshot history exposed indexes")
	}
	session.rotationSnapshotSchema = "identity_sessions"
	base := planFixture(t, "identity_reference", owner, 1)
	selected, err := stores.rotationSnapshotAnonymizationMigrationCatalog(t.Context(), []migrationHistory{base.history})
	if err != nil || len(selected) != 3 || len(selected[1].history) != 2 || len(selected[2].history) != 2 {
		t.Fatal("rotation cleanup must preserve the base and add one transaction pair and two native indexes", err)
	}
	if migrationSourceDigest(selected[0]) != migrationSourceDigest(base.history) || selected[1].nativeOnly || !selected[2].nativeOnly || !selected[2].nativeAfterReference {
		t.Fatal("rotation cleanup changed base history or migration application boundaries")
	}
	// ForNamespace validates the full native ledger identifier without I/O.
	backend, err := migrationdb.New(new(sql.DB))
	if err != nil {
		t.Fatal(err)
	}
	for _, history := range selected[1:] {
		if _, err := backend.ForNamespace(history.namespace); err != nil {
			t.Fatal("native ledger rejected selected rotation history", history.namespace, err)
		}
	}
	for i, step := range selected[1].history {
		if step.Version() != migrations.Version(i+1) || step.TransactionMode() != migrations.TransactionModeDefault || selected[1].owners[step.Version()] != owner {
			t.Fatal("disposition must remain a forward transactional pair owned by session/postgres")
		}
	}
	indexes := selected[2].history
	if selected[2].namespace != UserAnonymizationRotationSnapshotMigrationNamespace ||
		!strings.Contains(indexes[0].UpSQL(), `"identity_sessions".session_rotations`) || !strings.Contains(indexes[1].UpSQL(), `"identity_sessions".retired_tokens`) {
		t.Fatal("native index history must cover exactly the selected rotation schema")
	}
	source, err := stores.UserAnonymizationRotationSnapshotMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	steps, err := source.Load(t.Context())
	if err != nil || len(steps) != len(indexes) {
		t.Fatal("native source must expose both catalog indexes", err)
	}
	for i, step := range steps {
		if step.Version() != migrations.Version(i+1) || step.UpSQL() != indexes[i].UpSQL() || step.TransactionMode() != migrations.TransactionModeNone || selected[2].owners[step.Version()] != owner {
			t.Fatal("concurrent index shape or version was lost by Reference")
		}
	}
	input := []migrationSnapshot{base, {history: selected[1], statuses: selected[1].project(nil)}, {history: selected[2], statuses: selected[2].project(nil)}}
	plan, err := buildMigrationPlan(input, []ModuleID{owner})
	if err != nil || len(plan.Steps) != 3 {
		t.Fatal("missing native indexes must not block transactional predecessor planning or join its batches", err)
	}
	if worker, err := (FeatureSet{state: stores.state}).UserAnonymizationRotationSnapshots(); err == nil || worker != nil {
		t.Fatal("retained rotation snapshot history enabled worker access")
	}
}

func TestRotationSnapshotWorkerRequiresMatchingRetainedHistory(t *testing.T) {
	c := StoreConfiguration{
		UserAnonymization:    &UserAnonymizationConfiguration{PolicyID: "test", EnableRotationSnapshotSweep: true, WebAuthn: &UserAnonymizationWebAuthnConfig{}, Passkey: &UserAnonymizationPasskeyConfig{}},
		PasswordVerification: &PasswordVerificationConfiguration{}, Session: &SessionConfiguration{},
		PasswordSignin: &PasswordSigninConfiguration{TOTP: &PasswordTOTPConfiguration{}}, OTP: &OTPSendConfiguration{},
		MFAEnrollment: &MFAEnrollmentConfiguration{}, Passkey: &PasskeyConfiguration{},
	}
	c.PasswordSignin.Native.Transport = password.CookieSignin
	c.PasswordSignin.Native.Session.Schema = "identity_sessions"
	c.OTP.Store.UserPolicyNamespace = "identity-self"
	for _, tc := range []struct {
		name, schema string
		base, suffix bool
		wantError    bool
	}{
		{"missing rotation base", "identity_sessions", false, true, true},
		{"missing disposition history", "identity_sessions", true, false, true},
		{"different signin schema", "other_sessions", true, true, true},
		{"matching history without HTTP refresh", "identity_sessions", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.Session.RotationHistory = tc.base
			c.Session.RotationSnapshotAnonymizationHistory = tc.suffix
			c.Session.Native.Execution.Repository.Schema = tc.schema
			err := validateUserAnonymizationSelection(c)
			var invalid identity.InvalidInputError
			if tc.wantError && (!errors.As(err, &invalid) || invalid.Field != "reference_user_anonymization_rotation_snapshots") || !tc.wantError && err != nil {
				t.Fatal("unexpected rotation snapshot selection result", err)
			}
		})
	}
}
