package reference

import (
	"database/sql"
	"reflect"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
)

func TestTOTPAbortedEnrollmentOutputMigrationUsesNativeHistory(t *testing.T) {
	// These are native migration values and namespace admission; no connection
	// is opened and this does not stand in for the physical readiness witness.
	db, err := sql.Open("pgx", "postgres://reference@127.0.0.1/reference?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	native, err := (kernel.UserAnonymizeTOTPAbortedEnrollmentOutputMigrationSource{Version: 1, ValidationVersion: 2}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		n := &userAnonymizationState{totpAbortedEnrollmentOutputCleanup: &TOTPAbortedEnrollmentOutputCleanupConfiguration{Enable: enabled}}
		stores := StoreSet{state: &storeState{features: &featureState{userAnonymization: n}}}
		catalog, err := stores.userAnonymizationMFAOutputMigrationCatalog(t.Context(), nil)
		if err != nil || len(catalog) != 1 {
			t.Fatal("selected aborted output history was not retained", enabled, err)
		}
		got := catalog[0]
		if got.namespace != "identity_totp_aborted_enrollment_output" || !reflect.DeepEqual(got.history, native) ||
			!reflect.DeepEqual(got.owners, map[migrations.Version]ModuleID{1: "identity/postgres", 2: "identity/postgres"}) {
			t.Fatal("Reference changed native aborted output source, allocation or owner")
		}
		if _, err := backend.ForNamespace(got.namespace); err != nil {
			t.Fatal("native runner rejected the selected namespace", err)
		}
		wantGuard := []migrationGuard{{version: 1, schema: "identity",
			columns:     []string{"commands.totp_aborted_enrollment_output_erased_cascade_id", "commands.totp_aborted_enrollment_output_erased_generation"},
			functions:   []string{"guard_totp_aborted_enrollment_output_disposition"},
			constraints: []string{"commands.identity_totp_aborted_enrollment_output_shape"},
		}}
		if !reflect.DeepEqual(got.guards, wantGuard) {
			t.Fatal("Reference lost native owned-object discovery guards")
		}
	}
}

func TestTOTPAbortedEnrollmentOutputMigrationPreservesSelectionsAndOrdering(t *testing.T) {
	prior := []migrationHistory{{namespace: "already-selected"}}
	state := &userAnonymizationState{
		totpProvisioningOutputCleanup: &TOTPProvisioningOutputCleanupConfiguration{},
		totpStepUpOutputCleanup:       &TOTPStepUpOutputCleanupConfiguration{},
		trustedDeviceOutputCleanup:    &TrustedDeviceOutputCleanupConfiguration{},
	}
	stores := StoreSet{state: &storeState{features: &featureState{userAnonymization: state}}}
	before, err := stores.userAnonymizationMFAOutputMigrationCatalog(t.Context(), prior)
	if err != nil {
		t.Fatal(err)
	}
	state.totpAbortedEnrollmentOutputCleanup = &TOTPAbortedEnrollmentOutputCleanupConfiguration{}
	after, err := stores.userAnonymizationMFAOutputMigrationCatalog(t.Context(), prior)
	if err != nil || len(after) != len(before)+1 || !reflect.DeepEqual(after[:len(before)], before) {
		t.Fatal("aborted output history reordered or changed existing selections", err)
	}
	state.totpAbortedEnrollmentOutputCleanup.UseInstalledHistory = true
	installed, err := stores.userAnonymizationMFAOutputMigrationCatalog(t.Context(), prior)
	if err != nil || !reflect.DeepEqual(installed, before) {
		t.Fatal("installed native history was silently replaced by managed steps", err)
	}
	stores.state.features.userAnonymization = nil
	if catalog, err := stores.userAnonymizationMFAOutputMigrationCatalog(t.Context(), prior); err != nil || !reflect.DeepEqual(catalog, prior) {
		t.Fatal("unselected graph introduced MFA output histories", err)
	}
}
