package reference

import (
	"reflect"
	"slices"
	"testing"

	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestAdminMFAResetHistoryStableAcrossPhoneSelectionTransitions(t *testing.T) {
	stores := StoreSet{state: &storeState{features: &featureState{retainAdminMFAResetHistory: true}}}
	var canonical []migrationHistory
	// Each assembly represents the actual selected predecessor ledgers, not a
	// previously assembled reset catalog fed back into a constructor. The final
	// state covers disabling phone while retaining the installed reset history.
	for _, profile := range []string{"email", "phone-removal", "phone-change", "email"} {
		prior := adminMFAResetTransitionCatalog(t, profile)
		got, err := stores.adminMFAResetMigrationCatalog(t.Context(), prior)
		if err != nil {
			t.Fatal(profile, err)
		}
		var retained []migrationHistory
		for _, namespace := range []string{"identity_identifier_removal", "identity_phone_removal_kernel", "identity_phone_change_kernel", adminMFAResetKernelHistory} {
			index := slices.IndexFunc(got, func(h migrationHistory) bool { return h.namespace == namespace })
			if index < 0 {
				t.Fatalf("%s omitted native retained predecessor %s", profile, namespace)
			}
			retained = append(retained, got[index])
		}
		if canonical == nil {
			canonical = retained
		} else if !reflect.DeepEqual(retained, canonical) {
			t.Fatal("phone selection or retention changed an installed reset/predecessor identity, checksum or guard", profile)
		}
		if stores.state.features.phoneRemoval != nil || stores.state.features.phoneChange != nil {
			t.Fatal("retaining native cascade schemas enabled a phone operation")
		}
	}
}

func TestAdminMFAResetStorageReservesOTPLoginPredecessorBeforeManagement(t *testing.T) {
	resetOnly := adminMFAResetTransitionCatalog(t, "email")
	selectedLogin := slices.Clone(resetOnly)
	material := adminMFAResetFactorPrefix(t)
	// Reuse the same native physical history that real OTP login selects.
	login, err := mfaOTPFactorHistory(t.Context(), []migrationHistory{{namespace: "identity_mfa", history: material.history[:6]}}, true)
	if err != nil {
		t.Fatal(err)
	}
	selectedLogin = append(selectedLogin, login)
	var canonical migrationHistory
	for i, catalog := range [][]migrationHistory{resetOnly, selectedLogin, resetOnly} {
		got, err := adminMFAResetFactorStorageCatalog(t.Context(), catalog)
		if err != nil {
			t.Fatal(err)
		}
		index := slices.IndexFunc(got, func(h migrationHistory) bool { return h.namespace == "identity_mfa_otp" })
		if index < 0 {
			t.Fatal("reset omitted native OTP storage history")
		}
		if i == 0 {
			canonical = got[index]
			versions := make([]migrations.Version, len(canonical.history))
			for j, step := range canonical.history {
				versions[j] = step.Version()
			}
			if !slices.Equal(versions, []migrations.Version{13, 14, 15, 16, 17, 18}) {
				t.Fatal("reset installed OTP management before reserving native login storage", versions)
			}
		} else if !reflect.DeepEqual(got[index], canonical) {
			t.Fatal("enabling or disabling OTP login changed installed native storage history")
		}
	}
}

func adminMFAResetTransitionCatalog(t *testing.T, profile string) []migrationHistory {
	t.Helper()
	var source migrations.Source = kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 1014}
	source = kernel.RequestKeyMigrationSource{Base: source, Version: 1017}
	source = kernel.RequestKeyPreparationMigrationSource{Base: source, Version: 1018}
	base, err := source.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	owners := make(map[migrations.Version]ModuleID, len(base))
	for _, step := range base {
		owners[step.Version()] = "identity/postgres"
	}
	catalog := []migrationHistory{{namespace: "identity", history: base, owners: owners}, adminMFAResetFactorPrefix(t)}
	keyed, err := (kernel.RequestKeyExpiryMigrationSource{Base: source, Version: 2300}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	catalog = append(catalog, migrationHistory{namespace: "identity_organization_kernel", history: keyed[len(base):], owners: map[migrations.Version]ModuleID{2300: "identity/postgres"}})
	devices, err := (mfapg.TrustedDeviceIssueMigrationSource{Version: 1}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	catalog = append(catalog, migrationHistory{namespace: "identity_password_totp_trusted_device", history: devices, owners: map[migrations.Version]ModuleID{1: "identity/mfa/postgres"}})
	catalog, err = emailRemovalMigrationCatalog(t.Context(), catalog)
	if err != nil {
		t.Fatal(err)
	}
	if profile == "email" {
		return catalog
	}
	var directory []migrations.Migration
	for _, h := range catalog {
		for _, step := range h.history {
			if h.owners[step.Version()] == "identity/postgres" && step.Version() < 1900 {
				directory = append(directory, step)
			}
		}
	}
	steps, err := (kernel.PhoneRemovalCascadeMigrationSource{Base: fixedMigrationSource(directory), Version: 1900}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	catalog = append(catalog, migrationHistory{namespace: "identity_phone_removal_kernel", history: steps[len(steps)-1:], owners: map[migrations.Version]ModuleID{1900: "identity/postgres"}, guards: []migrationGuard{{version: 1900, schema: "identity", constraints: []string{"status_cascades.identity_cascade_scope"}, constraintValue: "identity.phone.remove"}}})
	if profile == "phone-change" {
		steps, err = (kernel.PhoneChangeCascadeMigrationSource{Base: fixedMigrationSource(steps), Version: 1901}).Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		catalog = append(catalog, migrationHistory{namespace: "identity_phone_change_kernel", history: steps[len(steps)-1:], owners: map[migrations.Version]ModuleID{1901: "identity/postgres"}, guards: []migrationGuard{{version: 1901, schema: "identity", constraints: []string{"status_cascades.identity_cascade_scope"}, constraintValue: "identity.phone.update"}}})
	}
	return catalog
}
