package reference

import (
	"reflect"
	"slices"
	"testing"

	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestAdminMFAResetPreservesTOTPEmailChangePrefixWithoutManagement(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		name := "email-change"
		if revoke {
			name = "trusted-device-revoke"
		}
		t.Run(name, func(t *testing.T) {
			// Use the actual Reference predecessor catalog, including its
			// independent physical ledgers and guards. Both selections are
			// supported without FactorManagement or Disable configuration.
			enrollment := &mfaEnrollmentState{stepup: &mfapg.TOTPActiveStepUpService{}, emailChange: true}
			if revoke {
				enrollment.revoke = &mfapg.TrustedDeviceRevokeService{}
			}
			stores := StoreSet{state: &storeState{features: &featureState{mfaEnrollment: enrollment,
				migrations: featureMigrationConfig{passwordSigninSchema: "reference_sessions"}}}}
			prior, err := stores.activeStepUpMigrationCatalog(t.Context(), trustedDeviceRevokeMigrationBase(t, true))
			if err != nil {
				t.Fatal(err)
			}
			original := trustedDeviceRevokeHistory(t, prior, "identity_mfa")
			got, err := adminMFAResetFactorStorageCatalog(t.Context(), slices.Clone(prior))
			if err != nil {
				t.Fatal("reset rejected a supported TOTP history without management", err)
			}
			if !reflect.DeepEqual(got[:len(prior)], prior) {
				t.Fatal("reset rewrote installed email-change/device-revoke histories or guards")
			}
			retained := trustedDeviceRevokeHistory(t, got, "identity_mfa")
			if !reflect.DeepEqual(retained, original) {
				t.Fatal("reset changed the actual existing MFA ledger to pretend management ran")
			}
			for _, step := range retained.history {
				if step.Name() == "identity_mfa_factor_management" {
					t.Fatal("reset inserted or replayed management schema over later proof CHECKs")
				}
			}
			projection := trustedDeviceRevokeHistory(t, got, adminMFAResetTOTPLabelHistory)
			native, err := (mfapg.AdminMFAResetTOTPLabelMigrationSource{Base: fixedMigrationSource(original.history), Version: 40, ValidationVersion: 41}).Load(t.Context())
			if err != nil || !slices.Equal(projection.history, native[len(original.history):]) {
				t.Fatal("Reference changed the reviewed native label-only projection", err)
			}
			again, err := adminMFAResetFactorStorageCatalog(t.Context(), slices.Clone(got))
			if err != nil || !reflect.DeepEqual(again, got) {
				t.Fatal("reconstructing reset duplicated or changed label storage history", err)
			}
			proveAdminMFAResetLabelPhaseReadiness(t, projection)
		})
	}
}

func TestAdminMFAResetKeepsNormalNativeManagementOnCompatiblePrefix(t *testing.T) {
	prior := trustedDeviceRevokeMigrationBase(t, true)
	got, err := adminMFAResetFactorStorageCatalog(t.Context(), prior)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(got, func(h migrationHistory) bool { return h.namespace == adminMFAResetTOTPLabelHistory }) {
		t.Fatal("compatible original prefix selected a new label ledger instead of native management")
	}
	h := trustedDeviceRevokeHistory(t, got, "identity_mfa")
	if !slices.ContainsFunc(h.history, func(step migrations.Migration) bool {
		return step.Version() == 9 && step.Name() == "identity_mfa_factor_management"
	}) {
		t.Fatal("compatible reset prefix lost authentic native management v9")
	}
}

func proveAdminMFAResetLabelPhaseReadiness(t *testing.T, h migrationHistory) {
	t.Helper()
	if len(h.history) != 2 || h.preflight != "" || h.nativeOnly {
		t.Fatal("native label projection lost its separate ordinary transactional phases")
	}
	for applied := 0; applied <= 2; applied++ {
		records := trustedDeviceRevokeMigrationRecords(t, h.history[:applied])
		status := h.project(records)["identity/mfa/postgres"]
		want := MigrationRequired
		if applied == 2 {
			want = MigrationCompatible
		}
		if status.Compatibility != want || status.RequiredVersion != 41 {
			t.Fatal("label expansion alone satisfied reset migration readiness", applied, status)
		}
	}
	snapshot := migrationSnapshot{history: h, statuses: h.project(nil)}
	plan, err := buildMigrationPlan([]migrationSnapshot{snapshot}, []ModuleID{"identity/mfa/postgres"})
	if err != nil {
		t.Fatal(err)
	}
	command, err := migrationCommand(ReferenceMigrationApplyRequest{CommandID: "reset_label_migrations", Plan: plan}, []migrationSnapshot{snapshot}, [32]byte{1}, [32]byte{2})
	if err != nil || len(command.Batches) != 2 {
		t.Fatal("label expansion and validation were not separate native command batches", err)
	}
	for _, batch := range command.Batches {
		if batch.Namespace != adminMFAResetTOTPLabelHistory || len(batch.Migrations) != 1 || batch.Preflight != "" {
			t.Fatal("label validation retained expansion's transaction or preflight grouping")
		}
	}
}
