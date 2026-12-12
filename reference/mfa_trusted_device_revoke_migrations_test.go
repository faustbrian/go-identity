package reference

import (
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestTrustedDeviceRevokeMigrationPlansPreserveOptionalPrefixes(t *testing.T) {
	for _, profile := range []struct {
		name     string
		password bool
		manage   bool
		disable  bool
		email    bool
	}{
		{name: "enrollment"},
		{name: "password continuation", password: true},
		{name: "factor management", password: true, manage: true},
		{name: "disable", password: true, disable: true},
		{name: "email change", password: true, email: true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			enrollment := &mfaEnrollmentState{stepup: &mfapg.TOTPActiveStepUpService{}, emailChange: profile.email}
			if profile.manage {
				enrollment.manage = &mfapg.FactorUpdateService{}
			}
			if profile.disable {
				enrollment.disable = &mfapg.DisableService{}
			}
			stores := StoreSet{state: &storeState{features: &featureState{mfaEnrollment: enrollment,
				migrations: featureMigrationConfig{passwordSigninSchema: "reference_sessions"}}}}
			previous, err := stores.activeStepUpMigrationCatalog(t.Context(), trustedDeviceRevokeMigrationBase(t, profile.password))
			if err != nil {
				t.Fatal(err)
			}
			enrollment.revoke = &mfapg.TrustedDeviceRevokeService{}
			selected, err := stores.activeStepUpMigrationCatalog(t.Context(), trustedDeviceRevokeMigrationBase(t, profile.password))
			if err != nil {
				t.Fatal(err)
			}
			for _, old := range previous {
				current := trustedDeviceRevokeHistory(t, selected, old.namespace)
				if len(current.history) < len(old.history) || !slices.Equal(current.history[:len(old.history)], old.history) {
					t.Fatal("selected revocation rewrote an installed optional prefix", old.namespace)
				}
			}
			factor := trustedDeviceRevokeHistory(t, selected, "identity_mfa")
			if enrollment.emailChange != profile.email || factor.history[len(factor.history)-4].Version() != 13 ||
				factor.history[len(factor.history)-3].Version() != 14 || factor.history[len(factor.history)-2].Version() != 15 || factor.history[len(factor.history)-1].Version() != 16 {
				t.Fatal("revocation must select only the permanent schema predecessor and staged factor suffix")
			}
			indexes := trustedDeviceRevokeHistory(t, selected, MFATrustedDeviceRevocationIndexNamespace)
			if !indexes.nativeOnly || !indexes.nativeAfterReference || len(indexes.history) != 2 {
				t.Fatal("required concurrent stages must follow Reference through their native runner")
			}
			source, err := stores.MFATrustedDeviceRevocationIndexMigrationSource()
			if err != nil {
				t.Fatal(err)
			}
			native, err := source.Load(t.Context())
			if err != nil || !slices.Equal(native, indexes.history) {
				t.Fatal("public native source differs from the selected exact index history", err)
			}
			for _, step := range native {
				if step.TransactionMode() != migrations.TransactionModeNone || step.Version() < 4 || step.Version() > 5 {
					t.Fatal("native index stage lost its permanent identity or nontransactional execution mode")
				}
			}
			for _, upgrade := range []bool{false, true} {
				var snapshots []migrationSnapshot
				for _, h := range selected {
					if h.owners[h.history[0].Version()] != "identity/mfa/postgres" {
						continue
					}
					var records []migrations.Record
					if upgrade && h.namespace != MFATrustedDeviceRevocationIndexNamespace {
						old := trustedDeviceRevokeHistory(t, previous, h.namespace)
						records = trustedDeviceRevokeMigrationRecords(t, old.history)
					}
					snapshots = append(snapshots, migrationSnapshot{history: h, records: records, statuses: h.project(records)})
				}
				plan, err := buildMigrationPlan(snapshots, []ModuleID{"identity/mfa/postgres"})
				if err != nil || len(plan.Steps) == 0 {
					t.Fatal("required native successors must not block their transactional predecessor", upgrade, err)
				}
				command, err := migrationCommand(ReferenceMigrationApplyRequest{CommandID: "trusted_device_migrations", Plan: plan}, snapshots, [32]byte{1}, [32]byte{2})
				if err != nil {
					t.Fatal(err)
				}
				for _, batch := range command.Batches {
					for _, step := range batch.Migrations {
						if batch.Namespace == MFATrustedDeviceRevocationIndexNamespace || step.TransactionMode() != migrations.TransactionModeDefault {
							t.Fatal("concurrent index entered the transactional Reference command")
						}
					}
				}
			}
			for installed := 0; installed <= len(native); installed++ {
				status := indexes.project(trustedDeviceRevokeMigrationRecords(t, native[:installed]))["identity/mfa/postgres"]
				want := MigrationRequired
				if installed == len(native) {
					want = MigrationCompatible
				}
				if status.Compatibility != want {
					t.Fatal("readiness must require both native indexes even after transactional apply", installed, status)
				}
			}
		})
	}
}

func TestTrustedDeviceRevokeMigrationsRequireSelectedIssuance(t *testing.T) {
	stores := StoreSet{state: &storeState{features: &featureState{mfaEnrollment: &mfaEnrollmentState{stepup: &mfapg.TOTPActiveStepUpService{}}}}}
	var unavailable identity.UnavailableError
	if source, err := stores.MFATrustedDeviceRevocationIndexMigrationSource(); source != nil || !errors.As(err, &unavailable) {
		t.Fatal("unselected revocation exposed native storage migrations", err)
	}
	stores.state.features.mfaEnrollment.revoke = &mfapg.TrustedDeviceRevokeService{}
	base := trustedDeviceRevokeMigrationBase(t, true)
	var invalid identity.InvalidInputError
	if _, err := stores.activeStepUpMigrationCatalog(t.Context(), base[:1]); !errors.As(err, &invalid) {
		t.Fatal("selected revocation without issuance history must deny", err)
	}
}

func trustedDeviceRevokeMigrationBase(t *testing.T, password bool) []migrationHistory {
	t.Helper()
	var source migrations.Source = mfapg.MigrationSource{Version: 1}
	source = mfapg.ContinuationMigrationSource{Base: source, Version: 2}
	source = mfapg.TOTPFactorMigrationSource{Base: source, Version: 3}
	source = mfapg.RecoveryMigrationSource{Base: source, Version: 4}
	source = mfapg.URIRevealMigrationSource{Base: source, Version: 5}
	source = mfapg.TOTPActivationMigrationSource{Base: source, Version: 6}
	if password {
		source = mfapg.PasswordContinuationMigrationSource{Base: source, Version: 7}
	}
	history, err := source.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	factor := migrationHistory{namespace: "identity_mfa", history: history, owners: make(map[migrations.Version]ModuleID)}
	for _, step := range history {
		factor.owners[step.Version()] = "identity/mfa/postgres"
	}
	catalog, err := passwordTOTPTrustedDeviceMigrationCatalog(t.Context(), []migrationHistory{factor})
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

func trustedDeviceRevokeHistory(t *testing.T, catalog []migrationHistory, namespace string) migrationHistory {
	t.Helper()
	for _, h := range catalog {
		if h.namespace == namespace {
			return h
		}
	}
	t.Fatal("missing selected history", namespace)
	return migrationHistory{}
}

func trustedDeviceRevokeMigrationRecords(t *testing.T, history []migrations.Migration) []migrations.Record {
	t.Helper()
	records := make([]migrations.Record, 0, len(history))
	for _, step := range history {
		record, err := migrations.NewRecord(migrations.RecordKindMigration, step.Version(), step.Name(), step.Checksum(), time.Unix(100, 0).UTC(), time.Millisecond, false)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, record)
	}
	return records
}
