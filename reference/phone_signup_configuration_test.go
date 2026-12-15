package reference

import (
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestPhoneSignupSelectionRejectsIncompleteStoreGraph(t *testing.T) {
	for _, row := range []struct {
		name   string
		config StoreConfiguration
		want   string
	}{
		{"native without stores", StoreConfiguration{PhoneSignup: &PhoneSignupConfiguration{}}, "reference_phone_signup"},
		{"HTTP without native", StoreConfiguration{HTTPPhoneSignup: &HTTPPhoneSignupConfiguration{}}, "reference_http_phone_signup"},
	} {
		t.Run(row.name, func(t *testing.T) {
			var state storeState
			err := state.composeFeatureStores(row.config, ReferenceDependencies{})
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || invalid.Field != row.want {
				t.Fatalf("selected signup was not rejected by graph construction: %v", err)
			}
		})
	}
}

func TestPhoneSignupNormalizationPreservesInstalledLegacyHistory(t *testing.T) {
	ctx := t.Context()
	base, err := (kernel.MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	owners := make(map[migrations.Version]ModuleID, len(base))
	for _, step := range base {
		owners[step.Version()] = "identity/postgres"
	}
	s := StoreSet{state: &storeState{features: &featureState{phoneSignup: &phoneSignupState{}}}}
	catalog := []migrationHistory{{history: base, owners: owners}}
	online, err := s.phoneSignupNormalizationMigrationCatalog(ctx, catalog)
	if err != nil || len(online) != 2 || online[1].namespace != "identity_username_kernel" || len(online[1].history) != 2 {
		t.Fatal("first install missing separate owned normalization history", err)
	}
	if expand, validate := online[1].history[0], online[1].history[1]; expand.Version() != 1798 || validate.Version() != 1799 || !strings.Contains(expand.UpSQL(), "NOT VALID") || !strings.Contains(validate.UpSQL(), "VALIDATE CONSTRAINT") {
		t.Fatal("normalization history does not preserve independent expansion and validation")
	}
	s.state.features.phoneSignup.legacyNormalization = true
	legacy, err := s.phoneSignupNormalizationMigrationCatalog(ctx, catalog)
	want, wantErr := (kernel.IdentifierNormalizationMigrationSource{Base: fixedMigrationSource(base), Version: 1800}).Load(ctx)
	if err != nil || wantErr != nil || len(legacy) != 2 || len(legacy[1].history) != 1 || legacy[1].history[0] != want[len(want)-1] {
		t.Fatal("existing installed legacy history changed", err, wantErr)
	}
}
