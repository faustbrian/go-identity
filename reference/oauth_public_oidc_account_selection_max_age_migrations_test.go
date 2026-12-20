package reference

import (
	"reflect"
	"slices"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSelectedMaximumAgeAppendsExistingKernelHistoryWithoutHTTP(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(map[bool]string{false: "standalone preparation", true: "shared preparation"}[shared], func(t *testing.T) {
			var source migrations.Source = kernel.MigrationSource{}
			if shared {
				source = kernel.CounterPreparationMigrationSource{Base: source, Version: 1019}
			}
			prefix, err := source.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			owners := make(map[migrations.Version]ModuleID)
			for _, step := range prefix {
				owners[step.Version()] = "identity/postgres"
			}
			base := []migrationHistory{{history: prefix, owners: owners}}
			issuer := &oauthConfidentialOIDCState{schema: "selected_oidc", public: true}
			stores := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "selected_risk"}, features: &featureState{oauthConfidentialOIDC: issuer}}}
			ordinary, err := stores.oauthConfidentialOIDCMigrationCatalog(t.Context(), base)
			if err != nil {
				t.Fatal(err)
			}
			issuer.selectedMaximumAge = true
			selected, err := stores.oauthConfidentialOIDCMigrationCatalog(t.Context(), base)
			if err != nil {
				t.Fatal(err)
			}
			if len(selected) != len(ordinary) {
				t.Fatal("selected age introduced another migration owner or physical history")
			}
			appended := false
			for i, old := range ordinary {
				current := selected[i]
				if current.namespace != old.namespace || len(current.history) < len(old.history) || !slices.Equal(current.history[:len(old.history)], old.history) {
					t.Fatal("selected age replaced ordinary installed migration bytes")
				}
				if len(current.history) == len(old.history) {
					if !reflect.DeepEqual(current, old) {
						t.Fatal("selected age changed an unrelated owner")
					}
					continue
				}
				appended = true
				native, err := (kernel.OAuthReauthenticationMigrationSource{Base: fixedMigrationSource(old.history), Version: 1701}).Load(t.Context())
				if err != nil || !slices.Equal(current.history, native) || current.owners[1701] != "identity/postgres" {
					t.Fatal("selected age did not append exact existing owner suffix", err)
				}
				guard := current.guards[len(current.guards)-1]
				if guard.version != 1701 || guard.schema != "identity" || !slices.Contains(guard.constraints, "commands.identity_command_terminal_shape") || guard.constraintValue != "'reauthentication-required'" {
					t.Fatal("selected readiness omitted actual terminal CHECK literal")
				}
			}
			if !appended {
				t.Fatal("native-only selected age omitted its required terminal suffix")
			}
			issuer.selectedMaximumAge = false
			again, err := stores.oauthConfidentialOIDCMigrationCatalog(t.Context(), base)
			if err != nil || !reflect.DeepEqual(again, ordinary) {
				t.Fatal("selected age mutated ordinary history or nil HTTP defaults", err)
			}
		})
	}
}
