package reference

import (
	"reflect"
	"slices"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestEnterpriseOAuth2JITReadinessRequiresNativeSuccessorWithoutRewritingHistory(t *testing.T) {
	base, err := (kernel.CredentialMigrationSource{Base: kernel.MigrationSource{}, Version: 1015}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := enterpriseOIDCJITMigrationCatalog(t.Context(), []migrationHistory{{history: base}})
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_oidc_jit_factors" })
	if index < 0 {
		t.Fatal("existing shared provenance history absent")
	}
	history := catalog[index]
	original := []migrationGuard{{version: 2, schema: "identity_mfa", columns: []string{"factor_authorities.sso_oidc_initialized_purpose"},
		constraints: []string{"factor_authorities.factor_authorities_initialization_provenance_v1", "factor_authorities.factor_authorities_sso_oidc_command_fkey"}},
		{version: 4, schema: "identity_mfa", tables: []string{"factor_authorities_sso_oidc_command_unique"}}}
	if !reflect.DeepEqual(history.guards, original) {
		t.Fatal("published shared provenance collision guards changed")
	}
	for _, tc := range []struct {
		name    string
		state   *featureState
		version string
	}{
		{"OIDC unchanged", &featureState{enterpriseOIDC: &enterpriseOIDCState{jit: true}}, "v1"},
		{"linked-only OAuth2 unchanged", &featureState{enterpriseOAuth2: &enterpriseOAuth2State{}}, "v1"},
		{"selected or retained OAuth2 history", &featureState{enterpriseOAuth2: &enterpriseOAuth2State{jitHistory: true}}, "v2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			guards := readinessCatalogGuards(&storeState{features: tc.state}, history)
			want := "factor_authorities.factor_authorities_initialization_provenance_" + tc.version
			if len(guards) != 2 || !slices.Equal(guards[0].constraints, []string{want, "factor_authorities.factor_authorities_sso_oidc_command_fkey"}) {
				t.Fatal("live readiness requires a removed predecessor or loses exact native checks", guards[0].constraints)
			}
			if !reflect.DeepEqual(history.guards, original) {
				t.Fatal("live successor projection mutated installed collision/checksum history")
			}
		})
	}
}
