package reference

import (
	"reflect"
	"testing"
)

func TestOneTapSignupReadinessRequiresFactorSuccessorWithoutChangingCollisionGuards(t *testing.T) {
	for _, predecessor := range []string{"check", "v2", "v3", "v4", "oauth_v1"} {
		t.Run(predecessor, func(t *testing.T) {
			state := &storeState{features: &featureState{oneTap: &oneTapState{signup: true}}}
			name := "factor_authorities.factor_authorities_initialized_purpose_" + predecessor
			history := migrationHistory{namespace: "selected-signup-factors", guards: []migrationGuard{{schema: "identity_mfa", constraints: []string{name, "factor_authorities.factor_authorities_initialization_provenance_v1"}}, {schema: "other_mfa", constraints: []string{name}}}}
			original := []migrationGuard{{schema: "identity_mfa", constraints: []string{name, "factor_authorities.factor_authorities_initialization_provenance_v1"}}, {schema: "other_mfa", constraints: []string{name}}}
			actual := readinessCatalogGuards(state, history)
			if actual[0].constraints[0] != "factor_authorities.factor_authorities_initialized_purpose_onetap_v1" {
				t.Fatal("selected signup still requires dropped factor predecessor", actual[0].constraints[0])
			}
			if actual[0].constraints[1] != original[0].constraints[1] || !reflect.DeepEqual(actual[1], original[1]) {
				t.Fatal("One Tap changed unrelated constraint or foreign schema")
			}
			if !reflect.DeepEqual(history.guards, original) {
				t.Fatal("readiness rewrote historical collision guards")
			}
			state.features.oneTap.signup = false
			if unselected := readinessCatalogGuards(state, history); !reflect.DeepEqual(unselected, original) {
				t.Fatal("existing-linked One Tap rewrote signup readiness")
			}
			state.features.oneTap.signup = true
		})
	}
}
