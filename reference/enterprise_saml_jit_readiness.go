package reference

import "slices"

func enterpriseSAMLJITReadinessGuards(state *storeState, history migrationHistory, guards []migrationGuard) []migrationGuard {
	if state.features == nil || state.features.enterpriseSAML == nil || !state.features.enterpriseSAML.jitHistory ||
		(history.namespace != "identity_enterprise_oidc_jit_factors" && history.namespace != "identity_enterprise_oauth2_jit_factors") {
		return guards
	}
	for i := range guards {
		guards[i].constraints = slices.Clone(guards[i].constraints)
		for j, name := range guards[i].constraints {
			if name == "factor_authorities.factor_authorities_initialization_provenance_v1" || name == "factor_authorities.factor_authorities_initialization_provenance_v2" {
				// The published SAML source replaces the exclusive predecessor
				// CHECK with v3. Installed history/collision guards stay immutable;
				// live readiness requires the selected physical successor.
				guards[i].constraints[j] = "factor_authorities.factor_authorities_initialization_provenance_v3"
			}
		}
	}
	return guards
}
