package reference

import "slices"

func enterpriseOAuth2JITReadinessGuards(state *storeState, history migrationHistory, guards []migrationGuard) []migrationGuard {
	if state.features == nil || state.features.enterpriseOAuth2 == nil || !state.features.enterpriseOAuth2.jitHistory ||
		history.namespace != "identity_enterprise_oidc_jit_factors" {
		return guards
	}
	for i := range guards {
		if guards[i].schema != "identity_mfa" {
			continue
		}
		guards[i].constraints = slices.Clone(guards[i].constraints)
		for j, name := range guards[i].constraints {
			if name == "factor_authorities.factor_authorities_initialization_provenance_v1" {
				// Native SSOOAuth2JITFactorMigrationSource replaces v1 with
				// the exclusive legacy/OIDC/OAuth2 v2 CHECK. Live readiness needs
				// that successor; installed collision/history guards stay fixed.
				guards[i].constraints[j] = "factor_authorities.factor_authorities_initialization_provenance_v2"
			}
		}
	}
	return guards
}
