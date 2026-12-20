package reference

import "slices"

func oneTapSignupReadinessGuards(state *storeState, guards []migrationGuard) []migrationGuard {
	if state.features == nil || state.features.oneTap == nil || !state.features.oneTap.signup {
		return guards
	}
	// OneTapSignupMigrationSource replaces these exact CHECK names after every
	// narrower signup suffix. Readiness requires the installed successor;
	// migration discovery must retain its immutable historical collision guards.
	guards = slices.Clone(guards)
	for i := range guards {
		if guards[i].schema != "identity_mfa" {
			continue
		}
		guards[i].constraints = slices.Clone(guards[i].constraints)
		for j, name := range guards[i].constraints {
			switch name {
			case "factor_authorities.factor_authorities_initialized_purpose_check",
				"factor_authorities.factor_authorities_initialized_purpose_v2",
				"factor_authorities.factor_authorities_initialized_purpose_v3",
				"factor_authorities.factor_authorities_initialized_purpose_v4",
				"factor_authorities.factor_authorities_initialized_purpose_oauth_v1":
				guards[i].constraints[j] = "factor_authorities.factor_authorities_initialized_purpose_onetap_v1"
			}
		}
	}
	return guards
}
