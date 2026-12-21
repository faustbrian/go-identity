package mfapostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// InitializeSSOOAuth2JIT establishes version-one known-empty factor authority
// only for the exact initial active user created by SSOOAuth2JITDomain.Apply
// in this original native OAuth2 callback Work. It consumes the kernel's
// same-Work receipt, not a supplied user, missing factor row or OIDC proof.
// Current provider, endpoint evidence, organization and enrollment policy
// remain with their native owners.
//
// Call after identity creation and before session creation. The existing
// initial-factor owner inserts once into its ordinary authority table, never
// upserting, resetting existing state, generating a credential or starting a
// transaction. Propagate every error to abort the original coordinator Work.
// Install all SSOOAuth2JITFactorMigrationSource steps and their documented
// shared provenance prefix before selecting a consumer of this helper.
func InitializeSSOOAuth2JIT(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	return initializeSSOJIT(ctx, w, owner, command, ssoJITFactorProfile{
		operationID: "identity.sso.oauth-callback", created: kernel.Work.SSOOAuth2JITUser,
		insertSQL: ssoOAuth2JITFactorInsertSQL,
	})
}

const ssoOAuth2JITFactorInsertSQL = `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,sso_oauth2_initialized_purpose) VALUES($1,$2,1,0,$3,$4)`
