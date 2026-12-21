package mfapostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// InitializeSSOSAMLJIT establishes version-one known-empty factor authority
// only for the exact initial active user created by SSOSAMLJITDomain.Apply
// in this original registered SP-initiated SAML callback Work. It consumes
// the Kernel's same-Work receipt, not a supplied user, missing row, OIDC or
// OAuth2 proof. It grants no IdP-initiated provisioning authority.
//
// Call after identity creation and before session creation. The existing
// factor owner inserts once without upserting, resetting existing state,
// generating a credential or starting a transaction. Propagate every error
// to abort the original coordinator Work. Install every step of
// SSOSAMLJITFactorMigrationSource and its documented provenance prefix before
// selecting a consumer. Native assertion, provider and policy checks remain
// with their existing owners.
func InitializeSSOSAMLJIT(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	return initializeSSOJIT(ctx, w, owner, command, ssoJITFactorProfile{
		operationID: "identity.sso.saml-acs", created: kernel.Work.SSOSAMLJITUser,
		insertSQL: ssoSAMLJITFactorInsertSQL,
	})
}

const ssoSAMLJITFactorInsertSQL = `INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,sso_saml_initialized_purpose) VALUES($1,$2,1,0,$3,$4)`
