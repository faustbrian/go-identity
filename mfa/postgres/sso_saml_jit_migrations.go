package mfapostgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SSOSAMLJITFactorMigrationSource appends separate SP-initiated SAML provenance
// to the existing initial-factor authority. Base must include the complete
// SSOOIDCJITFactorMigrationSource and SSOOAuth2JITFactorMigrationSource histories,
// retaining their installed version/checksum and online/offline choices.
//
// Version, ValidationVersion and IndexVersion follow all Base history in that
// order. Install every step before enabling InitializeSSOSAMLJIT. Expansion
// replaces only the exclusive provenance CHECK with four exclusive branches;
// legacy purpose checks and existing protocol foreign keys/indexes stay intact.
// No existing row is changed, and no backfill or destructive downgrade is supplied.
// Optional signup suffixes retain their documented ordering.
//
// Expansion adds a nullable column and NOT VALID constraints under a bounded
// metadata lock. Separate validation scans without that exclusive lock. The
// final unique index builds concurrently outside a transaction. The caller owns
// bounded migration execution and invalid-build recovery; never adopt a
// same-name index or rewrite installed history on retry.
type SSOSAMLJITFactorMigrationSource struct {
	Base                                     migrations.Source
	Version, ValidationVersion, IndexVersion migrations.Version
}

// Load returns copied forward-only history without I/O. Invalid ordering or
// cancellation returns no partial history. Missing shared provenance schema
// fails visibly during application; it is never inferred or installed secretly.
func (s SSOSAMLJITFactorMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidationVersion <= s.Version || s.IndexVersion <= s.ValidationVersion || s.IndexVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	history, err := (MagicLinkSignupMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	expansion, err := migrations.NewMigration(s.Version, "identity_mfa_sso_saml_jit_expand", migrations.TransactionModeDefault, ssoSAMLJITFactorExpansionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validation, err := migrations.NewMigration(s.ValidationVersion, "identity_mfa_sso_saml_jit_validate", migrations.TransactionModeDefault, ssoSAMLJITFactorValidationSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	index, err := migrations.NewMigration(s.IndexVersion, "identity_mfa_sso_saml_jit_unique", migrations.TransactionModeNone, ssoSAMLJITFactorIndexSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	history[len(history)-1] = expansion
	return append(history, validation, index), nil
}

// LoadOffline selects an explicit offline transactional index install. Base,
// expansion and validation are identical to Load; only the final index mode,
// SQL and checksum differ. Select this before installation, never over an
// applied concurrent step. Ordinary index creation blocks writers through the
// transaction's end; quiescent writers and a bounded context are caller-owned.
// Its five-second lock timeout bounds lock acquisition, not build duration.
func (s SSOSAMLJITFactorMigrationSource) LoadOffline(ctx context.Context) ([]migrations.Migration, error) {
	history, err := s.Load(ctx)
	if err != nil {
		return nil, err
	}
	last := len(history) - 1
	sql := "SET LOCAL lock_timeout = '5s';\n" + strings.Replace(ssoSAMLJITFactorIndexSQL, "CREATE UNIQUE INDEX CONCURRENTLY ", "CREATE UNIQUE INDEX ", 1)
	index, err := migrations.NewMigration(history[last].Version(), history[last].Name(), migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	history[last] = index
	return history, nil
}

const ssoSAMLJITFactorExpansionSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.factor_authorities
 ADD COLUMN sso_saml_initialized_purpose text COLLATE "C",
 DROP CONSTRAINT factor_authorities_initialization_provenance_v2,
 ADD CONSTRAINT factor_authorities_initialization_provenance_v3 CHECK (
  (initialized_purpose IS NOT NULL AND sso_oidc_initialized_purpose IS NULL
      AND sso_oauth2_initialized_purpose IS NULL AND sso_saml_initialized_purpose IS NULL)
  OR (initialized_purpose IS NULL AND sso_oidc_initialized_purpose IS NOT NULL
      AND sso_oidc_initialized_purpose='identity.sso.oidc-callback'
      AND sso_oauth2_initialized_purpose IS NULL AND sso_saml_initialized_purpose IS NULL)
  OR (initialized_purpose IS NULL AND sso_oidc_initialized_purpose IS NULL
      AND sso_oauth2_initialized_purpose IS NOT NULL AND sso_oauth2_initialized_purpose='identity.sso.oauth-callback'
      AND sso_saml_initialized_purpose IS NULL)
  OR (initialized_purpose IS NULL AND sso_oidc_initialized_purpose IS NULL
      AND sso_oauth2_initialized_purpose IS NULL AND sso_saml_initialized_purpose IS NOT NULL
      AND sso_saml_initialized_purpose='identity.sso.saml-acs')
 ) NOT VALID,
 ADD CONSTRAINT factor_authorities_sso_saml_command_fkey
 FOREIGN KEY(tenant_id,sso_saml_initialized_purpose,initialized_command_id)
 REFERENCES identity.commands(tenant_id,purpose,command_id) NOT VALID;
`

const ssoSAMLJITFactorValidationSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.factor_authorities VALIDATE CONSTRAINT factor_authorities_initialization_provenance_v3;
ALTER TABLE identity_mfa.factor_authorities VALIDATE CONSTRAINT factor_authorities_sso_saml_command_fkey;
`

const ssoSAMLJITFactorIndexSQL = `CREATE UNIQUE INDEX CONCURRENTLY factor_authorities_sso_saml_command_unique ON identity_mfa.factor_authorities(tenant_id,initialized_command_id) WHERE sso_saml_initialized_purpose IS NOT NULL;`
