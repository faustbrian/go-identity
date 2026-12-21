package mfapostgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// SSOOAuth2JITFactorMigrationSource appends separate native OAuth2 provenance
// to the existing initial-factor authority. Base must already include every
// step from SSOOIDCJITFactorMigrationSource: that is shared provenance schema,
// not permission to enable OIDC login. Preserve its selected version/checksum
// history, including its original online/offline index choice.
//
// Version, ValidationVersion and IndexVersion follow all Base history in that
// order in the same migration namespace. Install all steps before enabling an
// OAuth2 JIT consumer. Expansion atomically replaces the exclusive legacy/OIDC
// branch CHECK with three equally exclusive legacy/OIDC/OAuth2 branches; it
// does not weaken the retained legacy purpose CHECK, OIDC foreign key or index.
// Existing rows and installed migration bytes are unchanged. Optional signup
// suffixes retain their own documented ordering and can coexist with these
// separate SSO columns. No backfill or destructive downgrade is supplied.
//
// Expansion adds a nullable column and NOT VALID constraints under a bounded
// metadata lock. Separate validation scans without holding that exclusive lock.
// The final partial unique index builds concurrently outside a transaction;
// the caller owns its bounded migration runner and recovery of invalid builds.
// Never adopt a same-name index or rewrite an applied migration on retry.
type SSOOAuth2JITFactorMigrationSource struct {
	Base                                     migrations.Source
	Version, ValidationVersion, IndexVersion migrations.Version
}

// Load returns copied forward-only history without I/O. Invalid ordering or
// cancellation returns no partial history. Missing shared provenance schema
// fails visibly during application; it is never inferred or installed secretly.
func (s SSOOAuth2JITFactorMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidationVersion <= s.Version || s.IndexVersion <= s.ValidationVersion || s.IndexVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	history, err := (MagicLinkSignupMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	expansion, err := migrations.NewMigration(s.Version, "identity_mfa_sso_oauth2_jit_expand", migrations.TransactionModeDefault, ssoOAuth2JITFactorExpansionSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validation, err := migrations.NewMigration(s.ValidationVersion, "identity_mfa_sso_oauth2_jit_validate", migrations.TransactionModeDefault, ssoOAuth2JITFactorValidationSQL, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	index, err := migrations.NewMigration(s.IndexVersion, "identity_mfa_sso_oauth2_jit_unique", migrations.TransactionModeNone, ssoOAuth2JITFactorIndexSQL, "")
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
func (s SSOOAuth2JITFactorMigrationSource) LoadOffline(ctx context.Context) ([]migrations.Migration, error) {
	history, err := s.Load(ctx)
	if err != nil {
		return nil, err
	}
	last := len(history) - 1
	sql := "SET LOCAL lock_timeout = '5s';\n" + strings.Replace(ssoOAuth2JITFactorIndexSQL, "CREATE UNIQUE INDEX CONCURRENTLY ", "CREATE UNIQUE INDEX ", 1)
	index, err := migrations.NewMigration(history[last].Version(), history[last].Name(), migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	history[last] = index
	return history, nil
}

const ssoOAuth2JITFactorExpansionSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.factor_authorities
 ADD COLUMN sso_oauth2_initialized_purpose text COLLATE "C",
 DROP CONSTRAINT factor_authorities_initialization_provenance_v1,
 ADD CONSTRAINT factor_authorities_initialization_provenance_v2 CHECK (
  (initialized_purpose IS NOT NULL AND sso_oidc_initialized_purpose IS NULL AND sso_oauth2_initialized_purpose IS NULL)
  OR (initialized_purpose IS NULL AND sso_oidc_initialized_purpose IS NOT NULL
      AND sso_oidc_initialized_purpose='identity.sso.oidc-callback' AND sso_oauth2_initialized_purpose IS NULL)
  OR (initialized_purpose IS NULL AND sso_oidc_initialized_purpose IS NULL
      AND sso_oauth2_initialized_purpose IS NOT NULL AND sso_oauth2_initialized_purpose='identity.sso.oauth-callback')
 ) NOT VALID,
 ADD CONSTRAINT factor_authorities_sso_oauth2_command_fkey
 FOREIGN KEY(tenant_id,sso_oauth2_initialized_purpose,initialized_command_id)
 REFERENCES identity.commands(tenant_id,purpose,command_id) NOT VALID;
`

const ssoOAuth2JITFactorValidationSQL = `SET LOCAL lock_timeout = '5s';
ALTER TABLE identity_mfa.factor_authorities VALIDATE CONSTRAINT factor_authorities_initialization_provenance_v2;
ALTER TABLE identity_mfa.factor_authorities VALIDATE CONSTRAINT factor_authorities_sso_oauth2_command_fkey;
`

const ssoOAuth2JITFactorIndexSQL = `CREATE UNIQUE INDEX CONCURRENTLY factor_authorities_sso_oauth2_command_unique ON identity_mfa.factor_authorities(tenant_id,initialized_command_id) WHERE sso_oauth2_initialized_purpose IS NOT NULL;`
