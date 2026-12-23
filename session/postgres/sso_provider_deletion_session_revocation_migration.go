package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// SSOProviderDeletionSessionRevocationMigrationSource adds the provider-deletion
// purpose to the existing session_revocations journal without enabling a writer.
// PreviousConstraint may name the exact installed, validated purpose constraint
// (session_revocations_purpose_check, session_revocations_purpose_oidc_v1,
// session_revocations_purpose_sso_oidc_v1 or session_revocations_purpose_sso_saml_v1),
// or be empty to select the sole installed one at execution time. The empty
// selector keeps the history's SQL and checksums the same whichever logout
// expansions are co-selected or installed before or after it. Its name and
// complete predicate are retained, including an already installed
// administrative revocation purpose.
// Apply both phases before activating the provider-deletion revocation writer.
// Do not later apply a legacy expansion that replaces the retained predicate
// with a literal purpose allowlist. Keep this forward-only history on rollback.
type SSOProviderDeletionSessionRevocationMigrationSource struct {
	Schema                     string
	Version, ValidationVersion migrations.Version
	PreviousConstraint         string
}

var _ migrations.Source = SSOProviderDeletionSessionRevocationMigrationSource{}

// Load returns separate expansion and validation migrations without IO and is
// safe for concurrent callers. Versions are permanent 1..MaxInt64 allocations;
// ValidationVersion must be greater than Version. The Runner owns each phase's
// transaction. Both bound lock acquisition to five seconds: expansion takes a
// metadata lock without scanning rows; later validation permits normal writes.
// Invalid scope, allocation, predecessor, or nil context returns no history;
// context cancellation is preserved. No destructive down migration is supplied.
func (s SSOProviderDeletionSessionRevocationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	knownPredecessor := s.PreviousConstraint == "" ||
		s.PreviousConstraint == "session_revocations_purpose_check" ||
		s.PreviousConstraint == "session_revocations_purpose_oidc_v1" ||
		s.PreviousConstraint == ssoOIDCLogoutRevocationConstraint ||
		s.PreviousConstraint == ssoSAMLLogoutStartRevocationConstraint
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) || !knownPredecessor {
		return nil, identity.InvalidInputError{Field: "session_sso_provider_deletion_session_revocation_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	schema := pgx.Identifier{s.Schema}.Sanitize()
	expansionSQL := ssoProviderDeletionSessionRevocationExpansionSQL
	validationSQL := `SET LOCAL lock_timeout = '5s';
ALTER TABLE @schema@.session_revocations VALIDATE CONSTRAINT @previous@;`
	if s.PreviousConstraint == "" {
		expansionSQL = ssoProviderDeletionSessionRevocationSelectedExpansionSQL
		validationSQL = ssoProviderDeletionSessionRevocationSelectedValidationSQL
	}
	replacer := strings.NewReplacer("@schema@", schema, "@schema_name@", s.Schema, "@previous@", s.PreviousConstraint)
	expansion, err := migrations.NewMigration(s.Version, "identity_session_sso_provider_deletion_session_revocation_expand", migrations.TransactionModeDefault, replacer.Replace(expansionSQL), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	validation, err := migrations.NewMigration(s.ValidationVersion, "identity_session_sso_provider_deletion_session_revocation_validate", migrations.TransactionModeDefault, replacer.Replace(validationSQL), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{expansion, validation}, nil
}

// The metadata lock keeps the validated predecessor stable while its predicate
// is read and expanded. Retaining its name and predicate follows AdminRevoke
// and shared SSO expansions, preserving every previously admitted purpose.
const ssoProviderDeletionSessionRevocationExpansionSQL = `SET LOCAL lock_timeout = '5s';
LOCK TABLE @schema@.session_revocations IN ACCESS EXCLUSIVE MODE;
DO $identity_sso_provider_deletion_session_revocation$
DECLARE previous_predicate text;
BEGIN
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='purpose' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.session_revocations'::pg_catalog.regclass
 AND c.conname='@previous@' AND c.contype='c' AND c.convalidated
 AND c.conkey=ARRAY[a.attnum];
 IF previous_predicate IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session provider deletion revocation predecessor constraint mismatch';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE %I.session_revocations DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK ((%s) OR purpose=%L) NOT VALID','@schema_name@','@previous@','@previous@',previous_predicate,'identity.sso.provider-deletion.session-revoke');
END
$identity_sso_provider_deletion_session_revocation$;
`

// Count every known name before checking the chosen guard's shape, so an
// invalid or unvalidated second known guard cannot hide behind the filter.
const ssoProviderDeletionSessionRevocationSelectPredecessorSQL = `
 SELECT count(*), min(c.conname::text) INTO predecessor_count, previous_constraint
 FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.session_revocations'::pg_catalog.regclass
 AND c.conname IN ('session_revocations_purpose_check','session_revocations_purpose_oidc_v1','session_revocations_purpose_sso_oidc_v1','session_revocations_purpose_sso_saml_v1');
 IF predecessor_count<>1 THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session provider deletion revocation predecessor constraint missing or ambiguous';
 END IF;
`

const ssoProviderDeletionSessionRevocationSelectedExpansionSQL = `SET LOCAL lock_timeout = '5s';
LOCK TABLE @schema@.session_revocations IN ACCESS EXCLUSIVE MODE;
DO $identity_sso_provider_deletion_session_revocation$
DECLARE
 predecessor_count bigint;
 previous_constraint text;
 previous_predicate text;
BEGIN` + ssoProviderDeletionSessionRevocationSelectPredecessorSQL + `
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='purpose' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.session_revocations'::pg_catalog.regclass
 AND c.conname=previous_constraint AND c.contype='c' AND c.convalidated
 AND c.conkey=ARRAY[a.attnum];
 IF previous_predicate IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session provider deletion revocation predecessor constraint mismatch';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE %I.session_revocations DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK ((%s) OR purpose=%L) NOT VALID','@schema_name@',previous_constraint,previous_constraint,previous_predicate,'identity.sso.provider-deletion.session-revoke');
END
$identity_sso_provider_deletion_session_revocation$;
`

// SHARE UPDATE EXCLUSIVE keeps the selected guard stable between selection and
// validation without blocking normal writes during the scan. The quoted literal
// avoids mistaking a longer purpose for this expansion.
const ssoProviderDeletionSessionRevocationSelectedValidationSQL = `SET LOCAL lock_timeout = '5s';
LOCK TABLE @schema@.session_revocations IN SHARE UPDATE EXCLUSIVE MODE;
DO $identity_sso_provider_deletion_session_revocation_validate$
DECLARE
 predecessor_count bigint;
 previous_constraint text;
 previous_predicate text;
BEGIN` + ssoProviderDeletionSessionRevocationSelectPredecessorSQL + `
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='purpose' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.session_revocations'::pg_catalog.regclass
 AND c.conname=previous_constraint AND c.contype='c'
 AND c.conkey=ARRAY[a.attnum];
 IF previous_predicate IS NULL OR pg_catalog.strpos(previous_predicate,pg_catalog.quote_literal('identity.sso.provider-deletion.session-revoke'))=0 THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session provider deletion revocation validation constraint mismatch';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE %I.session_revocations VALIDATE CONSTRAINT %I','@schema_name@',previous_constraint);
END
$identity_sso_provider_deletion_session_revocation_validate$;
`
