package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// PasswordMFAMigrationSource adds closed password/TOTP schemas11/12 after
// MFAMigrationSource in the same owned history. Upgrade readers before selecting
// these records. Existing SQL, rows and original issuance evidence are retained;
// this migration neither authenticates a password nor completes a factor.
//
// An empty PreviousConstraint or session_record_binding_v6 returns one step at
// Version that replaces the v6 pair with session_record_binding_v7 and
// session_credential_continuation_v4.
//
// When passkey MFA or trusted-device records already replaced that pair, name
// the installed record check instead: session_record_binding_passkey_mfa_v1 or
// session_record_binding_trusted_device_v1. Allocate Version, Version+1 and
// Version+2. The first step adds session_record_binding_password_mfa_v1 and
// session_credential_continuation_password_mfa_v1 NOT VALID beside the
// retained predecessor pair, keeping its actual validated predicates. The
// second validates them without blocking ordinary reads or writes; the third
// briefly locks and drops the predecessor pair. Lock acquisition is bounded to
// two seconds. Password MFA records are admitted only after all three steps.
//
// Only SecurityKeyMFARecordMigrationSource and PhoneOTPMFARecordMigrationSource
// can follow the password_mfa_v1 pair; trusted-device records, passkey MFA,
// recovery codes and the OTP factor cannot be installed after it, so install
// trusted-device records before password MFA when a history needs them. When a
// history needs both, install security-key MFA after password MFA: this source
// does not accept the security-key record check, so the reverse order is
// unsupported. Install phone OTP last, after security-key MFA, because the
// security-key source does not accept the phone_otp_mfa_v1 check.
type PasswordMFAMigrationSource struct {
	Schema             string
	Version            migrations.Version
	PreviousConstraint string
}

// Load returns a forward-only transactional constraint extension without IO.
// The existing runner owns locking, populated-state validation and commitment.
// Unknown, missing or unvalidated predecessor checks fail closed.
func (s PasswordMFAMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	previousContinuation, replaced := map[string]string{
		"session_record_binding_passkey_mfa_v1":    "session_credential_continuation_passkey_mfa_v1",
		"session_record_binding_trusted_device_v1": "session_credential_continuation_trusted_device_v1",
	}[s.PreviousConstraint]
	if replaced {
		return s.loadAfterReplacedRecord(ctx, previousContinuation)
	}
	if s.PreviousConstraint != "" && s.PreviousConstraint != "session_record_binding_v6" {
		return nil, identity.InvalidInputError{Field: "session_password_mfa_migration"}
	}
	prior, err := (MFAMigrationSource{Schema: s.Schema, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	_, tail, ok := strings.Cut(prior[0].UpSQL(), "ADD CONSTRAINT session_record_binding_v6 CHECK(")
	if !ok {
		return nil, identity.UnavailableError{}
	}
	legacy, _, ok := strings.Cut(tail, ";\n")
	if !ok {
		return nil, identity.UnavailableError{}
	}
	legacy, ok = strings.CutSuffix(legacy, ")")
	if !ok {
		return nil, identity.UnavailableError{}
	}
	branch, err := passwordMFARecordBranch()
	if err != nil {
		return nil, err
	}
	// The complete old CHECK expression remains one branch, including IS TRUE.
	sql := "ALTER TABLE @schema@.sessions DROP CONSTRAINT session_record_binding_v6;\nALTER TABLE @schema@.sessions ADD CONSTRAINT session_record_binding_v7 CHECK((" + legacy + " OR ((" + branch + "))) IS TRUE);\n"
	sql += "ALTER TABLE @schema@.sessions DROP CONSTRAINT session_credential_continuation_v3;\n" + strings.NewReplacer("session_credential_continuation_v1", "session_credential_continuation_v4", "IN ('1','2','3','4')", "IN ('1','2','3','4','7','8','9','10','11','12')").Replace(continuationSchemaSQL)
	m, err := migrations.NewMigration(s.Version, "identity_session_password_mfa", migrations.TransactionModeDefault, strings.ReplaceAll(sql, "@schema@", pgx.Identifier{s.Schema}.Sanitize()), "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m}, nil
}

// loadAfterReplacedRecord extends a record check that passkey MFA or
// trusted-device records already installed. It reads the actual validated
// predecessor expressions, including their NULL semantics, instead of
// rebuilding the v6 history those sources replaced.
func (s PasswordMFAMigrationSource) loadAfterReplacedRecord(ctx context.Context, previousContinuation string) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 {
		return nil, identity.InvalidInputError{Field: "session_password_mfa_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	branch, err := passwordMFARecordBranch()
	if err != nil {
		return nil, err
	}
	// The record must not also carry trusted-device evidence.
	branch += " AND NOT record ? 'TrustedDevice'"
	replacer := strings.NewReplacer("@schema@", pgx.Identifier{s.Schema}.Sanitize(), "@schema_name@", s.Schema, "@previous@", s.PreviousConstraint, "@previous_continuation@", previousContinuation, "@branch@", strings.ReplaceAll(branch, "'", "''"))
	validationSQL := "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\nLOCK TABLE @schema@.sessions IN SHARE UPDATE EXCLUSIVE MODE;\n" + strings.ReplaceAll(passwordMFAOwnershipSQL, "@require_validated@", "false") + `
ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT session_record_binding_password_mfa_v1;
ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT session_credential_continuation_password_mfa_v1;`
	cutoverSQL := "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\nLOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;\n" + strings.ReplaceAll(passwordMFAOwnershipSQL, "@require_validated@", "true") + `
ALTER TABLE @schema@.sessions DROP CONSTRAINT @previous@;
ALTER TABLE @schema@.sessions DROP CONSTRAINT @previous_continuation@;`
	var history []migrations.Migration
	for i, stage := range []struct{ name, sql string }{
		{"identity_session_password_mfa_expand", passwordMFAExpandSQL},
		{"identity_session_password_mfa_validate", validationSQL},
		{"identity_session_password_mfa_cutover", cutoverSQL},
	} {
		step, err := migrations.NewMigration(s.Version+migrations.Version(i), stage.name, migrations.TransactionModeDefault, replacer.Replace(stage.sql), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history = append(history, step)
	}
	return history, nil
}

// passwordMFARecordBranch is the closed password/TOTP schema11/12 record
// branch shared by every predecessor history.
func passwordMFARecordBranch() (string, error) {
	base := strings.NewReplacer("'1' AND NOT record ? 'CSRF'", "'11' AND NOT record ? 'CSRF'", "'2' AND jsonb_typeof(record->'CSRF')", "'12' AND jsonb_typeof(record->'CSRF')").Replace(csrfSchemaSQL)
	_, base, ok := strings.Cut(base, "CHECK((\n")
	if !ok {
		return "", identity.UnavailableError{}
	}
	base, ok = strings.CutSuffix(base, ") IS TRUE);\n")
	if !ok {
		return "", identity.UnavailableError{}
	}
	factor := strings.NewReplacer("record->'MagicLink'->>'CommandID'", "record->'Authentication'->'Proof'->>'ID'", "record->'MagicLink'->>'AuthenticatedAt'", "record->'Authentication'->'Proof'->>'IssuedAt'", "record->'MagicLink'->>'ValidUntil'", "record->'Authentication'->'Proof'->>'ExpiresAt'").Replace(mfaRecordSQL)
	return base + " AND " + passwordMFAPrimarySQL + " AND " + factor, nil
}

// Only bounded schema/history names and the owned constant branch enter DDL.
// Read the actual validated predecessor checks, including NULL semantics,
// instead of reconstructing optional application migration history.
// #nosec G101 -- migration or guard SQL, not a credential.
const passwordMFAExpandSQL = `SET LOCAL lock_timeout = '2s';
SET LOCAL search_path = pg_catalog;
LOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;
DO $identity_password_mfa$
DECLARE previous_predicate text; previous_continuation text; replacement_predicate text; replacement_continuation text;
BEGIN
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass
 AND c.conname='@previous@' AND c.contype='c' AND c.convalidated
 AND a.attnum=ANY(c.conkey);
 IF previous_predicate IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session password MFA predecessor mismatch';
 END IF;
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_continuation
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass
 AND c.conname='@previous_continuation@' AND c.contype='c' AND c.convalidated
 AND a.attnum=ANY(c.conkey);
 IF previous_continuation IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session password MFA continuation predecessor mismatch';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE %I.sessions ADD CONSTRAINT session_record_binding_password_mfa_v1 CHECK (((%s) OR (@branch@)) IS TRUE) NOT VALID','@schema_name@',previous_predicate);
 EXECUTE pg_catalog.format('ALTER TABLE %I.sessions ADD CONSTRAINT session_credential_continuation_password_mfa_v1 CHECK (((%s) OR (record->>''Schema'' IN (''11'',''12'') AND NOT record ? ''Continuation'' AND record->''Authentication''->''Proof''->>''Method''=''password'')) IS TRUE) NOT VALID','@schema_name@',previous_continuation);
 SELECT pg_catalog.pg_get_expr(conbin,conrelid) INTO replacement_predicate FROM pg_catalog.pg_constraint
 WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='session_record_binding_password_mfa_v1';
 SELECT pg_catalog.pg_get_expr(conbin,conrelid) INTO replacement_continuation FROM pg_catalog.pg_constraint
 WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='session_credential_continuation_password_mfa_v1';
 EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT session_record_binding_password_mfa_v1 ON %I.sessions IS %L','@schema_name@','identity.password-mfa.record.v1:@previous@:' || md5(previous_predicate || chr(10) || replacement_predicate));
 EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT session_credential_continuation_password_mfa_v1 ON %I.sessions IS %L','@schema_name@','identity.password-mfa.continuation.v1:@previous_continuation@:' || md5(previous_continuation || chr(10) || replacement_continuation));
END
$identity_password_mfa$;
`

// Comments bind the two materialized replacement predicates to the exact
// predecessor pair captured during expansion. Validation and cutover verify
// those bindings under their table lock and a fixed search_path so deparsing is
// stable across stages; replacing a check loses ownership.
// #nosec G101 -- migration or guard SQL, not a credential.
const passwordMFAOwnershipSQL = `DO $identity_password_mfa_ownership$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint prior
  JOIN pg_catalog.pg_constraint replacement ON replacement.conrelid=prior.conrelid
  JOIN pg_catalog.pg_attribute a ON a.attrelid=prior.conrelid AND a.attname='record' AND NOT a.attisdropped
  WHERE prior.conrelid='@schema@.sessions'::pg_catalog.regclass
  AND prior.conname='@previous@' AND prior.contype='c' AND prior.convalidated AND a.attnum=ANY(prior.conkey)
  AND replacement.conname='session_record_binding_password_mfa_v1' AND replacement.contype='c'
  AND a.attnum=ANY(replacement.conkey) AND (NOT @require_validated@ OR replacement.convalidated)
  AND pg_catalog.obj_description(replacement.oid,'pg_constraint')='identity.password-mfa.record.v1:@previous@:' || md5(pg_catalog.pg_get_expr(prior.conbin,prior.conrelid) || chr(10) || pg_catalog.pg_get_expr(replacement.conbin,replacement.conrelid))
 ) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session password MFA record replacement mismatch';
 END IF;
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint prior
  JOIN pg_catalog.pg_constraint replacement ON replacement.conrelid=prior.conrelid
  JOIN pg_catalog.pg_attribute a ON a.attrelid=prior.conrelid AND a.attname='record' AND NOT a.attisdropped
  WHERE prior.conrelid='@schema@.sessions'::pg_catalog.regclass
  AND prior.conname='@previous_continuation@' AND prior.contype='c' AND prior.convalidated AND a.attnum=ANY(prior.conkey)
  AND replacement.conname='session_credential_continuation_password_mfa_v1' AND replacement.contype='c'
  AND a.attnum=ANY(replacement.conkey) AND (NOT @require_validated@ OR replacement.convalidated)
  AND pg_catalog.obj_description(replacement.oid,'pg_constraint')='identity.password-mfa.continuation.v1:@previous_continuation@:' || md5(pg_catalog.pg_get_expr(prior.conbin,prior.conrelid) || chr(10) || pg_catalog.pg_get_expr(replacement.conbin,replacement.conrelid))
 ) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session password MFA continuation replacement mismatch';
 END IF;
END
$identity_password_mfa_ownership$;
`

// #nosec G101 -- migration or guard SQL, not a credential.
const passwordMFAPrimarySQL = `NOT record ? 'MagicLink' AND NOT record ? 'OTP' AND NOT record ? 'Continuation'
 AND record->'Authentication'->>'Kind'='1'
 AND record->'Authentication'->'Proof'->>'Method'='password'
 AND record->'Authentication'->'Proof'->>'Assurance'='1'
 AND record->'Authentication'->'Proof'->>'Purpose'='identity.password.mfa-primary'
 AND record->'Authentication'->'Proof'->>'Tenant'=tenant_id
 AND record->'Authentication'->'Proof'->>'Subject'=user_id
 AND record->'Authentication'->'Proof'->>'Audience'=record->>'Audience'
 AND jsonb_typeof(record->'Authentication'->'CredentialID')='string'
 AND length(record->'Authentication'->>'CredentialID') BETWEEN 1 AND 128
 AND jsonb_typeof(record->'Authentication'->'CredentialVersion')='number'
 AND (record->'Authentication'->>'CredentialVersion')::numeric BETWEEN 1 AND 18446744073709551615
 AND trunc((record->'Authentication'->>'CredentialVersion')::numeric)=(record->'Authentication'->>'CredentialVersion')::numeric
 AND jsonb_typeof(record->'Authentication'->'ProofVersion')='number'
 AND (record->'Authentication'->>'ProofVersion')::numeric BETWEEN 1 AND 18446744073709551615
 AND trunc((record->'Authentication'->>'ProofVersion')::numeric)=(record->'Authentication'->>'ProofVersion')::numeric`
