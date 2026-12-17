package postgres

import (
	"context"
	"math"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// TrustedDeviceRecordMigrationSource adds structural trusted-device record
// profiles 21/22 to an explicitly selected installed MFA constraint pair.
// PreviousConstraint selects v6-v9 or the passkey_mfa_v1 record extension.
// Allocate Version, Version+1 and Version+2 after the installed history and
// upgrade readers first. The first transaction adds NOT VALID replacements
// while retaining both old checks. The second validates without blocking
// ordinary reads or writes; the third briefly locks and drops the old checks.
// Only completion of all three stages admits the new profiles.
// Original rows and predicates remain intact; no authentication, issuance,
// device authority or freshness is conferred. The existing migration runner
// owns each transaction. Lock acquisition is bounded to two seconds; no
// validation scan runs while holding an ACCESS EXCLUSIVE lock. Reverting code
// retains this forward-only schema; no destructive down migration is supplied.
//
// PreviousConstraint may also be session_record_binding_clock_lead_v1 when
// MFAClockLeadMigrationSource already replaced the record CHECK. Then
// PreviousContinuation must name the installed continuation CHECK (v3-v6 or
// passkey_mfa_v1). The replacement keeps that CHECK's clock-lead clauses,
// coexists as session_record_binding_clock_lead_next until validation, and
// cutover renames it back to session_record_binding_clock_lead_v1.
type TrustedDeviceRecordMigrationSource struct {
	Schema               string
	Version              migrations.Version
	PreviousConstraint   string
	PreviousContinuation string
}

// Load returns three forward-only migrations without IO. Unknown, missing or
// unvalidated predecessor pairs fail closed. Cancellation is preserved.
func (s TrustedDeviceRecordMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	previousContinuation, knownPrior := map[string]string{
		"session_record_binding_v6":             "session_credential_continuation_v3",
		"session_record_binding_v7":             "session_credential_continuation_v4",
		"session_record_binding_v8":             "session_credential_continuation_v5",
		"session_record_binding_v9":             "session_credential_continuation_v6",
		"session_record_binding_passkey_mfa_v1": "session_credential_continuation_passkey_mfa_v1",
	}[s.PreviousConstraint]
	lead := s.PreviousConstraint == mfaClockLeadConstraint
	if lead {
		knownPrior = slices.Contains([]string{"session_credential_continuation_v3", "session_credential_continuation_v4", "session_credential_continuation_v5", "session_credential_continuation_v6", "session_credential_continuation_passkey_mfa_v1"}, s.PreviousContinuation)
		previousContinuation = s.PreviousContinuation
	} else if s.PreviousContinuation != "" {
		knownPrior = false
	}
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 || !knownPrior {
		return nil, identity.InvalidInputError{Field: "session_trusted_device_record_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	base := strings.NewReplacer("'1' AND NOT record ? 'CSRF'", "'21' AND NOT record ? 'CSRF'", "'2' AND jsonb_typeof(record->'CSRF')", "'22' AND jsonb_typeof(record->'CSRF')").Replace(csrfSchemaSQL)
	_, base, ok := strings.Cut(base, "CHECK((\n")
	if !ok {
		return nil, identity.UnavailableError{}
	}
	base, ok = strings.CutSuffix(base, ") IS TRUE);\n")
	if !ok {
		return nil, identity.UnavailableError{}
	}
	primary := strings.ReplaceAll(passwordMFAPrimarySQL, "record->'Authentication'->>'Kind'='1'", "record->'Authentication'->>'Kind'='5'")
	branch := base + " AND " + primary + " AND " + trustedDeviceRecordSQL + trustedDeviceCSRFRecordSQL
	for _, field := range []string{"CommandID", "PrimaryCommandID", "ContinuationID", "DeviceID", "DeviceOriginCommandID", "FactorID"} {
		branch += " AND jsonb_typeof(record->'TrustedDevice'->'" + field + "')='string'"
		branch += " AND record->'TrustedDevice'->>'" + field + "' ~ '^[A-Za-z0-9_-]{21}[AQgw]$'"
		branch += " AND record->'TrustedDevice'->>'" + field + "'<>'AAAAAAAAAAAAAAAAAAAAAA'"
	}
	commands := []string{"CommandID", "PrimaryCommandID", "ContinuationID", "DeviceOriginCommandID"}
	for i, command := range commands {
		for _, earlier := range commands[:i] {
			branch += " AND record->'TrustedDevice'->>'" + command + "'<>record->'TrustedDevice'->>'" + earlier + "'"
		}
	}
	for _, field := range []string{"ContinuationVersion", "DeviceVersion", "EnrollmentVersion", "FactorAuthorityVersion"} {
		branch += " AND jsonb_typeof(record->'TrustedDevice'->'" + field + "')='number'"
		branch += " AND (record->'TrustedDevice'->>'" + field + "')::numeric BETWEEN 1 AND 18446744073709551615"
		branch += " AND trunc((record->'TrustedDevice'->>'" + field + "')::numeric)=(record->'TrustedDevice'->>'" + field + "')::numeric"
	}
	branch += trustedDeviceRecordTimeSQL()
	replacer := strings.NewReplacer("@schema@", pgx.Identifier{s.Schema}.Sanitize(), "@schema_name@", s.Schema, "@previous@", s.PreviousConstraint, "@previous_continuation@", previousContinuation, "@branch@", strings.ReplaceAll(branch, "'", "''"))
	validationSQL := "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\nLOCK TABLE @schema@.sessions IN SHARE UPDATE EXCLUSIVE MODE;\n" + strings.ReplaceAll(trustedDeviceRecordOwnershipSQL, "@require_validated@", "false") + `
ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT session_record_binding_trusted_device_v1;
ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT session_credential_continuation_trusted_device_v1;`
	cutoverSQL := "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\nLOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;\n" + strings.ReplaceAll(trustedDeviceRecordOwnershipSQL, "@require_validated@", "true") + `
ALTER TABLE @schema@.sessions DROP CONSTRAINT @previous@;
ALTER TABLE @schema@.sessions DROP CONSTRAINT @previous_continuation@;`
	expandSQL := trustedDeviceRecordExpandSQL
	if lead {
		// Coexist under a temporary name, then take the clock-lead name back so
		// later sources and readiness keep finding the lead-relaxed CHECK.
		next := strings.NewReplacer("session_record_binding_trusted_device_v1", mfaClockLeadSuccessorConstraint)
		expandSQL, validationSQL, cutoverSQL = next.Replace(expandSQL), next.Replace(validationSQL), next.Replace(cutoverSQL)+"\nALTER TABLE @schema@.sessions RENAME CONSTRAINT "+mfaClockLeadSuccessorConstraint+" TO "+mfaClockLeadConstraint+";\n"
	}
	var history []migrations.Migration
	for i, stage := range []struct{ name, sql string }{
		{"identity_session_trusted_device_record_expand", expandSQL},
		{"identity_session_trusted_device_record_validate", validationSQL},
		{"identity_session_trusted_device_record_cutover", cutoverSQL},
	} {
		step, err := migrations.NewMigration(s.Version+migrations.Version(i), stage.name, migrations.TransactionModeDefault, replacer.Replace(stage.sql), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history = append(history, step)
	}
	return history, nil
}

// These fields mirror TrustedDeviceAuthenticationSpec and its session binding,
// not the shorter-lived authority that originally authorized the device check.
const trustedDeviceRecordSQL = `NOT record ? 'MFA'
 AND record->'Schema' IN ('21'::jsonb,'22'::jsonb)
 AND record ?& ARRAY['Schema','SessionID','FamilyID','TenantID','UserID','Audience','Version','FamilyVersion','Remember','Authority','Lookup','Authentication','IssuedAt','LastActivityAt','TrustedDevice']
 AND record - ARRAY['Schema','SessionID','FamilyID','TenantID','UserID','Audience','Version','FamilyVersion','Remember','Authority','Lookup','Authentication','IssuedAt','LastActivityAt','TrustedDevice','CSRF']='{}'::jsonb
 AND jsonb_typeof(record->'Version')='number' AND jsonb_typeof(record->'FamilyVersion')='number'
 AND jsonb_typeof(record->'TrustedDevice')='object'
 AND record->'TrustedDevice' ?& ARRAY['TenantID','UserID','CommandID','PrimaryCommandID','ContinuationID','ContinuationScopeDigest','ContinuationVersion','DeviceID','DeviceOriginCommandID','DeviceVersion','FactorID','EnrollmentVersion','FactorAuthorityVersion','Remember','CheckedAt','ValidUntil']
 AND (record->'TrustedDevice') - ARRAY['TenantID','UserID','CommandID','PrimaryCommandID','ContinuationID','ContinuationScopeDigest','ContinuationVersion','DeviceID','DeviceOriginCommandID','DeviceVersion','FactorID','EnrollmentVersion','FactorAuthorityVersion','Remember','CheckedAt','ValidUntil']='{}'::jsonb
 AND jsonb_typeof(record->'TrustedDevice'->'TenantID')='string'
 AND jsonb_typeof(record->'TrustedDevice'->'UserID')='string'
 AND record->'TrustedDevice'->>'TenantID'=tenant_id
 AND record->'TrustedDevice'->>'UserID'=user_id
 AND record->'TrustedDevice'->>'PrimaryCommandID'=record->'Authentication'->'Proof'->>'ID'
 AND record->'Authentication'->'Kind'='5'::jsonb
 AND record->'Authentication'->'Proof'->'Assurance'='1'::jsonb
 AND record->'Authentication'->>'AnonymousAt'='0001-01-01T00:00:00Z'
 AND jsonb_typeof(record->'TrustedDevice'->'ContinuationScopeDigest')='array'
 AND jsonb_array_length(record->'TrustedDevice'->'ContinuationScopeDigest')=32
 AND NOT (record->'TrustedDevice'->'ContinuationScopeDigest' @? '$[*] ? (@.type() != "number" || @ < 0 || @ > 255 || @.floor() != @)')
 AND record->'TrustedDevice'->'ContinuationScopeDigest'<>'[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]'::jsonb
 AND jsonb_typeof(record->'TrustedDevice'->'Remember')='object'
 AND record->'TrustedDevice'->'Remember' ?& ARRAY['Choice','AbsoluteTTL','IdleTTL','RefreshAfter','FreshFor']
 AND (record->'TrustedDevice'->'Remember') - ARRAY['Choice','AbsoluteTTL','IdleTTL','RefreshAfter','FreshFor']='{}'::jsonb
 AND record->'TrustedDevice'->'Remember'=record->'Remember'
 AND record->'Authority'->'Factor'->'Present'='true'::jsonb
 AND jsonb_typeof(record->'Authority'->'Factor'->'Binding'->'ScopeKey')='string'
 AND length(record->'Authority'->'Factor'->'Binding'->>'ScopeKey') BETWEEN 1 AND 256
 AND (record->'Authority'->'Factor'->'Binding'->>'ScopeKey') COLLATE "C" ~ '^[!-~]+$'
 AND record->'Authority'->'Factor'->'Binding'->'Version'=record->'TrustedDevice'->'FactorAuthorityVersion'
 AND record->'Authority'->'Organization'->'Present'='false'::jsonb
 AND record->'Authority'->'Passkey'->'Present'='false'::jsonb`

func trustedDeviceRecordTimeSQL() string {
	// The codec writes UTC RFC3339 timestamps. Validate their date/time with
	// PostgreSQL but order the original zero-padded digits: timestamptz casts
	// round to microseconds and can collapse a valid exclusive boundary.
	times := []string{
		"record->'Authentication'->'Proof'->>'IssuedAt'",
		"record->'TrustedDevice'->>'CheckedAt'",
		"record->>'IssuedAt'",
		"record->'TrustedDevice'->>'ValidUntil'",
		"record->'Authentication'->'Proof'->>'ExpiresAt'",
	}
	const utcWire = "'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,9})?Z$'"
	var sql strings.Builder
	order := make([]string, len(times))
	for i, field := range times {
		sql.WriteString(" AND (" + field + ") COLLATE \"C\" ~ " + utcWire)
		sql.WriteString(" AND isfinite((" + field + ")::timestamptz)")
		order[i] = "(left(" + field + ",19) || '.' || rpad(rtrim(substr(" + field + ",21),'Z'),9,'0')) COLLATE \"C\""
	}
	for i, operator := range []string{"<=", "<=", "<", "<="} {
		sql.WriteString(" AND " + order[i] + operator + order[i+1])
	}
	return sql.String()
}

const trustedDeviceCSRFRecordSQL = `
 AND (record->'Schema'='21'::jsonb OR (
 record->'CSRF' ?& ARRAY['Binding','KeyVersion','Digest']
 AND (record->'CSRF') - ARRAY['Binding','KeyVersion','Digest']='{}'::jsonb
 AND record->'CSRF'->'Binding' ?& ARRAY['TenantID','SessionID','SessionVersion']
 AND (record->'CSRF'->'Binding') - ARRAY['TenantID','SessionID','SessionVersion']='{}'::jsonb
 AND jsonb_typeof(record->'CSRF'->'Binding'->'TenantID')='string'
 AND jsonb_typeof(record->'CSRF'->'Binding'->'SessionID')='string'
 AND jsonb_typeof(record->'CSRF'->'Binding'->'SessionVersion')='number'
 AND NOT (record->'CSRF'->'Digest' @? '$[*] ? (@.type() != "number" || @ < 0 || @ > 255 || @.floor() != @)')
 AND record->'CSRF'->'Digest'<>'[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]'::jsonb))`

// Read the actual validated predecessor checks, including NULL semantics,
// instead of reconstructing optional application migration history. Only the
// closed names above and this owned branch enter the transactional DDL.
const trustedDeviceRecordExpandSQL = `SET LOCAL lock_timeout = '2s';
SET LOCAL search_path = pg_catalog;
LOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;
DO $identity_trusted_device_record$
DECLARE previous_predicate text; previous_continuation text; replacement_predicate text; replacement_continuation text;
BEGIN
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass
 AND c.conname='@previous@' AND c.contype='c' AND c.convalidated
 AND a.attnum=ANY(c.conkey);
 IF previous_predicate IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session trusted-device record predecessor mismatch';
 END IF;
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_continuation
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass
 AND c.conname='@previous_continuation@' AND c.contype='c' AND c.convalidated
 AND a.attnum=ANY(c.conkey);
 IF previous_continuation IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session trusted-device continuation predecessor mismatch';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE %I.sessions ADD CONSTRAINT session_record_binding_trusted_device_v1 CHECK ((((%s) AND NOT record ? ''TrustedDevice'') OR (@branch@)) IS TRUE) NOT VALID','@schema_name@',previous_predicate);
 EXECUTE pg_catalog.format('ALTER TABLE %I.sessions ADD CONSTRAINT session_credential_continuation_trusted_device_v1 CHECK (((%s) OR (record->''Schema'' IN (''21''::jsonb,''22''::jsonb) AND NOT record ? ''Continuation'')) IS TRUE) NOT VALID','@schema_name@',previous_continuation);
 SELECT pg_catalog.pg_get_expr(conbin,conrelid) INTO replacement_predicate FROM pg_catalog.pg_constraint
 WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='session_record_binding_trusted_device_v1';
 SELECT pg_catalog.pg_get_expr(conbin,conrelid) INTO replacement_continuation FROM pg_catalog.pg_constraint
 WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='session_credential_continuation_trusted_device_v1';
 EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT session_record_binding_trusted_device_v1 ON %I.sessions IS %L','@schema_name@','identity.trusted-device.record.v1:@previous@:' || md5(previous_predicate || chr(10) || replacement_predicate));
 EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT session_credential_continuation_trusted_device_v1 ON %I.sessions IS %L','@schema_name@','identity.trusted-device.continuation.v1:@previous_continuation@:' || md5(previous_continuation || chr(10) || replacement_continuation));
END
$identity_trusted_device_record$;
`

// Comments bind the two materialized replacement predicates to the exact
// predecessor pair captured during expansion. Validation and cutover verify
// those bindings under their table lock and a fixed search_path so deparsing is
// stable across stages; replacing a check loses ownership.
const trustedDeviceRecordOwnershipSQL = `DO $identity_trusted_device_record_ownership$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint prior
  JOIN pg_catalog.pg_constraint replacement ON replacement.conrelid=prior.conrelid
  JOIN pg_catalog.pg_attribute a ON a.attrelid=prior.conrelid AND a.attname='record' AND NOT a.attisdropped
  WHERE prior.conrelid='@schema@.sessions'::pg_catalog.regclass
  AND prior.conname='@previous@' AND prior.contype='c' AND prior.convalidated AND a.attnum=ANY(prior.conkey)
  AND replacement.conname='session_record_binding_trusted_device_v1' AND replacement.contype='c'
  AND a.attnum=ANY(replacement.conkey) AND (NOT @require_validated@ OR replacement.convalidated)
  AND pg_catalog.obj_description(replacement.oid,'pg_constraint')='identity.trusted-device.record.v1:@previous@:' || md5(pg_catalog.pg_get_expr(prior.conbin,prior.conrelid) || chr(10) || pg_catalog.pg_get_expr(replacement.conbin,replacement.conrelid))
 ) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session trusted-device record replacement mismatch';
 END IF;
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint prior
  JOIN pg_catalog.pg_constraint replacement ON replacement.conrelid=prior.conrelid
  JOIN pg_catalog.pg_attribute a ON a.attrelid=prior.conrelid AND a.attname='record' AND NOT a.attisdropped
  WHERE prior.conrelid='@schema@.sessions'::pg_catalog.regclass
  AND prior.conname='@previous_continuation@' AND prior.contype='c' AND prior.convalidated AND a.attnum=ANY(prior.conkey)
  AND replacement.conname='session_credential_continuation_trusted_device_v1' AND replacement.contype='c'
  AND a.attnum=ANY(replacement.conkey) AND (NOT @require_validated@ OR replacement.convalidated)
  AND pg_catalog.obj_description(replacement.oid,'pg_constraint')='identity.trusted-device.continuation.v1:@previous_continuation@:' || md5(pg_catalog.pg_get_expr(prior.conbin,prior.conrelid) || chr(10) || pg_catalog.pg_get_expr(replacement.conbin,replacement.conrelid))
 ) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session trusted-device continuation replacement mismatch';
 END IF;
END
$identity_trusted_device_record_ownership$;
`
