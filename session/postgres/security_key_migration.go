package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// SecurityKeyMFARecordMigrationSource adds only password/security-key session
// schemas23/24 to an explicitly selected installed MFA record constraint pair.
// Allocate Version..Version+2 permanently and upgrade readers before selection.
// Expansion retains the old checks and adds NOT VALID replacements. Separate
// validation scans permit ordinary reads/writes; brief cutover drops old checks.
// All three stages are required before new records can persist. Lock acquisition
// is bounded to two seconds. Existing rows and predecessor predicates remain
// unchanged. This grants no factor/session authority and has no destructive down
// migration; reverting code leaves this optional forward history installed.
type SecurityKeyMFARecordMigrationSource struct {
	Schema, PreviousConstraint string
	Version                    migrations.Version
}

// Load returns three forward-only transactional migrations without IO.
// Unknown, missing or unvalidated predecessor pairs deny; cancellation is kept.
func (s SecurityKeyMFARecordMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	continuation, known := map[string]string{
		"session_record_binding_v6":                "session_credential_continuation_v3",
		"session_record_binding_v7":                "session_credential_continuation_v4",
		"session_record_binding_v8":                "session_credential_continuation_v5",
		"session_record_binding_v9":                "session_credential_continuation_v6",
		"session_record_binding_passkey_mfa_v1":    "session_credential_continuation_passkey_mfa_v1",
		"session_record_binding_trusted_device_v1": "session_credential_continuation_trusted_device_v1",
		"session_record_binding_password_mfa_v1":   "session_credential_continuation_password_mfa_v1",
	}[s.PreviousConstraint]
	if ctx == nil || !validSchema(s.Schema) || !known || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 {
		return nil, identity.InvalidInputError{Field: "session_security_key_mfa_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	base := strings.NewReplacer("'1' AND NOT record ? 'CSRF'", "'23' AND NOT record ? 'CSRF'", "'2' AND jsonb_typeof(record->'CSRF')", "'24' AND jsonb_typeof(record->'CSRF')").Replace(csrfSchemaSQL)
	_, base, ok := strings.Cut(base, "CHECK((\n")
	if !ok {
		return nil, identity.UnavailableError{}
	}
	base, ok = strings.CutSuffix(base, ") IS TRUE);\n")
	if !ok {
		return nil, identity.UnavailableError{}
	}
	factor, ok := strings.CutSuffix(mfaRecordSQL, securityKeyMFALegacyTimeSuffix)
	if !ok {
		return nil, identity.UnavailableError{}
	}
	factor = strings.NewReplacer(
		"record->'MagicLink'->>'CommandID'", "record->'Authentication'->'Proof'->>'ID'",
		"record->'MagicLink'->>'AuthenticatedAt'", "record->'Authentication'->'Proof'->>'IssuedAt'",
		"record->'MagicLink'->>'ValidUntil'", "record->'Authentication'->'Proof'->>'ExpiresAt'",
		"record->'MFA'->>'Method'='totp'", "record->'MFA'->>'Method'='security-key'",
	).Replace(factor)
	branch := base + " AND " + passwordMFAPrimarySQL + " AND " + factor + securityKeyMFARecordTimeSQL() + securityKeyMFARecordShapeSQL
	replace := strings.NewReplacer("@schema@", pgx.Identifier{s.Schema}.Sanitize(), "@schema_name@", s.Schema,
		"@previous@", s.PreviousConstraint, "@previous_continuation@", continuation, "@branch@", strings.ReplaceAll(branch, "'", "''"))
	validation := "SET LOCAL lock_timeout='2s';\nSET LOCAL search_path=pg_catalog;\nLOCK TABLE @schema@.sessions IN SHARE UPDATE EXCLUSIVE MODE;\n" +
		strings.ReplaceAll(securityKeyMFARecordOwnershipSQL, "@require_validated@", "false") + `
ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT session_record_binding_security_key_mfa_v1;
ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT session_credential_continuation_security_key_mfa_v1;`
	cutover := "SET LOCAL lock_timeout='2s';\nSET LOCAL search_path=pg_catalog;\nLOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;\n" +
		strings.ReplaceAll(securityKeyMFARecordOwnershipSQL, "@require_validated@", "true") + `
ALTER TABLE @schema@.sessions DROP CONSTRAINT @previous@;
ALTER TABLE @schema@.sessions DROP CONSTRAINT @previous_continuation@;`
	var result []migrations.Migration
	for i, stage := range []struct{ name, sql string }{
		{"identity_session_security_key_mfa_record_expand", securityKeyMFARecordExpandSQL},
		{"identity_session_security_key_mfa_record_validate", validation},
		{"identity_session_security_key_mfa_record_cutover", cutover},
	} {
		step, err := migrations.NewMigration(s.Version+migrations.Version(i), stage.name, migrations.TransactionModeDefault, replace.Replace(stage.sql), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

// Only this exact legacy suffix is replaced in the new branch. Existing
// predicates and their clock semantics are never rewritten. Session storage
// uses nanosecond UTC text; fractional timestamptz casts would round a valid
// exclusive deadline onto issuance and silently reject the original timeline.
const securityKeyMFALegacyTimeSuffix = `
 AND (record->'MagicLink'->>'AuthenticatedAt')::timestamptz<=(record->'MFA'->>'VerifiedAt')::timestamptz
 AND (record->'MFA'->>'VerifiedAt')::timestamptz<=(record->>'IssuedAt')::timestamptz
 AND (record->>'IssuedAt')::timestamptz<(record->'MFA'->>'ValidUntil')::timestamptz
 AND (record->'MFA'->>'ValidUntil')::timestamptz<=(record->'MagicLink'->>'ValidUntil')::timestamptz
 AND (record->'MFA'->>'ValidUntil')::timestamptz<=(record->'MFA'->>'VerifiedAt')::timestamptz+interval '5 minutes'`

func securityKeyMFARecordTimeSQL() string {
	times := []string{
		"record->'Authentication'->'Proof'->>'IssuedAt'",
		"record->'MFA'->>'VerifiedAt'",
		"record->>'IssuedAt'",
		"record->'MFA'->>'ValidUntil'",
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
	// Whole seconds are exact in PostgreSQL. At the five-minute boundary,
	// compare the remaining nine fractional digits without timestamp rounding.
	wholeVerified := "(left(" + times[1] + ",19)||'Z')::timestamptz"
	wholeUntil := "(left(" + times[3] + ",19)||'Z')::timestamptz"
	fractionVerified := "rpad(rtrim(substr(" + times[1] + ",21),'Z'),9,'0') COLLATE \"C\""
	fractionUntil := "rpad(rtrim(substr(" + times[3] + ",21),'Z'),9,'0') COLLATE \"C\""
	difference := "(" + wholeUntil + "-" + wholeVerified + ")"
	sql.WriteString(" AND (" + difference + "<interval '5 minutes' OR (" + difference + "=interval '5 minutes' AND " + fractionUntil + "<=" + fractionVerified + "))")
	return sql.String()
}

const securityKeyMFARecordShapeSQL = `
 AND record ?& ARRAY['Schema','SessionID','FamilyID','TenantID','UserID','Audience','Version','FamilyVersion','Remember','Authority','Lookup','Authentication','IssuedAt','LastActivityAt','MFA']
 AND record - ARRAY['Schema','SessionID','FamilyID','TenantID','UserID','Audience','Version','FamilyVersion','Remember','Authority','Lookup','Authentication','IssuedAt','LastActivityAt','MFA','CSRF']='{}'::jsonb`

// Capture the installed, validated predicates rather than rebuilding optional
// history. Comments bind each replacement to that exact predecessor so later
// stages cannot cut over a changed/foreign check. No row or new ledger is added.
const securityKeyMFARecordExpandSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;
DO $security_key_mfa_record$
DECLARE prior_record text; prior_continuation text; next_record text; next_continuation text;
BEGIN
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO STRICT prior_record
 FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.conname='@previous@'
 AND c.contype='c' AND c.convalidated AND a.attnum=ANY(c.conkey);
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO STRICT prior_continuation
 FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.conname='@previous_continuation@'
 AND c.contype='c' AND c.convalidated AND a.attnum=ANY(c.conkey);
 EXECUTE pg_catalog.format('ALTER TABLE %I.sessions ADD CONSTRAINT session_record_binding_security_key_mfa_v1 CHECK (((%s) OR (@branch@)) IS TRUE) NOT VALID','@schema_name@',prior_record);
 EXECUTE pg_catalog.format('ALTER TABLE %I.sessions ADD CONSTRAINT session_credential_continuation_security_key_mfa_v1 CHECK (((%s) OR (record->''Schema'' IN (''23''::jsonb,''24''::jsonb) AND NOT record ? ''Continuation'' AND record->''MFA''->>''Method''=''security-key'')) IS TRUE) NOT VALID','@schema_name@',prior_continuation);
 SELECT pg_catalog.pg_get_expr(conbin,conrelid) INTO STRICT next_record FROM pg_catalog.pg_constraint
 WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='session_record_binding_security_key_mfa_v1';
 SELECT pg_catalog.pg_get_expr(conbin,conrelid) INTO STRICT next_continuation FROM pg_catalog.pg_constraint
 WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='session_credential_continuation_security_key_mfa_v1';
 EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT session_record_binding_security_key_mfa_v1 ON %I.sessions IS %L','@schema_name@','identity.security-key-mfa.record.v1:@previous@:' || md5(prior_record || chr(10) || next_record));
 EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT session_credential_continuation_security_key_mfa_v1 ON %I.sessions IS %L','@schema_name@','identity.security-key-mfa.continuation.v1:@previous_continuation@:' || md5(prior_continuation || chr(10) || next_continuation));
END
$security_key_mfa_record$;`

const securityKeyMFARecordOwnershipSQL = `DO $security_key_mfa_record_ownership$
DECLARE ownership record;
BEGIN
 FOR ownership IN SELECT * FROM (VALUES
  ('@previous@','session_record_binding_security_key_mfa_v1','identity.security-key-mfa.record.v1:'),
  ('@previous_continuation@','session_credential_continuation_security_key_mfa_v1','identity.security-key-mfa.continuation.v1:')
 ) AS pair(prior_name,next_name,label) LOOP
  IF NOT EXISTS (
   SELECT 1 FROM pg_catalog.pg_constraint prior
   JOIN pg_catalog.pg_constraint replacement ON replacement.conrelid=prior.conrelid
   JOIN pg_catalog.pg_attribute a ON a.attrelid=prior.conrelid AND a.attname='record' AND NOT a.attisdropped
   WHERE prior.conrelid='@schema@.sessions'::pg_catalog.regclass
   AND prior.conname=ownership.prior_name AND prior.contype='c' AND prior.convalidated AND a.attnum=ANY(prior.conkey)
   AND replacement.conname=ownership.next_name AND replacement.contype='c' AND a.attnum=ANY(replacement.conkey)
   AND (NOT @require_validated@ OR replacement.convalidated)
   AND pg_catalog.obj_description(replacement.oid,'pg_constraint')=ownership.label || ownership.prior_name || ':' || md5(pg_catalog.pg_get_expr(prior.conbin,prior.conrelid) || chr(10) || pg_catalog.pg_get_expr(replacement.conbin,replacement.conrelid))
  ) THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='security-key MFA record replacement mismatch';
  END IF;
 END LOOP;
END
$security_key_mfa_record_ownership$;
`
