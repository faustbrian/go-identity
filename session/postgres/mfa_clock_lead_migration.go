package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// MFAClockLeadMigrationSource relaxes the cross-clock ordering in an installed
// session record CHECK. An MFA completion stamps the factor's VerifiedAt on the
// database clock, while the password, passkey or recovery primary proof and its
// continuation deadline carry application-clock stamps. The installed CHECK
// orders those stamps exactly, so a primary proof stamped up to
// identity.MaximumStampLead ahead of database time fails the insert that the
// Go owners admit. The replacement lets the primary IssuedAt and the factor
// ValidUntil ceiling lead VerifiedAt by MaximumStampLead; every other clause
// of the selected predecessor is retained unchanged.
//
// PreviousConstraint selects the installed record CHECK (v7-v9, passkey_mfa_v1
// or trusted_device_v1). Allocate Version, Version+1 and Version+2 after the
// installed history and after every migration that replaces that CHECK. The
// first transaction adds the NOT VALID replacement while retaining the old
// check, the second validates it without blocking ordinary reads or writes and
// the third briefly locks and drops the old check. Lock acquisition is bounded
// to two seconds and no validation scan runs under an ACCESS EXCLUSIVE lock.
// A predecessor without the expected clauses fails closed. Reverting code
// retains this forward-only schema; no down migration is supplied.
type MFAClockLeadMigrationSource struct {
	Schema             string
	Version            migrations.Version
	PreviousConstraint string
}

// mfaClockLeadClauses pairs each exact deparsed predecessor clause with its
// replacement. The proof clause appears only in the password, passkey and
// recovery primaries; the ceiling clause appears in every MFA branch, where
// the added lead is harmless for single-clock records.
var mfaClockLeadClauses = [][2]string{
	{
		`-> 'Proof'::text) ->> 'IssuedAt'::text))::timestamp with time zone <= (((record -> 'MFA'::text) ->> 'VerifiedAt'::text))::timestamp with time zone)`,
		`-> 'Proof'::text) ->> 'IssuedAt'::text))::timestamp with time zone <= ((((record -> 'MFA'::text) ->> 'VerifiedAt'::text))::timestamp with time zone + '00:00:05'::interval))`,
	},
	{
		`(((record -> 'MFA'::text) ->> 'VerifiedAt'::text))::timestamp with time zone + '00:05:00'::interval)`,
		`(((record -> 'MFA'::text) ->> 'VerifiedAt'::text))::timestamp with time zone + '00:05:05'::interval)`,
	},
}

// Load returns three forward-only migrations without IO. Unknown predecessors
// fail closed and cancellation is preserved.
func (s MFAClockLeadMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	known := map[string]bool{
		"session_record_binding_v7":                true,
		"session_record_binding_v8":                true,
		"session_record_binding_v9":                true,
		"session_record_binding_passkey_mfa_v1":    true,
		"session_record_binding_trusted_device_v1": true,
	}[s.PreviousConstraint]
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 || !known {
		return nil, identity.InvalidInputError{Field: "session_mfa_clock_lead_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var rewrite strings.Builder
	for _, clause := range mfaClockLeadClauses {
		rewrite.WriteString(" IF pg_catalog.strpos(previous_predicate," + mfaClockLeadLiteral(clause[0]) + ")=0 THEN\n")
		rewrite.WriteString("  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session MFA clock-lead predecessor clause missing';\n END IF;\n")
		rewrite.WriteString(" replacement_predicate := pg_catalog.replace(replacement_predicate," + mfaClockLeadLiteral(clause[0]) + "," + mfaClockLeadLiteral(clause[1]) + ");\n")
	}
	replacer := strings.NewReplacer("@schema@", pgx.Identifier{s.Schema}.Sanitize(), "@schema_name@", s.Schema, "@previous@", s.PreviousConstraint, "@rewrite@", rewrite.String())
	validationSQL := "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\nLOCK TABLE @schema@.sessions IN SHARE UPDATE EXCLUSIVE MODE;\n" + strings.ReplaceAll(mfaClockLeadOwnershipSQL, "@require_validated@", "false") +
		"ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT session_record_binding_clock_lead_v1;\n"
	cutoverSQL := "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\nLOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;\n" + strings.ReplaceAll(mfaClockLeadOwnershipSQL, "@require_validated@", "true") +
		"ALTER TABLE @schema@.sessions DROP CONSTRAINT @previous@;\n"
	var history []migrations.Migration
	for i, stage := range []struct{ name, sql string }{
		{"identity_session_mfa_clock_lead_expand", mfaClockLeadExpandSQL},
		{"identity_session_mfa_clock_lead_validate", validationSQL},
		{"identity_session_mfa_clock_lead_cutover", cutoverSQL},
	} {
		step, err := migrations.NewMigration(s.Version+migrations.Version(i), stage.name, migrations.TransactionModeDefault, replacer.Replace(stage.sql), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history = append(history, step)
	}
	return history, nil
}

func mfaClockLeadLiteral(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

// The replacement is derived from the actual validated predecessor, so every
// installed branch and its NULL semantics are retained exactly.
const mfaClockLeadExpandSQL = `SET LOCAL lock_timeout = '2s';
SET LOCAL search_path = pg_catalog;
LOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;
DO $identity_mfa_clock_lead$
DECLARE previous_predicate text; replacement_predicate text; installed_predicate text;
BEGIN
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass
 AND c.conname='@previous@' AND c.contype='c' AND c.convalidated
 AND a.attnum=ANY(c.conkey);
 IF previous_predicate IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session MFA clock-lead predecessor mismatch';
 END IF;
 replacement_predicate := previous_predicate;
@rewrite@ EXECUTE pg_catalog.format('ALTER TABLE %I.sessions ADD CONSTRAINT session_record_binding_clock_lead_v1 CHECK (%s) NOT VALID','@schema_name@',replacement_predicate);
 SELECT pg_catalog.pg_get_expr(conbin,conrelid) INTO installed_predicate FROM pg_catalog.pg_constraint
 WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='session_record_binding_clock_lead_v1';
 EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT session_record_binding_clock_lead_v1 ON %I.sessions IS %L','@schema_name@','identity.mfa-clock-lead.v1:@previous@:' || md5(previous_predicate || chr(10) || installed_predicate));
END
$identity_mfa_clock_lead$;
`

// The comment binds the replacement to the exact predecessor captured during
// expansion; validation and cutover refuse a replaced or foreign check.
const mfaClockLeadOwnershipSQL = `DO $identity_mfa_clock_lead_ownership$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_constraint prior
  JOIN pg_catalog.pg_constraint replacement ON replacement.conrelid=prior.conrelid
  JOIN pg_catalog.pg_attribute a ON a.attrelid=prior.conrelid AND a.attname='record' AND NOT a.attisdropped
  WHERE prior.conrelid='@schema@.sessions'::pg_catalog.regclass
  AND prior.conname='@previous@' AND prior.contype='c' AND prior.convalidated AND a.attnum=ANY(prior.conkey)
  AND replacement.conname='session_record_binding_clock_lead_v1' AND replacement.contype='c'
  AND a.attnum=ANY(replacement.conkey) AND (NOT @require_validated@ OR replacement.convalidated)
  AND pg_catalog.obj_description(replacement.oid,'pg_constraint')='identity.mfa-clock-lead.v1:@previous@:' || md5(pg_catalog.pg_get_expr(prior.conbin,prior.conrelid) || chr(10) || pg_catalog.pg_get_expr(replacement.conbin,replacement.conrelid))
 ) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session MFA clock-lead replacement mismatch';
 END IF;
END
$identity_mfa_clock_lead_ownership$;
`
