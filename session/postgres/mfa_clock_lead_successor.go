package postgres

import (
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// mfaClockLeadConstraint is the record CHECK MFAClockLeadMigrationSource
// installs. A record source that runs after it keeps this name, so later
// sources, readiness and the clock-lead history itself still find it.
const mfaClockLeadConstraint = "session_record_binding_clock_lead_v1"

// mfaClockLeadSuccessorConstraint names a trusted-device replacement only
// while it coexists with mfaClockLeadConstraint; cutover renames it back.
const mfaClockLeadSuccessorConstraint = "session_record_binding_clock_lead_next"

// mfaClockLeadBranch rewrites a new MFA record branch's two cross-clock
// clauses so a source appended after the clock lead does not reinstall the
// strict ordering: the primary proof IssuedAt and the factor ValidUntil
// ceiling may lead the database-clock VerifiedAt by identity.MaximumStampLead.
// A branch without the proof clause or the ceiling fails closed.
func mfaClockLeadBranch(branch string, proof bool) (string, error) {
	const ceiling, relaxedCeiling = "(record->'MFA'->>'VerifiedAt')::timestamptz+interval '5 minutes'", "(record->'MFA'->>'VerifiedAt')::timestamptz+interval '5 minutes 5 seconds'"
	const order, relaxedOrder = "->>'IssuedAt')::timestamptz<=(record->'MFA'->>'VerifiedAt')::timestamptz\n", "->>'IssuedAt')::timestamptz<=(record->'MFA'->>'VerifiedAt')::timestamptz+interval '5 seconds'\n"
	if !strings.Contains(branch, ceiling) || proof && !strings.Contains(branch, order) {
		return "", identity.UnavailableError{}
	}
	return strings.NewReplacer(ceiling, relaxedCeiling, order, relaxedOrder).Replace(branch), nil
}

// mfaClockLeadRecordSQL replaces the installed clock-lead record CHECK with
// the same predicate extended by branch, under the same name. The installed
// predicate is read back rather than reconstructed, so every earlier branch
// and its lead-relaxed clauses are retained exactly.
func mfaClockLeadRecordSQL(schema, branch string) string {
	return strings.NewReplacer("@schema@", pgx.Identifier{schema}.Sanitize(), "@schema_name@", schema, "@lead@", mfaClockLeadConstraint, "@branch@", strings.ReplaceAll(branch, "'", "''")).Replace(`LOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;
DO $identity_mfa_clock_lead_successor$
DECLARE previous_predicate text;
BEGIN
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass
 AND c.conname='@lead@' AND c.contype='c' AND c.convalidated
 AND a.attnum=ANY(c.conkey);
 IF previous_predicate IS NULL THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session MFA clock-lead successor predecessor mismatch';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE %I.sessions DROP CONSTRAINT %I','@schema_name@','@lead@');
 EXECUTE pg_catalog.format('ALTER TABLE %I.sessions ADD CONSTRAINT %I CHECK (((%s) OR (@branch@)) IS TRUE)','@schema_name@','@lead@',previous_predicate);
END
$identity_mfa_clock_lead_successor$;
`)
}

// mfaClockLeadRecordBranches appends a factor's magic-link and password
// primary branches, as the original record sources shape them, to the
// installed clock-lead CHECK.
func mfaClockLeadRecordBranches(schema, magic, factor, password, passwordFactor string) (string, error) {
	magicFactor, err := mfaClockLeadBranch(factor, false)
	if err != nil {
		return "", err
	}
	primaryFactor, err := mfaClockLeadBranch(passwordFactor, true)
	if err != nil {
		return "", err
	}
	return mfaClockLeadRecordSQL(schema, "("+magic+" AND "+magicFactor+") OR (("+password+" AND "+passwordMFAPrimarySQL+" AND "+primaryFactor+"))"), nil
}
