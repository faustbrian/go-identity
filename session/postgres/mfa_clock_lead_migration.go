package postgres

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// mfaClockLeadConstraint is the session record CHECK that
// MFAClockLeadMigrationSource installs.
const mfaClockLeadConstraint = "session_record_binding_clock_lead_v1"

// MFAClockLeadMigrationSource replaces the installed session record CHECK with
// the identical constraint plus identity.MaximumStampLead on its two
// cross-clock MFA clauses. A TOTP, recovery-code or security-key completion
// stamps the factor's VerifiedAt on database time, while a password, passkey
// or OAuth primary proof and the continuation deadline that bounds the factor
// carry stamps from the application clock. The installed CHECK orders those
// exactly, so ordinary skew refuses a record the Go owners admit. The
// replacement admits:
//
//   - Proof.IssuedAt <= MFA.VerifiedAt + MaximumStampLead, and
//   - MFA.ValidUntil <= MFA.VerifiedAt + 5 minutes + MaximumStampLead.
//
// Every other clause of the installed predicate is kept as installed. Single
// clock branches (magic-link, phone OTP and password plus OTP) gain the same
// bounded lead, which is harmless for them.
//
// Install it last in the session record-constraint chain: after the password
// MFA history and every passkey-MFA, trusted-device, password-MFA,
// security-key, phone OTP, organization MFA password and OAuth MFA record
// source the history uses. PreviousConstraint names the record CHECK that is
// installed at that point: session_record_binding_v7, _v8 or _v9, or the
// passkey_mfa_v1, trusted_device_v1, password_mfa_v1, security_key_mfa_v1,
// phone_otp_mfa_v1, organization_mfa_password_v1 or oauth_mfa_v1 replacement.
// Earlier record sources are not changed and do not know
// session_record_binding_clock_lead_v1; a record-CHECK source written after
// this one must accept it as its predecessor, and it is the only new
// predecessor such a source needs to recognise.
//
// Allocate Version, Version+1 and Version+2 permanently. The stages run in
// separate transactions with lock waits bounded to two seconds:
//
//  1. expand adds session_record_binding_clock_lead_v1 NOT VALID beside the
//     predecessor under a brief ACCESS EXCLUSIVE lock, without scanning rows;
//  2. validate scans the table under SHARE UPDATE EXCLUSIVE, which permits
//     ordinary reads and writes;
//  3. cutover drops the predecessor under a brief ACCESS EXCLUSIVE lock.
//
// Each stage is safe to rerun: a stage that already took effect verifies the
// installed replacement and changes nothing. The replacement is bound to its
// predecessor by a constraint comment, and a replaced or foreign check fails
// closed with SQLSTATE 55000. A predecessor without the two clauses also fails
// closed. The credential-continuation CHECK is not changed. Reverting code
// keeps this forward-only schema; there is no down migration.
type MFAClockLeadMigrationSource struct {
	Schema, PreviousConstraint string
	Version                    migrations.Version
}

// mfaClockLeadPredecessors lists the record CHECKs the source may replace.
var mfaClockLeadPredecessors = map[string]bool{
	"session_record_binding_v7":                           true,
	"session_record_binding_v8":                           true,
	"session_record_binding_v9":                           true,
	"session_record_binding_passkey_mfa_v1":               true,
	"session_record_binding_trusted_device_v1":            true,
	"session_record_binding_password_mfa_v1":              true,
	"session_record_binding_security_key_mfa_v1":          true,
	"session_record_binding_phone_otp_mfa_v1":             true,
	"session_record_binding_organization_mfa_password_v1": true,
	"session_record_binding_oauth_mfa_v1":                 true,
}

// Load returns three forward-only transactional migrations without IO.
// Unknown predecessors deny and cancellation is kept.
func (s MFAClockLeadMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || !mfaClockLeadPredecessors[s.PreviousConstraint] || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 {
		return nil, identity.InvalidInputError{Field: "session_mfa_clock_lead_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var rewrite strings.Builder
	for _, clause := range mfaClockLeadClauses(identity.MaximumStampLead) {
		rewrite.WriteString(" IF pg_catalog.strpos(replacement_predicate," + mfaClockLeadLiteral(clause[0]) + ")=0 THEN\n")
		rewrite.WriteString("  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session MFA clock-lead predecessor clause missing';\n END IF;\n")
		rewrite.WriteString(" replacement_predicate := pg_catalog.replace(replacement_predicate," + mfaClockLeadLiteral(clause[0]) + "," + mfaClockLeadLiteral(clause[1]) + ");\n")
	}
	replace := strings.NewReplacer("@schema@", pgx.Identifier{s.Schema}.Sanitize(), "@schema_name@", s.Schema,
		"@previous@", s.PreviousConstraint, "@lead@", mfaClockLeadConstraint, "@rewrite@", rewrite.String())
	head := "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\n"
	validate := head + "LOCK TABLE @schema@.sessions IN SHARE UPDATE EXCLUSIVE MODE;\n" + strings.ReplaceAll(mfaClockLeadOwnershipSQL, "@require_validated@", "false") +
		"ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT @lead@;\n"
	cutover := head + "LOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;\n" + strings.ReplaceAll(mfaClockLeadOwnershipSQL, "@require_validated@", "true") +
		"ALTER TABLE @schema@.sessions DROP CONSTRAINT IF EXISTS @previous@;\n"
	var history []migrations.Migration
	for i, stage := range []struct{ name, sql string }{
		{"identity_session_mfa_clock_lead_expand", head + strings.ReplaceAll(mfaClockLeadExpandSQL, "@require_validated@", "false")},
		{"identity_session_mfa_clock_lead_validate", validate},
		{"identity_session_mfa_clock_lead_cutover", cutover},
	} {
		step, err := migrations.NewMigration(s.Version+migrations.Version(i), stage.name, migrations.TransactionModeDefault, replace.Replace(stage.sql), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history = append(history, step)
	}
	return history, nil
}

// mfaClockLeadClauses pairs each exact deparsed predecessor clause with its
// replacement, with lead added to both. The proof clause appears in the
// password, passkey, security-key and OAuth primary branches; the ceiling in
// every MFA branch.
func mfaClockLeadClauses(lead time.Duration) [][2]string {
	const verifiedAt = `(((record -> 'MFA'::text) ->> 'VerifiedAt'::text))::timestamp with time zone`
	return [][2]string{
		{
			`-> 'Proof'::text) ->> 'IssuedAt'::text))::timestamp with time zone <= ` + verifiedAt + `)`,
			`-> 'Proof'::text) ->> 'IssuedAt'::text))::timestamp with time zone <= (` + verifiedAt + ` + ` + mfaClockLeadInterval(lead) + `))`,
		},
		{
			verifiedAt + ` + ` + mfaClockLeadInterval(5*time.Minute) + `)`,
			verifiedAt + ` + ` + mfaClockLeadInterval(5*time.Minute+lead) + `)`,
		},
	}
}

// mfaClockLeadInterval renders a whole-second duration below a day as
// PostgreSQL deparses an interval literal: '00:05:05'::interval.
func mfaClockLeadInterval(d time.Duration) string {
	seconds := int64(d / time.Second)
	return fmt.Sprintf("'%02d:%02d:%02d'::interval", seconds/3600, seconds/60%60, seconds%60)
}

func mfaClockLeadLiteral(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

// mfaClockLeadExpandSQL derives the replacement from the actual validated
// predecessor, so every installed branch and its NULL semantics are kept. A
// rerun after the replacement exists only verifies it.
const mfaClockLeadExpandSQL = `LOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;
DO $identity_mfa_clock_lead$
DECLARE previous_predicate text; replacement_predicate text; installed_predicate text;
BEGIN
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='@lead@') THEN
  RETURN;
 END IF;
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
@rewrite@ EXECUTE pg_catalog.format('ALTER TABLE %I.sessions ADD CONSTRAINT @lead@ CHECK (%s) NOT VALID','@schema_name@',replacement_predicate);
 SELECT pg_catalog.pg_get_expr(conbin,conrelid) INTO installed_predicate FROM pg_catalog.pg_constraint
 WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='@lead@';
 EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT @lead@ ON %I.sessions IS %L','@schema_name@','identity.mfa-clock-lead.v1:@previous@:' || pg_catalog.md5(previous_predicate) || ':' || pg_catalog.md5(installed_predicate));
END
$identity_mfa_clock_lead$;
` + mfaClockLeadOwnershipSQL

// mfaClockLeadOwnershipSQL requires the replacement installed by this source
// for this predecessor: its comment names the predecessor and the digests of
// both predicates. Before cutover the predecessor must still match its
// digest; after cutover it is gone. @require_validated@ demands a validated
// replacement.
const mfaClockLeadOwnershipSQL = `DO $identity_mfa_clock_lead_ownership$
DECLARE marker text; installed text; validated boolean; previous_predicate text;
BEGIN
 SELECT pg_catalog.obj_description(c.oid,'pg_constraint'), pg_catalog.pg_get_expr(c.conbin,c.conrelid), c.convalidated INTO marker, installed, validated
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.conname='@lead@' AND c.contype='c' AND a.attnum=ANY(c.conkey);
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.conname='@previous@' AND c.contype='c';
 IF marker IS NULL OR pg_catalog.split_part(marker,':',1)<>'identity.mfa-clock-lead.v1' OR pg_catalog.split_part(marker,':',2)<>'@previous@'
  OR pg_catalog.split_part(marker,':',4)<>pg_catalog.md5(installed)
  OR previous_predicate IS NOT NULL AND pg_catalog.split_part(marker,':',3)<>pg_catalog.md5(previous_predicate)
  OR @require_validated@ AND NOT validated THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session MFA clock-lead replacement mismatch';
 END IF;
END
$identity_mfa_clock_lead_ownership$;
`
