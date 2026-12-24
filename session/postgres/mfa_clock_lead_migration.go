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

const (
	// mfaClockLeadConstraint is the session record CHECK that
	// MFAClockLeadMigrationSource installs and that every later record source
	// keeps by name.
	mfaClockLeadConstraint = "session_record_binding_clock_lead_v1"
	// mfaClockLeadContinuationConstraint is the fixed name the installed
	// credential-continuation CHECK carries after the clock lead.
	mfaClockLeadContinuationConstraint = "session_credential_continuation_clock_lead_v1"
	// mfaClockLeadV9Marker is the deparsed magic-link/OTP-factor schema 17
	// branch that only MFAOTPRecordMigrationSource (record binding v9) adds.
	mfaClockLeadV9Marker = `(record ->> 'Schema'::text) = '17'::text`
)

// MFAClockLeadMigrationSource replaces the installed session record CHECK with
// the identical constraint plus identity.MaximumStampLead on its cross-clock
// MFA clauses. A TOTP, recovery-code or security-key completion stamps the
// factor's VerifiedAt on database time, while a password, passkey or OAuth
// primary proof and the continuation deadline that bounds the factor carry
// stamps from the application clock. The installed CHECK orders those exactly,
// so ordinary skew refuses a record the Go owners admit. The replacement
// admits:
//
//   - Proof.IssuedAt <= MFA.VerifiedAt + MaximumStampLead, and
//   - MFA.ValidUntil <= MFA.VerifiedAt + 5 minutes + MaximumStampLead.
//
// Every other clause of the installed predicate is kept as installed. Single
// clock branches (magic-link, phone OTP and password plus OTP) gain the same
// bounded lead, which is harmless for them. The security-key branches order
// those two pairs as nanosecond text; the replacement compares them as
// timestamptz with the lead instead, so PostgreSQL may admit a stamp up to one
// microsecond past the Go bound. The Go owners (session.NewSession and
// session.NewMFAAuthentication) stay the exact authority.
//
// Install order, enforced at install time:
//
//   - The history must contain MFAOTPRecordMigrationSource (record binding
//     v9) and OAuthMFAMigrationSource, and OAuth MFA must be the last record
//     source before this one: the expansion refuses with SQLSTATE 55000
//     unless the installed record and continuation CHECKs are exactly the
//     validated session_record_binding_oauth_mfa_v1 and
//     session_credential_continuation_oauth_mfa_v1 pair and the record CHECK
//     contains the v9 branch.
//   - No earlier record source can follow this one. Those sources name their
//     predecessor checks, which this source drops or renames, so they fail
//     closed. Their SQL is unchanged, because applied migrations are bound to
//     their checksums.
//   - A record-CHECK source written after this one must accept
//     session_record_binding_clock_lead_v1 and
//     session_credential_continuation_clock_lead_v1 as its predecessors, and
//     keep both names: add its replacements under temporary names NOT VALID,
//     validate them, then drop the predecessors and rename the replacements
//     back. These are the only predecessors such a source needs to
//     recognise.
//
// Allocate Version, Version+1 and Version+2 permanently. The stages run in
// separate transactions with lock waits bounded to two seconds:
//
//  1. expand adds session_record_binding_clock_lead_v1 NOT VALID beside the
//     OAuth MFA check under a brief ACCESS EXCLUSIVE lock, without scanning
//     rows;
//  2. validate scans the table under SHARE UPDATE EXCLUSIVE, which permits
//     ordinary reads and writes;
//  3. cutover drops the OAuth MFA record check and renames the continuation
//     check to session_credential_continuation_clock_lead_v1 under a brief
//     ACCESS EXCLUSIVE lock.
//
// Each stage is safe to rerun: a stage that already took effect verifies the
// installed replacement and changes nothing. The replacement is bound to its
// predecessor by a constraint comment, and a replaced or foreign check fails
// closed with SQLSTATE 55000. Stored rows are not changed. Reverting code
// keeps this forward-only schema; there is no down migration.
type MFAClockLeadMigrationSource struct {
	Schema  string
	Version migrations.Version
}

// Load returns three forward-only transactional migrations without IO.
// Invalid scope or versions deny and cancellation is kept.
func (s MFAClockLeadMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 {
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
		"@previous@", oauthMFARecordConstraint, "@previous_continuation@", oauthMFAContinuationConstraint,
		"@lead@", mfaClockLeadConstraint, "@lead_continuation@", mfaClockLeadContinuationConstraint,
		"@v9@", mfaClockLeadLiteral(mfaClockLeadV9Marker), "@rewrite@", rewrite.String())
	head := "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\n"
	expand := head + strings.ReplaceAll(mfaClockLeadExpandSQL+mfaClockLeadOwnershipSQL, "@require_validated@", "false")
	validate := head + "LOCK TABLE @schema@.sessions IN SHARE UPDATE EXCLUSIVE MODE;\n" + strings.ReplaceAll(mfaClockLeadOwnershipSQL, "@require_validated@", "false") +
		"ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT @lead@;\n"
	cutover := head + "LOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;\n" + strings.ReplaceAll(mfaClockLeadOwnershipSQL, "@require_validated@", "true") + mfaClockLeadCutoverSQL
	var history []migrations.Migration
	for i, stage := range []struct{ name, sql string }{
		{"identity_session_mfa_clock_lead_expand", expand},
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
// replacement, with lead added. The first two are the timestamptz forms in
// the TOTP, recovery-code and OTP branches; the last two are the nanosecond
// text forms in the security-key branches, which the replacement compares as
// timestamptz.
func mfaClockLeadClauses(lead time.Duration) [][2]string {
	const (
		verifiedAt = `(((record -> 'MFA'::text) ->> 'VerifiedAt'::text))::timestamp with time zone`
		proof      = `(((record -> 'Authentication'::text) -> 'Proof'::text) ->> 'IssuedAt'::text)`
		verified   = `((record -> 'MFA'::text) ->> 'VerifiedAt'::text)`
		until      = `((record -> 'MFA'::text) ->> 'ValidUntil'::text)`
	)
	exact := func(field string) string {
		return `((("left"(` + field + `, 19) || '.'::text) || rpad(rtrim(substr(` + field + `, 21), 'Z'::text), 9, '0'::text)) COLLATE "C")`
	}
	whole := func(field string) string {
		return `(("left"(` + field + `, 19) || 'Z'::text))::timestamp with time zone`
	}
	fraction := func(field string) string {
		return `(rpad(rtrim(substr(` + field + `, 21), 'Z'::text), 9, '0'::text) COLLATE "C")`
	}
	difference := `(` + whole(until) + ` - ` + whole(verified) + `)`
	timestamp := func(field string) string { return `(` + field + `)::timestamp with time zone` }
	return [][2]string{
		{
			`-> 'Proof'::text) ->> 'IssuedAt'::text))::timestamp with time zone <= ` + verifiedAt + `)`,
			`-> 'Proof'::text) ->> 'IssuedAt'::text))::timestamp with time zone <= (` + verifiedAt + ` + ` + mfaClockLeadInterval(lead) + `))`,
		},
		{
			verifiedAt + ` + ` + mfaClockLeadInterval(5*time.Minute) + `)`,
			verifiedAt + ` + ` + mfaClockLeadInterval(5*time.Minute+lead) + `)`,
		},
		{
			exact(proof) + ` <= ` + exact(verified),
			timestamp(proof) + ` <= (` + timestamp(verified) + ` + ` + mfaClockLeadInterval(lead) + `)`,
		},
		{
			`(` + difference + ` < ` + mfaClockLeadInterval(5*time.Minute) + `) OR ((` + difference + ` = ` + mfaClockLeadInterval(5*time.Minute) + `) AND (` + fraction(until) + ` <= ` + fraction(verified) + `))`,
			timestamp(until) + ` <= (` + timestamp(verified) + ` + ` + mfaClockLeadInterval(5*time.Minute+lead) + `)`,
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
// OAuth MFA predecessor, so every installed branch and its NULL semantics are
// kept. A rerun after the replacement exists only verifies it.
const mfaClockLeadExpandSQL = `LOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;
DO $identity_mfa_clock_lead$
DECLARE previous_predicate text; replacement_predicate text; installed_predicate text; records bigint; continuations bigint;
BEGIN
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='@lead@') THEN
  RETURN;
 END IF;
 SELECT count(*) FILTER (WHERE c.conname LIKE 'session\_record\_binding%'), count(*) FILTER (WHERE c.conname LIKE 'session\_credential\_continuation%') INTO records, continuations
 FROM pg_catalog.pg_constraint c WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.contype='c';
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass
 AND c.conname='@previous@' AND c.contype='c' AND c.convalidated
 AND a.attnum=ANY(c.conkey);
 IF records<>1 OR continuations<>1 OR previous_predicate IS NULL OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
  WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='@previous_continuation@' AND contype='c' AND convalidated) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session MFA clock lead requires OAuthMFAMigrationSource installed and validated as the last record source';
 END IF;
 IF pg_catalog.strpos(previous_predicate,@v9@)=0 THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session MFA clock lead requires MFAOTPRecordMigrationSource (session_record_binding_v9) in the history';
 END IF;
 replacement_predicate := previous_predicate;
@rewrite@ EXECUTE pg_catalog.format('ALTER TABLE %I.sessions ADD CONSTRAINT @lead@ CHECK (%s) NOT VALID','@schema_name@',replacement_predicate);
 SELECT pg_catalog.pg_get_expr(conbin,conrelid) INTO installed_predicate FROM pg_catalog.pg_constraint
 WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='@lead@';
 EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT @lead@ ON %I.sessions IS %L','@schema_name@','identity.mfa-clock-lead.v1:@previous@:' || pg_catalog.md5(previous_predicate) || ':' || pg_catalog.md5(installed_predicate));
END
$identity_mfa_clock_lead$;
`

// mfaClockLeadOwnershipSQL requires the replacement installed by this source:
// its comment names the OAuth MFA predecessor and the digests of both
// predicates. Before cutover the predecessor must still match its digest;
// after cutover it is gone. Exactly one continuation check, under the OAuth
// MFA or the clock-lead name, must be installed and validated.
// @require_validated@ demands a validated replacement.
const mfaClockLeadOwnershipSQL = `DO $identity_mfa_clock_lead_ownership$
DECLARE marker text; installed text; validated boolean; previous_predicate text; continuations bigint;
BEGIN
 SELECT pg_catalog.obj_description(c.oid,'pg_constraint'), pg_catalog.pg_get_expr(c.conbin,c.conrelid), c.convalidated INTO marker, installed, validated
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.conname='@lead@' AND c.contype='c' AND a.attnum=ANY(c.conkey);
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.conname='@previous@' AND c.contype='c';
 SELECT count(*) INTO continuations FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.contype='c' AND c.convalidated AND c.conname IN ('@previous_continuation@','@lead_continuation@');
 IF marker IS NULL OR pg_catalog.split_part(marker,':',1)<>'identity.mfa-clock-lead.v1' OR pg_catalog.split_part(marker,':',2)<>'@previous@'
  OR pg_catalog.split_part(marker,':',4)<>pg_catalog.md5(installed)
  OR previous_predicate IS NOT NULL AND pg_catalog.split_part(marker,':',3)<>pg_catalog.md5(previous_predicate)
  OR continuations<>1 OR @require_validated@ AND NOT validated THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session MFA clock-lead replacement mismatch';
 END IF;
END
$identity_mfa_clock_lead_ownership$;
`

// mfaClockLeadCutoverSQL drops the OAuth MFA record check and gives the
// continuation check its fixed clock-lead name. Both are no-ops on a rerun.
const mfaClockLeadCutoverSQL = `ALTER TABLE @schema@.sessions DROP CONSTRAINT IF EXISTS @previous@;
DO $identity_mfa_clock_lead_cutover$
BEGIN
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='@previous_continuation@') THEN
  EXECUTE pg_catalog.format('ALTER TABLE %I.sessions RENAME CONSTRAINT %I TO %I','@schema_name@','@previous_continuation@','@lead_continuation@');
 END IF;
END
$identity_mfa_clock_lead_cutover$;
`
