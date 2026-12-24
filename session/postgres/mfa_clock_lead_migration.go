package postgres

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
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
	// mfaClockLeadGuardConstraint is a trivially true record-binding CHECK
	// installed beside the clock lead. Its presence makes the installed
	// record-binding checks ambiguous to OAuthMFAMigrationSource, which then
	// fails closed with its existing "missing, ambiguous or already
	// expanded" error instead of re-deriving its pair from the clock lead.
	mfaClockLeadGuardConstraint = "session_record_binding_clock_lead_guard_v1"
)

// mfaClockLeadPredecessorPairs maps each record CHECK the clock lead may
// replace to the continuation CHECK installed beside it.
var mfaClockLeadPredecessorPairs = [][2]string{
	{oauthMFARecordConstraint, oauthMFAContinuationConstraint},
	{"session_record_binding_v9", "session_credential_continuation_v6"},
	{"session_record_binding_passkey_mfa_v1", "session_credential_continuation_passkey_mfa_v1"},
	{"session_record_binding_trusted_device_v1", "session_credential_continuation_trusted_device_v1"},
}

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
//     v9), and the last record source before this one must be
//     OAuthMFAMigrationSource or, when OAuth MFA is not installed, record
//     binding v9, PasskeyMFAMigrationSource (passkey_mfa_v1) or
//     TrustedDeviceRecordMigrationSource (trusted_device_v1). The expansion
//     refuses with SQLSTATE 55000 unless exactly one record and one
//     continuation CHECK are installed, they are one of those validated
//     pairs, and the record CHECK contains the v9 branch.
//   - No record source can follow this one. The earlier sources name their
//     predecessor checks, which this source drops or renames, so they fail
//     closed with their existing errors. OAuthMFAMigrationSource finds an
//     extra record-binding check, session_record_binding_clock_lead_guard_v1
//     (CHECK (true)), and fails closed with its existing "missing, ambiguous
//     or already expanded" error. Their SQL is unchanged, because applied
//     migrations are bound to their checksums.
//   - A record-CHECK source written after this one must accept
//     session_record_binding_clock_lead_v1 and
//     session_credential_continuation_clock_lead_v1 as its predecessors, keep
//     the guard, and keep both names: add its replacements under temporary
//     names NOT VALID, validate them, then drop the predecessors and rename
//     the replacements back. These are the only predecessors such a source
//     needs to recognise.
//
// Allocate Version, Version+1 and Version+2 permanently. The stages run in
// separate transactions with lock waits bounded to two seconds:
//
//  1. expand adds session_record_binding_clock_lead_v1 and the guard NOT
//     VALID beside the predecessor under a brief ACCESS EXCLUSIVE lock,
//     without scanning rows;
//  2. validate scans the table under SHARE UPDATE EXCLUSIVE, which permits
//     ordinary reads and writes;
//  3. cutover drops the predecessor record check and renames its
//     continuation check to session_credential_continuation_clock_lead_v1
//     under a brief ACCESS EXCLUSIVE lock.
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
	for i, clause := range mfaClockLeadClauses(identity.MaximumStampLead) {
		// The timestamptz clauses are in every allowed predecessor; the
		// security-key text clauses only come with OAuth MFA.
		required := "true"
		if i >= 2 {
			required = "prior_record=" + mfaClockLeadLiteral(oauthMFARecordConstraint)
		}
		rewrite.WriteString(" IF pg_catalog.strpos(replacement_predicate," + mfaClockLeadLiteral(clause[0]) + ")=0 AND " + required + " THEN\n")
		rewrite.WriteString("  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session MFA clock-lead predecessor clause missing';\n END IF;\n")
		rewrite.WriteString(" replacement_predicate := pg_catalog.replace(replacement_predicate," + mfaClockLeadLiteral(clause[0]) + "," + mfaClockLeadLiteral(clause[1]) + ");\n")
	}
	var pairs strings.Builder
	for _, pair := range mfaClockLeadPredecessorPairs {
		pairs.WriteString(" WHEN " + mfaClockLeadLiteral(pair[0]) + " THEN " + mfaClockLeadLiteral(pair[1]))
	}
	replace := strings.NewReplacer("@schema@", pgx.Identifier{s.Schema}.Sanitize(), "@schema_name@", s.Schema,
		"@lead@", mfaClockLeadConstraint, "@lead_continuation@", mfaClockLeadContinuationConstraint, "@guard@", mfaClockLeadGuardConstraint,
		"@pairs@", pairs.String(), "@v9@", mfaClockLeadLiteral(mfaClockLeadV9Marker), "@rewrite@", rewrite.String())
	head := "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\n"
	expand := head + strings.ReplaceAll(mfaClockLeadExpandSQL+mfaClockLeadOwnershipSQL, "@require_validated@", "false")
	validate := head + "LOCK TABLE @schema@.sessions IN SHARE UPDATE EXCLUSIVE MODE;\n" + strings.ReplaceAll(mfaClockLeadOwnershipSQL, "@require_validated@", "false") +
		"ALTER TABLE @schema@.sessions VALIDATE CONSTRAINT @lead@;\nALTER TABLE @schema@.sessions VALIDATE CONSTRAINT @guard@;\n"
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
// predecessor, so every installed branch and its NULL semantics are kept. A
// rerun after the replacement exists only verifies it.
const mfaClockLeadExpandSQL = `LOCK TABLE @schema@.sessions IN ACCESS EXCLUSIVE MODE;
DO $identity_mfa_clock_lead$
DECLARE prior_record text; prior_continuation text; expected_continuation text; previous_predicate text; replacement_predicate text; installed_predicate text; records bigint; continuations bigint;
BEGIN
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='@lead@') THEN
  RETURN;
 END IF;
 SELECT count(*) FILTER (WHERE c.conname LIKE 'session\_record\_binding%'), min(c.conname::text) FILTER (WHERE c.conname LIKE 'session\_record\_binding%'),
  count(*) FILTER (WHERE c.conname LIKE 'session\_credential\_continuation%'), min(c.conname::text) FILTER (WHERE c.conname LIKE 'session\_credential\_continuation%')
 INTO records, prior_record, continuations, prior_continuation
 FROM pg_catalog.pg_constraint c WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.contype='c';
 expected_continuation := CASE prior_record@pairs@ END;
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass
 AND c.conname=prior_record AND c.contype='c' AND c.convalidated
 AND a.attnum=ANY(c.conkey);
 IF records<>1 OR continuations<>1 OR expected_continuation IS NULL OR prior_continuation<>expected_continuation OR previous_predicate IS NULL
  OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname=prior_continuation AND contype='c' AND convalidated) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session MFA clock lead requires OAuthMFAMigrationSource, or record binding v9, passkey_mfa_v1 or trusted_device_v1, installed and validated as the last record source';
 END IF;
 IF pg_catalog.strpos(previous_predicate,@v9@)=0 THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session MFA clock lead requires MFAOTPRecordMigrationSource (session_record_binding_v9) in the history';
 END IF;
 replacement_predicate := previous_predicate;
@rewrite@ EXECUTE pg_catalog.format('ALTER TABLE %I.sessions ADD CONSTRAINT @lead@ CHECK (%s) NOT VALID','@schema_name@',replacement_predicate);
 EXECUTE pg_catalog.format('ALTER TABLE %I.sessions ADD CONSTRAINT @guard@ CHECK (true) NOT VALID','@schema_name@');
 SELECT pg_catalog.pg_get_expr(conbin,conrelid) INTO installed_predicate FROM pg_catalog.pg_constraint
 WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname='@lead@';
 EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT @lead@ ON %I.sessions IS %L','@schema_name@','identity.mfa-clock-lead.v1:' || prior_record || ':' || prior_continuation || ':' || pg_catalog.md5(previous_predicate) || ':' || pg_catalog.md5(installed_predicate));
END
$identity_mfa_clock_lead$;
`

// mfaClockLeadOwnershipSQL requires the replacement installed by this source:
// its comment names the predecessor pair and the digests of both record
// predicates. Before cutover the predecessor must still match its digest;
// after cutover it is gone. Exactly one continuation check, under the
// predecessor or the clock-lead name, must be installed and validated, and
// the guard must exist. @require_validated@ demands validated checks.
const mfaClockLeadOwnershipSQL = `DO $identity_mfa_clock_lead_ownership$
DECLARE marker text; installed text; validated boolean; guard_validated boolean; previous_predicate text; continuations bigint;
BEGIN
 SELECT pg_catalog.obj_description(c.oid,'pg_constraint'), pg_catalog.pg_get_expr(c.conbin,c.conrelid), c.convalidated INTO marker, installed, validated
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='record' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.conname='@lead@' AND c.contype='c' AND a.attnum=ANY(c.conkey);
 SELECT c.convalidated INTO guard_validated FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.conname='@guard@' AND c.contype='c';
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.conname=pg_catalog.split_part(marker,':',2) AND c.contype='c';
 SELECT count(*) INTO continuations FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.contype='c' AND c.convalidated AND c.conname IN (pg_catalog.split_part(marker,':',3),'@lead_continuation@');
 IF marker IS NULL OR pg_catalog.split_part(marker,':',1)<>'identity.mfa-clock-lead.v1'
  OR pg_catalog.split_part(marker,':',5)<>pg_catalog.md5(installed)
  OR previous_predicate IS NOT NULL AND pg_catalog.split_part(marker,':',4)<>pg_catalog.md5(previous_predicate)
  OR continuations<>1 OR guard_validated IS NULL OR @require_validated@ AND NOT (validated AND guard_validated) THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session MFA clock-lead replacement mismatch';
 END IF;
END
$identity_mfa_clock_lead_ownership$;
`

// mfaClockLeadCutoverSQL drops the predecessor record check and gives the
// continuation check its fixed clock-lead name. Both are no-ops on a rerun.
const mfaClockLeadCutoverSQL = `DO $identity_mfa_clock_lead_cutover$
DECLARE marker text;
BEGIN
 SELECT pg_catalog.obj_description(c.oid,'pg_constraint') INTO STRICT marker FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.sessions'::pg_catalog.regclass AND c.conname='@lead@';
 EXECUTE pg_catalog.format('ALTER TABLE %I.sessions DROP CONSTRAINT IF EXISTS %I','@schema_name@',pg_catalog.split_part(marker,':',2));
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_constraint WHERE conrelid='@schema@.sessions'::pg_catalog.regclass AND conname=pg_catalog.split_part(marker,':',3)) THEN
  EXECUTE pg_catalog.format('ALTER TABLE %I.sessions RENAME CONSTRAINT %I TO %I','@schema_name@',pg_catalog.split_part(marker,':',3),'@lead_continuation@');
 END IF;
END
$identity_mfa_clock_lead_cutover$;
`

// RequireMFAClockLeadSessionSchema is the startup readiness check for a
// session schema that installs MFAClockLeadMigrationSource, with or without
// OAuth MFA: the validated clock-lead record and continuation checks and the
// guard must be the only record-binding and continuation checks installed,
// all three validated. Expression text and the marker digest are not
// compared, so a PostgreSQL major upgrade that deparses the predicate
// differently stays ready. Anything else is schema-incompatible
// (ForbiddenError). A clock lead stopped before its cutover is joined with
// ErrMFAClockLeadIncomplete; clock-lead clauses installed under another name
// or an incomplete clock-lead pair are joined with ErrMFAClockLeadReplaced.
// A failed read is UnavailableError. It reads
// catalog metadata only, through the borrowed pool within the caller's
// deadline. A schema that also installs OAuth MFA calls
// RequireOAuthMFASessionSchema as well.
func RequireMFAClockLeadSessionSchema(ctx context.Context, pool *database.Pool, schema string) error {
	if ctx == nil || pool == nil || !validSchema(schema) {
		return identity.InvalidInputError{Field: "session_mfa_clock_lead_schema"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	bounded, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	var ready bool
	// Only names and validation are checked here. The predicate digest in the
	// marker is checked by the migration stages; deparsed expression text can
	// change across PostgreSQL major versions, so readiness never compares it.
	err := pool.Raw().QueryRow(bounded, mfaClockLeadReadinessSQL, pgx.Identifier{schema}.Sanitize(), mfaClockLeadConstraint, mfaClockLeadContinuationConstraint, mfaClockLeadGuardConstraint).Scan(&ready)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return identity.UnavailableError{}
	}
	if err := mfaClockLeadIntact(ctx, bounded, pool, schema); err != nil {
		return err
	}
	if !ready {
		return identity.ForbiddenError{}
	}
	return nil
}

// mfaClockLeadReadinessSQL requires exactly the validated clock-lead record,
// continuation and guard checks among the record-binding and continuation
// checks. It reads names and validation only.
const mfaClockLeadReadinessSQL = `SELECT count(*) FILTER (WHERE c.conname IN ($2,$3,$4) AND c.convalidated)=3
 AND count(*) FILTER (WHERE c.conname LIKE 'session\_record\_binding%' OR c.conname LIKE 'session\_credential\_continuation%')=3
 FROM pg_catalog.pg_constraint c WHERE c.conrelid=($1||'.sessions')::pg_catalog.regclass AND c.contype='c'`
