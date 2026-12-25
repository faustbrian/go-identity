package postgres

import (
	"context"
	"math"
	"strconv"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// CounterChargeClockLeadMigrationSource lets a counter charge record a
// preparation time that leads its database observation by up to
// identity.MaximumStampLead. risk.CounterCoordinator stamps prepared_at with
// the application clock, and the charge stamps observed_at with database time.
// The original CHECK(isfinite(prepared_at) AND prepared_at<=observed_at), which
// PostgreSQL named for the table, orders those two clocks, so it
// refuses a charge whenever the database clock trails the application clock.
// That denied password sign-in.
//
// Allocate Version..Version+2 after CounterMigrationSource. The three stages
// must commit separately: expand adds the replacement check NOT VALID, validate
// scans without an ACCESS EXCLUSIVE lock, and cutover drops the original check.
// The original check holds until cutover, so no stage admits a row that the
// previous stage refused, and no installed row is rewritten.
type CounterChargeClockLeadMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = CounterChargeClockLeadMigrationSource{}

// Load returns the three pure migration stages; invalid allocation or context
// returns no history.
func (s CounterChargeClockLeadMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return clockLeadMigrations(ctx, s.Schema, s.Version, clockLeadSwap{
		table:       "counter_charges",
		original:    "CHECK ((isfinite(prepared_at) AND (prepared_at <= observed_at)))",
		name:        "counter_charges_prepared_at_lead_check",
		predicate:   "isfinite(prepared_at) AND observed_at+@lead@>=prepared_at",
		stagePrefix: "identity_risk_counter_charge_clock_lead",
	})
}

// VelocityAttemptClockLeadMigrationSource lets a velocity attempt record a
// preparation time that leads its database recording time by up to
// identity.MaximumStampLead. The counter binding's PreparedAt is application
// time; recorded_at is the journal's clock_timestamp(). The original
// CHECK(isfinite(recorded_at) AND recorded_at>=prepared_at) orders those two
// clocks.
//
// Allocate Version..Version+2 after VelocityMigrationSource. The stages commit
// separately, exactly as for CounterChargeClockLeadMigrationSource.
type VelocityAttemptClockLeadMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = VelocityAttemptClockLeadMigrationSource{}

// Load returns the three pure migration stages; invalid allocation or context
// returns no history.
func (s VelocityAttemptClockLeadMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return clockLeadMigrations(ctx, s.Schema, s.Version, clockLeadSwap{
		table:       "velocity_attempts",
		original:    "CHECK ((isfinite(recorded_at) AND (recorded_at >= prepared_at)))",
		name:        "velocity_attempts_recorded_at_lead_check",
		predicate:   "isfinite(recorded_at) AND recorded_at+@lead@>=prepared_at",
		stagePrefix: "identity_risk_velocity_attempt_clock_lead",
	})
}

// IssuedEvidenceClockLeadMigrationSource lets an issued phone evidence row
// keep an expiry up to identity.MaximumStampLead beyond two minutes after its
// issued_at. issued_at is the executor's database time while the expiry
// derives from the application clock (at most two minutes after preparation),
// so the original CHECK(expires_at>issued_at AND
// expires_at-issued_at<=interval '2 minutes') refuses evidence at its full
// lifetime whenever the database clock trails the application clock.
//
// Allocate Version..Version+2 after MigrationSource. The stages commit
// separately, exactly as for CounterChargeClockLeadMigrationSource.
type IssuedEvidenceClockLeadMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = IssuedEvidenceClockLeadMigrationSource{}

// Load returns the three pure migration stages; invalid allocation or context
// returns no history.
func (s IssuedEvidenceClockLeadMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return clockLeadMigrations(ctx, s.Schema, s.Version, evidenceLifetimeSwap("issued_evidence", "identity_risk_issued_evidence_clock_lead"))
}

// CaptchaIssuedEvidenceClockLeadMigrationSource is the same swap for
// captcha_issued_evidence, whose issued_at is also database time and whose
// expiry derives from the application clock.
//
// Allocate Version..Version+2 after CaptchaMigrationSource. The stages commit
// separately, exactly as for CounterChargeClockLeadMigrationSource.
type CaptchaIssuedEvidenceClockLeadMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = CaptchaIssuedEvidenceClockLeadMigrationSource{}

// Load returns the three pure migration stages; invalid allocation or context
// returns no history.
func (s CaptchaIssuedEvidenceClockLeadMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return clockLeadMigrations(ctx, s.Schema, s.Version, evidenceLifetimeSwap("captcha_issued_evidence", "identity_risk_captcha_issued_evidence_clock_lead"))
}

// evidenceLifetimeSwap replaces an evidence table's two-minute lifetime CHECK
// with one that admits identity.MaximumStampLead beyond it, matching
// evidenceRecordCeiling.
func evidenceLifetimeSwap(table, stagePrefix string) clockLeadSwap {
	return clockLeadSwap{
		table:       table,
		original:    "CHECK (((expires_at > issued_at) AND ((expires_at - issued_at) <= '00:02:00'::interval)))",
		name:        table + "_lifetime_lead_check",
		predicate:   "expires_at>issued_at AND expires_at-issued_at<=interval '2 minutes'+@lead@",
		stagePrefix: stagePrefix,
	}
}

// original is the replaced check's exact pg_get_constraintdef text. The
// installed checks are table constraints with generated names, so stages find
// them by definition; a missing or unvalidated original, or more than one,
// fails the stage instead of dropping something else.
type clockLeadSwap struct {
	table, original, name, predicate, stagePrefix string
}

// clockLeadMarker prefixes the comment that binds a replacement check to the
// migration that added it. The digest of its expression follows for
// diagnosis only: ownership is read from the marker alone, because a
// PostgreSQL major upgrade may print the expression differently.
const clockLeadMarker = "identity.risk.clock-lead.v1:"

// clockLeadInterval is identity.MaximumStampLead as a PostgreSQL interval.
var clockLeadInterval = "interval '" + strconv.FormatInt(identity.MaximumStampLead.Microseconds(), 10) + " microseconds'"

// clockLeadMigrations returns three stages, each its own transaction with a 2s
// lock_timeout, so a stage fails rather than queueing behind a long
// transaction. Each stage is safe to rerun, as a runner recovering an
// unrecorded stage may do:
//
//   - expand adds the replacement CHECK NOT VALID while the original still
//     holds. ADD CONSTRAINT takes ACCESS EXCLUSIVE for the catalog change only
//     and scans nothing, and binds the replacement to this migration with a
//     comment starting with clockLeadMarker. When the bound replacement
//     already exists it does nothing; a same-named check without
//     the binding is foreign, and every stage refuses it with SQLSTATE 55000.
//   - validate runs VALIDATE CONSTRAINT, which scans under SHARE UPDATE
//     EXCLUSIVE and so allows concurrent reads and writes. Validating an
//     already validated constraint does nothing.
//   - cutover requires the validated replacement, then drops the original,
//     taking ACCESS EXCLUSIVE for the catalog change only. When the original is
//     already gone it does nothing.
//
// The original CHECK holds until cutover, so no stage admits a row the
// previous one refused, and no row is rewritten.
func clockLeadMigrations(ctx context.Context, schema string, version migrations.Version, swap clockLeadSwap) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(schema) || version == 0 || version > migrations.Version(math.MaxInt64)-2 {
		return nil, identity.InvalidInputError{Field: "risk_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	table := pgx.Identifier{schema, swap.table}.Sanitize()
	relation := "pg_catalog.to_regclass('" + table + "')"
	predicate := strings.ReplaceAll(swap.predicate, "@lead@", clockLeadInterval)
	const lock = "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\n"
	// originals counts the validated original CHECKs; replacement reports
	// whether the named replacement exists and whether it is validated.
	// owned reports whether the named replacement carries this source's
	// binding: a comment starting with clockLeadMarker, written when expand
	// added it. The marker alone decides, so a printing change after a major
	// upgrade cannot strand a rerun. A same-named check without it is foreign
	// and every stage refuses it instead of adopting it.
	declare := "DECLARE originals integer; original text; present boolean; validated boolean; owned boolean;\nBEGIN\n" +
		"SELECT count(*), min(c.conname) INTO originals, original FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.contype='c' AND c.convalidated AND pg_catalog.pg_get_constraintdef(c.oid)='" + strings.ReplaceAll(swap.original, "'", "''") + "';\n" +
		"SELECT count(*)=1, coalesce(bool_and(c.convalidated),false), coalesce(bool_and(pg_catalog.starts_with(pg_catalog.obj_description(c.oid,'pg_constraint'),'" + clockLeadMarker + "')),false) INTO present, validated, owned FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.contype='c' AND c.conname='" + swap.name + "';\n" +
		"IF originals>1 THEN RAISE EXCEPTION 'identity risk clock lead: more than one original check on %', '" + table + "'; END IF;\n" +
		"IF present AND NOT owned THEN RAISE EXCEPTION USING ERRCODE='55000', MESSAGE=pg_catalog.format('identity risk clock lead: %s on %s is not the check this migration installed', '" + swap.name + "', '" + table + "'); END IF;\n"
	block := func(body string) string {
		return "DO $identity_clock_lead$\n" + declare + body + "END\n$identity_clock_lead$;\n"
	}
	expand := block("IF NOT present THEN\n" +
		"IF originals<>1 THEN RAISE EXCEPTION 'identity risk clock lead: original check missing on %', '" + table + "'; END IF;\n" +
		"EXECUTE 'ALTER TABLE " + table + " ADD CONSTRAINT " + swap.name + " CHECK(" + strings.ReplaceAll(predicate, "'", "''") + ") NOT VALID';\n" +
		"EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT " + swap.name + " ON " + table + " IS %L', '" + clockLeadMarker + "' || (SELECT pg_catalog.md5(pg_catalog.pg_get_expr(c.conbin,c.conrelid)) FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.conname='" + swap.name + "'));\n" +
		"END IF;\n")
	validate := block("IF NOT present THEN RAISE EXCEPTION 'identity risk clock lead: replacement check missing on %', '" + table + "'; END IF;\n" +
		"EXECUTE 'ALTER TABLE " + table + " VALIDATE CONSTRAINT " + swap.name + "';\n")
	cutover := block("IF NOT present OR NOT validated THEN RAISE EXCEPTION 'identity risk clock lead: replacement check not validated on %', '" + table + "'; END IF;\n" +
		"IF originals=1 THEN EXECUTE pg_catalog.format('ALTER TABLE " + table + " DROP CONSTRAINT %I',original); END IF;\n")
	stages := []struct{ name, sql string }{
		{swap.stagePrefix + "_expand", lock + expand},
		{swap.stagePrefix + "_validate", lock + validate},
		{swap.stagePrefix + "_cutover", lock + cutover},
	}
	history := make([]migrations.Migration, 0, len(stages))
	for i, stage := range stages {
		migration, err := migrations.NewMigration(version+migrations.Version(i), stage.name, migrations.TransactionModeDefault, stage.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history = append(history, migration)
	}
	return history, nil
}
