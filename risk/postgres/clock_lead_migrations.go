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

// original is the replaced check's exact pg_get_constraintdef text. The
// installed checks are table constraints with generated names, so stages find
// them by definition; a missing, unvalidated or duplicated original fails the
// stage instead of dropping something else.
type clockLeadSwap struct {
	table, original, name, predicate, stagePrefix string
}

// clockLeadInterval is identity.MaximumStampLead as a PostgreSQL interval.
var clockLeadInterval = "interval '" + strconv.FormatInt(identity.MaximumStampLead.Microseconds(), 10) + " microseconds'"

func clockLeadMigrations(ctx context.Context, schema string, version migrations.Version, swap clockLeadSwap) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(schema) || version == 0 || version > migrations.Version(math.MaxInt64)-2 {
		return nil, identity.InvalidInputError{Field: "risk_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	table := pgx.Identifier{schema, swap.table}.Sanitize()
	predicate := strings.ReplaceAll(swap.predicate, "@lead@", clockLeadInterval)
	const lock = "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\n"
	find := "SELECT c.conname INTO STRICT original FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass('" + table + "') AND c.contype='c' AND c.convalidated AND pg_catalog.pg_get_constraintdef(c.oid)='" + swap.original + "';\n"
	block := func(action string) string {
		return "DO $identity_clock_lead$\nDECLARE original text;\nBEGIN\n" + find + action + "END\n$identity_clock_lead$;\n"
	}
	stages := []struct{ name, sql string }{
		{swap.stagePrefix + "_expand", lock + block("") + "ALTER TABLE " + table + " ADD CONSTRAINT " + swap.name + " CHECK(" + predicate + ") NOT VALID;\n"},
		{swap.stagePrefix + "_validate", lock + "ALTER TABLE " + table + " VALIDATE CONSTRAINT " + swap.name + ";\n"},
		{swap.stagePrefix + "_cutover", lock + block("EXECUTE pg_catalog.format('ALTER TABLE "+table+" DROP CONSTRAINT %I',original);\n")},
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
