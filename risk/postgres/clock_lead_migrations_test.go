package postgres

import (
	"context"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestClockLeadMigrationsSwapConstraintInSeparateStages(t *testing.T) {
	for name, source := range map[string]migrations.Source{
		"counter charges":   CounterChargeClockLeadMigrationSource{Schema: "risk_store", Version: 80},
		"velocity attempts": VelocityAttemptClockLeadMigrationSource{Schema: "risk_store", Version: 80},
	} {
		history, err := source.Load(context.Background())
		if err != nil || len(history) != 3 {
			t.Fatal(name, err, len(history))
		}
		want := []string{"ADD CONSTRAINT", "VALIDATE CONSTRAINT", "DROP CONSTRAINT"}
		for i, m := range history {
			sql := m.UpSQL()
			if m.Version() != migrations.Version(80+i) || !strings.Contains(sql, want[i]) || !strings.Contains(sql, "lock_timeout") {
				t.Fatal(name, "stage", i, sql)
			}
		}
		if add := history[0].UpSQL(); !strings.Contains(add, "+interval '5000000 microseconds'>=prepared_at") || !strings.Contains(add, "NOT VALID") {
			t.Fatal(name, "replacement is not the stamp-lead check", add)
		}
	}
	for _, invalid := range []migrations.Source{
		CounterChargeClockLeadMigrationSource{Schema: "risk_store"},
		CounterChargeClockLeadMigrationSource{Schema: "bad schema", Version: 1},
		VelocityAttemptClockLeadMigrationSource{Schema: "risk_store"},
	} {
		if _, err := invalid.Load(context.Background()); err == nil {
			t.Fatal("invalid allocation accepted", invalid)
		}
	}
}
