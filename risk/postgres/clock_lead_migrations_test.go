package postgres

import (
	"context"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestClockLeadMigrationsSwapConstraintInSeparateStages(t *testing.T) {
	for name, tc := range map[string]struct {
		source    migrations.Source
		predicate string
	}{
		"counter charges":         {CounterChargeClockLeadMigrationSource{Schema: "risk_store", Version: 80}, "observed_at+interval ''5000000 microseconds''>=prepared_at"},
		"velocity attempts":       {VelocityAttemptClockLeadMigrationSource{Schema: "risk_store", Version: 80}, "recorded_at+interval ''5000000 microseconds''>=prepared_at"},
		"issued evidence":         {IssuedEvidenceClockLeadMigrationSource{Schema: "risk_store", Version: 80}, "expires_at-issued_at<=interval ''2 minutes''+interval ''5000000 microseconds''"},
		"captcha issued evidence": {CaptchaIssuedEvidenceClockLeadMigrationSource{Schema: "risk_store", Version: 80}, "expires_at-issued_at<=interval ''2 minutes''+interval ''5000000 microseconds''"},
	} {
		history, err := tc.source.Load(context.Background())
		if err != nil || len(history) != 3 {
			t.Fatal(name, err, len(history))
		}
		want := []string{"ADD CONSTRAINT", "VALIDATE CONSTRAINT", "DROP CONSTRAINT"}
		for i, m := range history {
			sql := m.UpSQL()
			if m.Version() != migrations.Version(80+i) || !strings.Contains(sql, want[i]) || !strings.Contains(sql, "SET LOCAL lock_timeout = '2s'") || m.TransactionMode() != migrations.TransactionModeDefault {
				t.Fatal(name, "stage", i, sql)
			}
		}
		add, cutover := history[0].UpSQL(), history[2].UpSQL()
		if !strings.Contains(add, tc.predicate) || !strings.Contains(add, ") NOT VALID'") || !strings.Contains(add, "IF NOT present THEN") {
			t.Fatal(name, "expand is not the rerunnable stamp-lead check", add)
		}
		if !strings.Contains(cutover, "IF NOT present OR NOT validated THEN RAISE") || !strings.Contains(cutover, "IF originals=1 THEN EXECUTE") {
			t.Fatal(name, "cutover does not require the validated replacement or is not rerunnable", cutover)
		}
	}
	for _, invalid := range []migrations.Source{
		CounterChargeClockLeadMigrationSource{Schema: "risk_store"},
		CounterChargeClockLeadMigrationSource{Schema: "bad schema", Version: 1},
		VelocityAttemptClockLeadMigrationSource{Schema: "risk_store"},
		IssuedEvidenceClockLeadMigrationSource{Schema: "risk_store"},
		CaptchaIssuedEvidenceClockLeadMigrationSource{Schema: "bad schema", Version: 1},
	} {
		if _, err := invalid.Load(context.Background()); err == nil {
			t.Fatal("invalid allocation accepted", invalid)
		}
	}
}
