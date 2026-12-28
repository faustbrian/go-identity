package reference

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// Whatever legacy prefix a database holds, the resolved history never plans
// a legacy whole-predicate step: every step left to run is composing or an
// unchanged validation.
func TestPasswordOutputLegacyStepsAreNeverPlanned(t *testing.T) {
	ctx := context.Background()
	var canonical []migrations.Migration
	for _, s := range []migrations.Source{
		kernel.UserAnonymizeSignupOutputMigrationSource{Version: 1, ValidationVersion: 2},
		kernel.UserAnonymizePasswordChangeOutputMigrationSource{Version: 3, ValidationVersion: 4},
		kernel.UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 5, ValidationVersion: 6},
		kernel.UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 7, ValidationVersion: 8},
	} {
		pair, err := s.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		canonical = append(canonical, pair...)
	}
	legacy, err := kernel.UserAnonymizePasswordOutputLegacyLedger(ctx)
	if err != nil {
		t.Fatal(err)
	}
	variants, err := passwordOutputLegacyVariants(ctx, canonical)
	if err != nil || len(variants) != 4 {
		t.Fatal(len(variants), err)
	}
	h := migrationHistory{namespace: "identity_user_anonymization_password_outputs", history: canonical, variants: variants}
	for n := 0; n <= len(legacy); n++ {
		records := make([]migrations.Record, 0, n)
		for i, step := range legacy[:n] {
			r, err := migrations.NewRecord(migrations.RecordKindMigration, step.Version(), step.Name(), step.Checksum(), time.Unix(int64(i+1), 0), time.Second, false)
			if err != nil {
				t.Fatal(err)
			}
			records = append(records, r)
		}
		resolved := h.resolve(records)
		plan, err := migrations.PlanUp(resolved.history, records)
		if err != nil {
			t.Fatal("a database holding the first", n, "legacy steps cannot plan", err)
		}
		for _, step := range plan.Steps() {
			for _, old := range legacy {
				if step.Migration().Name() == old.Name() && step.Migration().Checksum() == old.Checksum() && !strings.HasSuffix(old.Name(), "_validate") {
					t.Fatal("a legacy whole-predicate step was planned", n, old.Name())
				}
			}
		}
	}
}

// The legacy ledger reaches no planner or runner: Reference references it
// only to build accepted variants.
func TestPasswordOutputLegacyLedgerOnlyBuildsVariants(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(body), "\n") {
			if strings.Contains(line, "UserAnonymizePasswordOutputLegacyLedger(") && !strings.Contains(line, "legacy, err := kernel.UserAnonymizePasswordOutputLegacyLedger(ctx)") {
				t.Fatal("the legacy ledger is used outside variant construction", file, line)
			}
		}
		if strings.Count(string(body), "UserAnonymizePasswordOutputLegacyLedger(") > 1 {
			t.Fatal("the legacy ledger has more than one Reference caller", file)
		}
	}
}
