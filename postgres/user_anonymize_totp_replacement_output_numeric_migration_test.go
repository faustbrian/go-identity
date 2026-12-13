package postgres

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizeTOTPReplacementOutputNumericMigrationRejectsInvalidAllocation(t *testing.T) {
	for _, source := range []UserAnonymizeTOTPReplacementOutputNumericMigrationSource{
		{}, {Version: 4, ValidationVersion: 4}, {Version: 4, ValidationVersion: 3},
		{Version: 4, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		history, err := source.Load(t.Context())
		invalid, ok := errors.AsType[identity.InvalidInputError](err)
		if !ok || invalid.Field != "user_anonymize_totp_replacement_output_numeric_migration" || history != nil {
			t.Fatal("invalid allocation returned numeric migration history", err)
		}
	}
	source := UserAnonymizeTOTPReplacementOutputNumericMigrationSource{Version: math.MaxInt64 - 1, ValidationVersion: math.MaxInt64}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context returned numeric migration history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("canceled migration returned history", err)
	}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 || history[0].Version() != source.Version || history[1].Version() != source.ValidationVersion {
		t.Fatal("valid upper allocation lost separate migration steps", err)
	}
	for _, step := range history {
		if step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
			t.Fatal("numeric marker history lost transactional forward-only custody")
		}
	}
}

func TestUserAnonymizeTOTPReplacementOutputNumericMigrationRetainsOriginalLedgerHistory(t *testing.T) {
	original := UserAnonymizeTOTPReplacementOutputMigrationSource{Version: 22, ValidationVersion: 23}
	published, err := original.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	numeric, err := (UserAnonymizeTOTPReplacementOutputNumericMigrationSource{Version: 22, ValidationVersion: 23}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"identity_totp_replacement_output_numeric_disposition", "identity_totp_replacement_output_numeric_disposition_validate"} {
		if numeric[i].Name() != name || numeric[i].Name() == published[i].Name() || numeric[i].Checksum() == published[i].Checksum() {
			t.Fatal("installation alternatives reused published migration identity")
		}
	}
	for _, applied := range []int{1, 2} {
		records := make([]migrations.Record, applied)
		for i := range records {
			step := published[i]
			records[i], err = migrations.NewRecord(migrations.RecordKindMigration, step.Version(), step.Name(), step.Checksum(), time.Unix(1, 0), 0, false)
			if err != nil {
				t.Fatal(err)
			}
		}
		plan, err := migrations.PlanUp(published, records)
		if err != nil || len(plan.Steps()) != len(published)-applied {
			t.Fatal("original applied/partially applied history cannot resume unchanged", err)
		}
		if _, err := migrations.PlanUp(numeric, records); !errors.Is(err, migrations.ErrRenamedMigration) {
			t.Fatal("numeric alternative replaced an applied original ledger entry", err)
		}
	}
	if reloaded, err := original.Load(t.Context()); err != nil || !slices.Equal(published, reloaded) {
		t.Fatal("selecting numeric installation mutated published original history", err)
	}
	if plan, err := migrations.PlanUp(numeric, nil); err != nil || len(plan.Steps()) != 2 {
		t.Fatal("never-applied ledger cannot select numeric installation", err)
	}
}
