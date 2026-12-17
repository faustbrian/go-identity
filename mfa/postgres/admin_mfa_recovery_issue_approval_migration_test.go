package mfapostgres

import (
	"context"
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestAdminMFARecoveryIssueApprovalMigrationSourceIsForwardOnlyAndCallerOwned(t *testing.T) {
	source := AdminMFARecoveryIssueApprovalMigrationSource{Version: 41}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 1 {
		t.Fatalf("expected one opt-in forward migration: %v", err)
	}
	step := history[0]
	if step.Version() != 41 || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
		t.Fatal("source changed allocated version or supplied destructive downgrade")
	}
	var zero migrations.Migration
	history[0] = zero
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 1 || again[0].Checksum() != step.Checksum() {
		t.Fatalf("caller mutation changed migration history: %v", err)
	}
}

func TestAdminMFARecoveryIssueApprovalMigrationSourceRejectsInvalidAllocation(t *testing.T) {
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1} {
		history, err := (AdminMFARecoveryIssueApprovalMigrationSource{Version: version}).Load(t.Context())
		var invalid identity.InvalidInputError
		if history != nil || !errors.As(err, &invalid) {
			t.Fatal("invalid allocation emitted migration history")
		}
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected without emitting history.
	if history, err := (AdminMFARecoveryIssueApprovalMigrationSource{Version: 41}).Load(nil); err == nil || history != nil {
		t.Fatal("nil context emitted history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := (AdminMFARecoveryIssueApprovalMigrationSource{Version: 41}).Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("canceled load emitted history or lost cancellation")
	}
}
