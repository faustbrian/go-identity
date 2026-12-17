package mfapostgres

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestAdminMFAResetApprovalMigrationSourceRetainsExactNativeMigration(t *testing.T) {
	for _, version := range []migrations.Version{41, migrations.Version(math.MaxInt64)} {
		source := AdminMFAResetApprovalMigrationSource{Version: version}
		history, err := source.Load(t.Context())
		if err != nil || len(history) != 1 {
			t.Fatalf("expected one opt-in migration: %v", err)
		}
		original, err := newAdminMFAResetApprovalMigration(version)
		if err != nil {
			t.Fatal(err)
		}
		step := history[0]
		if step.Checksum() != original.Checksum() || step.Version() != version || step.Name() != original.Name() || step.UpSQL() != original.UpSQL() || step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
			t.Fatal("source changed the existing immutable forward migration")
		}
		var absent migrations.Migration
		history[0] = absent
		again, err := source.Load(t.Context())
		if err != nil || len(again) != 1 || again[0].Checksum() != original.Checksum() {
			t.Fatalf("caller mutation changed subsequent migration history: %v", err)
		}
	}
}

func TestAdminMFAResetApprovalMigrationSourceRejectsInvalidAllocation(t *testing.T) {
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1, migrations.Version(math.MaxUint64)} {
		history, err := (AdminMFAResetApprovalMigrationSource{Version: version}).Load(t.Context())
		var invalid identity.InvalidInputError
		if history != nil || !errors.As(err, &invalid) || invalid.Field != "mfa_admin_reset_approval_migration" {
			t.Fatal("invalid allocation returned history or lost its native error")
		}
	}
	source := AdminMFAResetApprovalMigrationSource{Version: 41}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context returned history")
	}
}

func TestAdminMFAResetApprovalMigrationSourcePreservesCancellation(t *testing.T) {
	source := AdminMFAResetApprovalMigrationSource{Version: 41}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); history != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled load returned history or changed cancellation: %v", err)
	}
	expired, stop := context.WithDeadline(t.Context(), time.Time{})
	defer stop()
	if history, err := source.Load(expired); history != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired load returned history or changed deadline: %v", err)
	}
}
