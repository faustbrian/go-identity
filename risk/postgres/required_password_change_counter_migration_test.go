package postgres

import (
	"context"
	"errors"
	"testing"
)

func TestRequiredPasswordChangeCounterExpansionKeepsIndependentForwardSteps(t *testing.T) {
	source := RequiredPasswordChangeCounterMigrationSource{Schema: "risk_store", WindowsVersion: 100, SnapshotsVersion: 101}
	steps, err := source.Load(t.Context())
	if err != nil || len(steps) != 2 || steps[0].Version() != 100 || steps[1].Version() != 101 || steps[0].DownSQL() != "" || steps[1].DownSQL() != "" {
		t.Fatal("selected expansion did not retain two allocated forward steps", err)
	}
	source.SnapshotsVersion = source.WindowsVersion
	if _, err := source.Load(t.Context()); err == nil {
		t.Fatal("selected expansion reused a migration version")
	}
	source.SnapshotsVersion = 101
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("migration expansion lost cancellation")
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if _, err := source.Load(nil); err == nil {
		t.Fatal("migration accepted absent context")
	}
}
