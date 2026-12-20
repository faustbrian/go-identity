package postgres

import (
	"context"
	"errors"
	"testing"
)

func TestEmailVerificationHistoryMigrationPreservesBaseAndRejectsUnqualifiedHistory(t *testing.T) {
	ctx := context.Background()
	base := LifecyclePositionMigrationSource{Base: MigrationSource{}, Version: 10}
	previous, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source := EmailVerificationHistoryMigrationSource{Base: base, Version: 11}
	history, err := source.Load(ctx)
	if err != nil || len(history) != len(previous)+1 || history[len(previous)].DownSQL() != "" {
		t.Fatal("email history is not an additive forward-only expansion", err)
	}
	for index := range previous {
		if previous[index].Checksum() != history[index].Checksum() {
			t.Fatal("email expansion rewrote existing identifier or lifecycle history")
		}
	}
	for _, invalid := range []EmailVerificationHistoryMigrationSource{{}, {Base: base, Version: 10}, {Base: MigrationSource{}, Version: 11}} {
		if _, err := invalid.Load(ctx); err == nil {
			t.Fatal("missing lifecycle tracking or non-successor version qualified email history")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := source.Load(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal("email migration ignored caller cancellation", err)
	}
}
