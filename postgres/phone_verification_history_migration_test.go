package postgres

import (
	"context"
	"errors"
	"testing"
)

func TestPhoneVerificationHistoryMigrationPreservesBaseAndRejectsUnqualifiedHistory(t *testing.T) {
	ctx := context.Background()
	base := LifecyclePositionMigrationSource{Base: MigrationSource{}, Version: 10}
	previous, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source := PhoneVerificationHistoryMigrationSource{Base: base, Version: 11}
	history, err := source.Load(ctx)
	if err != nil || len(history) != len(previous)+1 || history[len(previous)].DownSQL() != "" {
		t.Fatal("phone history is not an additive forward-only expansion", err)
	}
	for index := range previous {
		if previous[index].Checksum() != history[index].Checksum() {
			t.Fatal("phone expansion rewrote existing identifier or lifecycle history")
		}
	}
	for _, invalid := range []PhoneVerificationHistoryMigrationSource{{}, {Base: base, Version: 10}, {Base: MigrationSource{}, Version: 11}} {
		if _, err := invalid.Load(ctx); err == nil {
			t.Fatal("missing lifecycle tracking or non-successor version qualified phone history")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := source.Load(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal("phone migration ignored caller cancellation", err)
	}
}
