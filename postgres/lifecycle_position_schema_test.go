package postgres

import (
	"context"
	"errors"
	"testing"
)

func TestLifecyclePositionMigrationPreservesAppliedHistory(t *testing.T) {
	ctx := context.Background()
	base := MigrationSource{}
	previous, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source := LifecyclePositionMigrationSource{Base: base, Version: 10}
	history, err := source.Load(ctx)
	if err != nil || len(history) != len(previous)+1 {
		t.Fatal("missing additive lifecycle migration", err)
	}
	for i, old := range previous {
		if old.Checksum() != history[i].Checksum() {
			t.Fatal("previously applied migration changed")
		}
	}
	added := history[len(history)-1]
	if added.Version() != 10 || added.DownSQL() != "" {
		t.Fatal("position migration can overwrite or reverse retained history")
	}
	if _, err := (LifecyclePositionMigrationSource{Base: base, Version: 9}).Load(ctx); err == nil {
		t.Fatal("non-successor version was accepted")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := source.Load(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal("migration ignored cancellation", err)
	}
}
