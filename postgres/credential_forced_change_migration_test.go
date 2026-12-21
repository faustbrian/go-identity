package postgres

import (
	"context"
	"errors"
	"testing"
)

func TestCredentialForcedChangeExpansionPreservesInstalledHistory(t *testing.T) {
	ctx := t.Context()
	base := MigrationSource{}
	previous, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source := CredentialForcedChangeMigrationSource{Base: base, Version: 100}
	next, err := source.Load(ctx)
	if err != nil || len(next) != len(previous)+1 {
		t.Fatal("forced-change expansion must append to installed history", err)
	}
	for i, old := range previous {
		if old.Version() != next[i].Version() || old.Checksum() != next[i].Checksum() {
			t.Fatal("forced-change expansion changed legacy migration bytes")
		}
	}
	if next[len(previous)].DownSQL() != "" {
		t.Fatal("reversing schema must not discard a required password change")
	}
	source.Version = previous[len(previous)-1].Version()
	if _, err := source.Load(ctx); err == nil {
		t.Fatal("forced-change expansion reused installed version")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	source.Version = 100
	if _, err := source.Load(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("forced-change expansion lost cancellation")
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if _, err := source.Load(nil); err == nil {
		t.Fatal("forced-change expansion accepted missing context")
	}
}
