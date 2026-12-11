package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSCIMStandalonePreparationProvenanceMigrationHistory(t *testing.T) {
	keys := RequestKeyMigrationSource{Base: MigrationSource{}, Version: 10}
	prepared := RequestKeyPreparationMigrationSource{Base: keys, Version: 11}
	base := SCIMStandalonePreparationDispositionMigrationSource{Base: prepared, Version: 12, ValidationVersion: 13}
	source := SCIMStandalonePreparationProvenanceMigrationSource{Base: base, Version: 14, ValidationVersion: 15, IndexVersion: 16}
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	steps, err := source.Load(t.Context())
	if err != nil || len(steps) != len(before)+3 || !slices.Equal(steps[:len(before)], before) {
		t.Fatal("provenance must retain the existing disposition history exactly", err)
	}
	for i, step := range steps[len(before):] {
		mode := migrations.TransactionModeDefault
		if i == 2 {
			mode = migrations.TransactionModeNone
		}
		if step.Version() != migrations.Version(14+i) || step.TransactionMode() != mode || step.DownSQL() != "" {
			t.Fatal("expected expansion, validation and a separate forward concurrent index")
		}
	}
	for _, invalid := range []SCIMStandalonePreparationProvenanceMigrationSource{
		{Base: prepared, Version: 14, ValidationVersion: 15, IndexVersion: 16},
		{Base: base, Version: 13, ValidationVersion: 15, IndexVersion: 16},
		{Base: base, Version: 14, ValidationVersion: 14, IndexVersion: 16},
		{Base: base, Version: 14, ValidationVersion: 15, IndexVersion: 15},
	} {
		if steps, err := invalid.Load(t.Context()); steps != nil || err == nil {
			t.Fatal("accepted missing disposition history or a conflicting version")
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if steps, err := source.Load(cancelled); steps != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled provenance source returned executable history", err)
	}
}
