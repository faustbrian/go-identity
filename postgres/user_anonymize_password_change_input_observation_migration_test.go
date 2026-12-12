package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizePasswordChangeInputObservationMigration(t *testing.T) {
	base := RequestKeyPreparationMigrationSource{Base: RequestKeyMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	shared := SCIMStandalonePreparationDispositionMigrationSource{Base: base, Version: 12, ValidationVersion: 13}
	input := UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 14}
	before, err := input.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := UserAnonymizePasswordChangeInputObservationMigrationSource{Base: input, Version: 15, IndexVersion: 16}
	after, err := source.Load(t.Context())
	if err != nil || len(after) != len(before)+2 || !slices.Equal(after[:len(before)], before) {
		t.Fatal("observation rollout rewrote installed input history", err)
	}
	guard, index := after[len(before)], after[len(before)+1]
	if guard.TransactionMode() != migrations.TransactionModeDefault || index.TransactionMode() != migrations.TransactionModeNone || guard.DownSQL() != "" || index.DownSQL() != "" {
		t.Fatal("writer fence and concurrent read index were not separate forward-only phases")
	}
	for _, invalid := range []UserAnonymizePasswordChangeInputObservationMigrationSource{
		{}, {Base: input, Version: 14, IndexVersion: 16}, {Base: input, Version: 15, IndexVersion: 15},
		{Base: shared, Version: 15, IndexVersion: 16},
	} {
		if got, err := invalid.Load(t.Context()); err == nil || got != nil {
			t.Fatal("incomplete or non-successor input history accepted")
		}
	}
	changed := slices.Clone(before)
	changed[len(changed)-1], err = migrations.NewMigration(14, before[len(before)-1].Name(), migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	source.Base = directoryUserImportTestSource(func(context.Context) ([]migrations.Migration, error) { return changed, nil })
	if got, err := source.Load(t.Context()); err == nil || got != nil {
		t.Fatal("changed native input disposition history accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(ctx); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancelled migration returned history", err)
	}
}
