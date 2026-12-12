package postgres

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSCIMStandalonePreparationLegacyPresenceMigrationHistory(t *testing.T) {
	keys := RequestKeyMigrationSource{Base: MigrationSource{}, Version: 10}
	prepared := RequestKeyPreparationMigrationSource{Base: keys, Version: 11}
	disposition := SCIMStandalonePreparationDispositionMigrationSource{Base: prepared, Version: 12, ValidationVersion: 13}
	base := SCIMStandalonePreparationProvenanceMigrationSource{Base: disposition, Version: 14, ValidationVersion: 15, IndexVersion: 16}
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := SCIMStandalonePreparationLegacyPresenceMigrationSource{Base: base, Version: 17}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(before)+1 || !slices.Equal(history[:len(before)], before) {
		t.Fatal("legacy access path must preserve all installed preparation/provenance history", err)
	}
	step := history[len(before)]
	if step.Version() != 17 || step.TransactionMode() != migrations.TransactionModeNone || step.DownSQL() != "" {
		t.Fatal("expected one forward-only nontransactional index step")
	}
	for _, invalid := range []SCIMStandalonePreparationLegacyPresenceMigrationSource{
		{Version: 17}, {Base: base}, {Base: base, Version: 16},
		{Base: base, Version: migrations.Version(math.MaxInt64) + 1},
		{Base: disposition, Version: 17}, {Base: MigrationSource{}, Version: 17},
		{Base: scimLegacyPresenceHistory(before[:len(before)-1]), Version: 17},
		{Base: source, Version: 18},
	} {
		if got, err := invalid.Load(t.Context()); err == nil || got != nil {
			t.Fatal("accepted missing native provenance history, duplicate selection or invalid version", err)
		}
	}
	changed := slices.Clone(before)
	old := changed[len(changed)-2]
	changed[len(changed)-2], err = migrations.NewMigration(old.Version(), old.Name(), old.TransactionMode(), old.UpSQL()+"\nSELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := (SCIMStandalonePreparationLegacyPresenceMigrationSource{Base: scimLegacyPresenceHistory(changed), Version: 17}).Load(t.Context()); err == nil || got != nil {
		t.Fatal("accepted altered committed provenance history", err)
	}
	history[0] = step
	if got, err := source.Load(t.Context()); err != nil || !slices.Equal(got[:len(before)], before) {
		t.Fatal("returned access-path history aliased its source", err)
	}
	if got, err := source.Load(nil); err == nil || got != nil {
		t.Fatal("nil context returned executable history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(ctx); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancelled access-path selection returned executable history", err)
	}
}

type scimLegacyPresenceHistory []migrations.Migration

func (s scimLegacyPresenceHistory) Load(context.Context) ([]migrations.Migration, error) {
	return slices.Clone(s), nil
}
