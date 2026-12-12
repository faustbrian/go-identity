package postgres

import (
	"context"
	"errors"
	"slices"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func passwordChangeRetirementHistory(t *testing.T) historicalPhoneRetirementHistorySource {
	t.Helper()
	var out historicalPhoneRetirementHistorySource
	for i, step := range passwordChangeRetirementPrerequisites() {
		m, err := migrations.NewMigration(migrations.Version(i+1), step.name, migrations.TransactionModeDefault, step.sql, "")
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func TestUserAnonymizePasswordChangeUnclaimedInputRetirementMigrationHistory(t *testing.T) {
	base := passwordChangeRetirementHistory(t)
	source := UserAnonymizePasswordChangeUnclaimedInputRetirementMigrationSource{Base: base, Version: 40, ValidationVersion: 41}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(base)+2 || !slices.Equal(history[:len(base)], base) {
		t.Fatal("retirement replaced required predecessor history", err)
	}
	for _, m := range history[len(base):] {
		if m.DownSQL() != "" || m.TransactionMode() != migrations.TransactionModeDefault {
			t.Fatal("retirement permitted destructive downgrade or nontransactional guards")
		}
	}
	for i := range base {
		changed := slices.Clone(base)
		m := changed[i]
		changed[i], err = migrations.NewMigration(m.Version(), m.Name(), m.TransactionMode(), m.UpSQL()+"\nSELECT 1;", "")
		if err != nil {
			t.Fatal(err)
		}
		source.Base = changed
		if got, err := source.Load(t.Context()); err == nil || got != nil {
			t.Fatal("changed native predecessor was adopted", i)
		}
		source.Base = append(slices.Clone(base[:i]), base[i+1:]...)
		if got, err := source.Load(t.Context()); err == nil || got != nil {
			t.Fatal("missing native predecessor produced executable retirement", i)
		}
	}
	for _, invalid := range []UserAnonymizePasswordChangeUnclaimedInputRetirementMigrationSource{
		{}, {Base: base, Version: 1, ValidationVersion: 41}, {Base: base, Version: 40, ValidationVersion: 40},
	} {
		if got, err := invalid.Load(t.Context()); err == nil || got != nil {
			t.Fatal("invalid retirement source produced history")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	source.Base = base
	if got, err := source.Load(ctx); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancelled retirement source produced history", err)
	}
}
