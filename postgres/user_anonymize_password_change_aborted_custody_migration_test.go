package postgres

import (
	"context"
	"slices"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestPasswordChangeAbortedCustodyMigrationPreservesExactHistory(t *testing.T) {
	var base historicalPhoneRetirementHistorySource
	for i, want := range passwordChangeAbortedCustodyPrerequisites() {
		m, err := migrations.NewMigration(migrations.Version(i+1), want.name, migrations.TransactionModeDefault, want.sql, "")
		if err != nil {
			t.Fatal(err)
		}
		base = append(base, m)
	}
	source := UserAnonymizePasswordChangeAbortedCustodyMigrationSource{Base: base, Version: 40, ValidationVersion: 41}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(base)+2 || !slices.Equal(base, history[:len(base)]) {
		t.Fatal("aborted custody changed predecessor history", err)
	}
	for _, step := range history[len(base):] {
		if step.DownSQL() != "" || step.TransactionMode() != migrations.TransactionModeDefault {
			t.Fatal("custody permitted reversal or nontransactional guard replacement")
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
			t.Fatal("changed native predecessor was accepted", i)
		}
		source.Base = append(slices.Clone(base[:i]), base[i+1:]...)
		if got, err := source.Load(t.Context()); err == nil || got != nil {
			t.Fatal("missing native predecessor was accepted", i)
		}
	}
	for _, source := range []UserAnonymizePasswordChangeAbortedCustodyMigrationSource{{}, {Base: base, Version: 1, ValidationVersion: 41}, {Base: base, Version: 40, ValidationVersion: 40}} {
		if got, err := source.Load(t.Context()); err == nil || got != nil {
			t.Fatal("invalid custody source produced executable history")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	source.Base = base
	if got, err := source.Load(ctx); err != context.Canceled || got != nil {
		t.Fatal("cancelled custody source produced executable history", err)
	}
}
