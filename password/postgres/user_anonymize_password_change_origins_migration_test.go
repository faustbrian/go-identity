package passwordpostgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizePasswordChangeOriginsMigration(t *testing.T) {
	ctx := t.Context()
	for _, base := range []migrations.Source{
		MigrationSource{},
		UserAnonymizeMaterialMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42},
		UserAnonymizeConsumptionMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42},
	} {
		before, err := base.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		source := UserAnonymizePasswordChangeOriginsMigrationSource{Base: base, Version: 50}
		history, err := source.Load(ctx)
		if err != nil || len(history) != len(before)+1 || !reflect.DeepEqual(before, history[:len(before)]) {
			t.Fatal("index migration replaced authentic native history", err)
		}
		last := history[len(before)]
		if last.Version() != 50 || last.TransactionMode() != migrations.TransactionModeNone || last.DownSQL() != "" {
			t.Fatal("index build lost its nontransactional forward-only contract")
		}
		again, err := source.Load(ctx)
		if err != nil || !reflect.DeepEqual(history, again) {
			t.Fatal("index history changed on replay", err)
		}
		history[0] = migrations.Migration{}
		unchanged, err := base.Load(ctx)
		if err != nil || !reflect.DeepEqual(before, unchanged) {
			t.Fatal("history aliases predecessor storage", err)
		}
	}
	canonical, err := (MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	static := func(history []migrations.Migration) migrations.Source {
		return userAnonymizeMigrationHistory(func(context.Context) ([]migrations.Migration, error) { return history, nil })
	}
	changed := append([]migrations.Migration(nil), canonical...)
	changed[1], err = migrations.NewMigration(2, canonical[1].Name(), migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	partial, err := (UserAnonymizeMaterialMigrationSource{Base: MigrationSource{}, AddVersion: 40, ValidateVersion: 41, CutoverVersion: 42}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []UserAnonymizePasswordChangeOriginsMigrationSource{
		{}, {Base: MigrationSource{}, Version: 8}, {Base: static(changed), Version: 50},
		{Base: static(canonical[:1]), Version: 50}, {Base: static(partial[:len(partial)-1]), Version: 50},
	} {
		if got, err := source.Load(ctx); err == nil || got != nil {
			t.Fatal("invalid native index history was adopted")
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := (UserAnonymizePasswordChangeOriginsMigrationSource{Base: MigrationSource{}, Version: 50}).Load(canceled); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("index history swallowed cancellation", err)
	}
}
