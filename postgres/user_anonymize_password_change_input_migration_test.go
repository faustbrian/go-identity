package postgres

import (
	"context"
	"slices"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestUserAnonymizePasswordChangeInputMigrationRetainsExactSharedPrefix(t *testing.T) {
	ctx := t.Context()
	base := RequestKeyPreparationMigrationSource{Base: RequestKeyMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	prefix := SCIMStandalonePreparationDispositionMigrationSource{Base: base, Version: 12, ValidationVersion: 13}
	old, err := prefix.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := (UserAnonymizePasswordChangeInputMigrationSource{Base: prefix, Version: 14}).Load(ctx)
	if err != nil || len(got) != len(old)+1 || !slices.Equal(got[:len(old)], old) || got[len(old)].Version() != 14 || got[len(old)].DownSQL() != "" {
		t.Fatal("password input disposition changed the installed shared history", err)
	}
	wrong := slices.Clone(old)
	wrong[len(wrong)-1], err = migrations.NewMigration(13, old[len(old)-1].Name(), migrations.TransactionModeDefault, "SELECT 1;", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, predecessor := range []migrations.Source{base,
		directoryUserImportTestSource(func(context.Context) ([]migrations.Migration, error) { return old[:len(old)-1], nil }),
		directoryUserImportTestSource(func(context.Context) ([]migrations.Migration, error) { return wrong, nil }),
	} {
		if h, err := (UserAnonymizePasswordChangeInputMigrationSource{Base: predecessor, Version: 14}).Load(ctx); err == nil || h != nil {
			t.Fatal("missing, partial or changed disposition history accepted")
		}
	}
}
