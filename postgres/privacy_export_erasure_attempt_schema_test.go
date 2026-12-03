package postgres

import (
	"context"
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestPrivacyExportErasureAttemptMigrationPreservesSelectedHistory(t *testing.T) {
	base := privacyErasureAttemptTestBase()
	installed, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := PrivacyExportErasureAttemptMigrationSource{Base: base, Version: 20}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(installed)+1 {
		t.Fatal("attempt journal did not append one migration", err)
	}
	for i, previous := range installed {
		if history[i] != previous {
			t.Fatalf("installed migration %d changed", i)
		}
	}
	next := history[len(installed)]
	if next.Version() != 20 || next.Name() != "identity_privacy_export_erasure_attempts" ||
		next.TransactionMode() != migrations.TransactionModeDefault || next.DownSQL() != "" {
		t.Fatal("attempt journal must append the selected transactional forward-only version")
	}
	selectedAgain, err := base.Load(t.Context())
	if err != nil || len(selectedAgain) != len(installed) {
		t.Fatal("previously selected source gained an opt-in migration", err)
	}
	for i := range installed {
		if selectedAgain[i] != installed[i] {
			t.Fatalf("previous source changed migration %d", i)
		}
	}
	history[0] = next
	again, err := source.Load(t.Context())
	if err != nil || again[0] != installed[0] {
		t.Fatal("caller mutation changed migration history", err)
	}
}

func TestPrivacyExportErasureAttemptMigrationRejectsInvalidComposition(t *testing.T) {
	base := privacyErasureAttemptTestBase()
	installed, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	expandIndex, validateIndex := len(installed)-2, len(installed)-1
	var nilBase privacyErasureAttemptTestSource
	for _, test := range []struct {
		name    string
		base    migrations.Source
		version migrations.Version
	}{
		{"missing base", nil, 20},
		{"typed nil base", nilBase, 20},
		{"empty history", privacyErasureAttemptTestHistory(nil), 20},
		{"zero version", base, 0},
		{"reused version", base, 19},
		{"earlier version", base, 18},
		{"version exceeds SQL range", base, migrations.Version(math.MaxInt64) + 1},
		{"missing publication expansion", privacyErasureAttemptTestHistory(installed[validateIndex:]), 20},
		{"missing publication validation", privacyErasureAttemptTestHistory(installed[:validateIndex]), 20},
		{"validation precedes expansion", privacyErasureAttemptTestHistory([]migrations.Migration{installed[validateIndex], installed[expandIndex]}), 20},
		{"zero migration", privacyErasureAttemptTestHistory(append([]migrations.Migration{{}}, installed...)), 20},
		{"duplicate migration version", privacyErasureAttemptTestHistory(append([]migrations.Migration{installed[0]}, installed...)), 20},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := PrivacyExportErasureAttemptMigrationSource{Base: test.base, Version: test.version}
			if history, err := source.Load(t.Context()); history != nil || !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("invalid attempt journal composition was accepted", err)
			}
		})
	}

	for _, test := range []struct {
		name  string
		index int
		upSQL string
		down  string
		mode  migrations.TransactionMode
	}{
		{"changed expansion SQL", expandIndex, privacyExportObjectPublicationSQL + "\nSELECT 1;", "", migrations.TransactionModeDefault},
		{"changed validation SQL", validateIndex, privacyExportObjectPublicationValidateSQL + "\nSELECT 1;", "", migrations.TransactionModeDefault},
		{"expansion rollback", expandIndex, privacyExportObjectPublicationSQL, "SELECT 1;", migrations.TransactionModeDefault},
		{"validation rollback", validateIndex, privacyExportObjectPublicationValidateSQL, "SELECT 1;", migrations.TransactionModeDefault},
		{"nontransactional expansion", expandIndex, privacyExportObjectPublicationSQL, "", migrations.TransactionModeNone},
	} {
		t.Run(test.name, func(t *testing.T) {
			previous := installed[test.index]
			replacement, err := migrations.NewMigration(previous.Version(), previous.Name(), test.mode, test.upSQL, test.down)
			if err != nil {
				t.Fatal(err)
			}
			changed := append([]migrations.Migration(nil), installed...)
			changed[test.index] = replacement
			source := PrivacyExportErasureAttemptMigrationSource{Base: privacyErasureAttemptTestHistory(changed), Version: 20}
			if history, err := source.Load(t.Context()); history != nil || !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("changed publication predecessor was accepted", err)
			}
		})
	}
}

func TestPrivacyExportErasureAttemptMigrationPreservesErrorsAndBaseOwnership(t *testing.T) {
	base := privacyErasureAttemptTestBase()
	installed, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := PrivacyExportErasureAttemptMigrationSource{
		Base: privacyErasureAttemptTestHistory(installed), Version: migrations.Version(math.MaxInt64),
	}
	if history, err := source.Load(nil); history != nil || !errors.As(err, new(identity.InvalidInputError)) {
		t.Fatal("nil context admitted", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); history != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	history, err := source.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	first := installed[0]
	history[0] = history[len(installed)]
	if installed[0] != first || history[len(installed)].Version() != migrations.Version(math.MaxInt64) {
		t.Fatal("base history ownership or maximum migration version changed")
	}
	baseFailure := errors.New("base failed")
	source.Base = privacyErasureAttemptTestSource(func(context.Context) ([]migrations.Migration, error) {
		return nil, baseFailure
	})
	if history, err := source.Load(t.Context()); history != nil || !errors.Is(err, baseFailure) {
		t.Fatal("base failure lost", err)
	}
}

func privacyErasureAttemptTestBase() migrations.Source {
	jobs := PrivacyExportJobMigrationSource{
		Base: PrivacyExportMigrationSource{
			Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11,
		}, Version: 12,
	}
	worker := PrivacyExportWorkerMigrationSource{Base: jobs, Version: 13, ValidationVersion: 14}
	objects := PrivacyExportObjectMigrationSource{Base: worker, Version: 15}
	seal := PrivacyExportObjectSealMigrationSource{Base: objects, Version: 16, ValidationVersion: 17}
	return PrivacyExportObjectPublicationMigrationSource{Base: seal, Version: 18, ValidationVersion: 19}
}

type privacyErasureAttemptTestSource func(context.Context) ([]migrations.Migration, error)

func (s privacyErasureAttemptTestSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return s(ctx)
}

func privacyErasureAttemptTestHistory(history []migrations.Migration) migrations.Source {
	return privacyErasureAttemptTestSource(func(context.Context) ([]migrations.Migration, error) {
		return history, nil
	})
}
