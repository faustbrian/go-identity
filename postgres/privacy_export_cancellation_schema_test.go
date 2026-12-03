package postgres

import (
	"context"
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestPrivacyExportObjectCancellationMigrationPreservesHistoryAndBoundsObjects(t *testing.T) {
	base := privacyExportCancellationTestBase()
	installed, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := PrivacyExportObjectCancellationMigrationSource{Base: base, Version: 20, ValidationVersion: 21}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(installed)+2 {
		t.Fatal("cancellation bound did not append separate expansion and validation", err)
	}
	for i, previous := range installed {
		if history[i] != previous {
			t.Fatalf("installed migration %d changed", i)
		}
	}
	for i, want := range []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{20, "identity_privacy_export_object_cancellation", "SET LOCAL lock_timeout = '2s';\nALTER TABLE identity.privacy_export_objects\n ADD CONSTRAINT identity_privacy_export_object_cancellation_bound CHECK(worker_generation<=32) NOT VALID;"},
		{21, "identity_privacy_export_object_cancellation_validate", "SET LOCAL lock_timeout = '2s';\nALTER TABLE identity.privacy_export_objects VALIDATE CONSTRAINT identity_privacy_export_object_cancellation_bound;"},
	} {
		next := history[len(installed)+i]
		if next.Version() != want.version || next.Name() != want.name || next.UpSQL() != want.sql ||
			next.DownSQL() != "" || next.TransactionMode() != migrations.TransactionModeDefault {
			t.Fatal("cancellation migration lost its exact forward-only bounded expansion or separate validation")
		}
	}
	selectedAgain, err := base.Load(t.Context())
	if err != nil || len(selectedAgain) != len(installed) {
		t.Fatal("existing migration source gained an optional cancellation migration", err)
	}
	for i := range installed {
		if selectedAgain[i] != installed[i] {
			t.Fatalf("existing source changed migration %d", i)
		}
	}
	history[0] = history[len(installed)]
	again, err := source.Load(t.Context())
	if err != nil || again[0] != installed[0] {
		t.Fatal("caller mutation changed retained migration history", err)
	}
}

func TestPrivacyExportObjectCancellationMigrationRejectsInvalidComposition(t *testing.T) {
	base := privacyExportCancellationTestBase()
	installed, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	expandIndex, validateIndex := len(installed)-2, len(installed)-1
	var nilBase privacyExportCancellationTestSource
	for _, test := range []struct {
		name       string
		base       migrations.Source
		version    migrations.Version
		validation migrations.Version
	}{
		{"missing base", nil, 20, 21},
		{"typed nil base", nilBase, 20, 21},
		{"empty history", privacyExportCancellationTestHistory(nil), 20, 21},
		{"zero expansion version", base, 0, 21},
		{"reused expansion version", base, 19, 21},
		{"earlier expansion version", base, 18, 21},
		{"zero validation version", base, 20, 0},
		{"reused validation version", base, 20, 20},
		{"earlier validation version", base, 20, 19},
		{"validation exceeds SQL range", base, 20, migrations.Version(math.MaxInt64) + 1},
		{"expansion exceeds SQL range", base, migrations.Version(math.MaxInt64) + 1, migrations.Version(math.MaxInt64) + 2},
		{"missing publication expansion", privacyExportCancellationTestHistory(installed[validateIndex:]), 20, 21},
		{"missing publication validation", privacyExportCancellationTestHistory(installed[:validateIndex]), 20, 21},
		{"reordered history", privacyExportCancellationTestHistory([]migrations.Migration{installed[validateIndex], installed[expandIndex]}), 20, 21},
		{"zero migration", privacyExportCancellationTestHistory(append([]migrations.Migration{{}}, installed...)), 20, 21},
		{"duplicate migration version", privacyExportCancellationTestHistory(append([]migrations.Migration{installed[0]}, installed...)), 20, 21},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := PrivacyExportObjectCancellationMigrationSource{Base: test.base, Version: test.version, ValidationVersion: test.validation}
			if history, err := source.Load(t.Context()); history != nil || !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("invalid cancellation migration composition was accepted", err)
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
		{"changed publication expansion", expandIndex, privacyExportObjectPublicationSQL + "\nSELECT 1;", "", migrations.TransactionModeDefault},
		{"changed publication validation", validateIndex, privacyExportObjectPublicationValidateSQL + "\nSELECT 1;", "", migrations.TransactionModeDefault},
		{"publication expansion rollback", expandIndex, privacyExportObjectPublicationSQL, "SELECT 1;", migrations.TransactionModeDefault},
		{"publication validation rollback", validateIndex, privacyExportObjectPublicationValidateSQL, "SELECT 1;", migrations.TransactionModeDefault},
		{"nontransactional publication expansion", expandIndex, privacyExportObjectPublicationSQL, "", migrations.TransactionModeNone},
		{"nontransactional publication validation", validateIndex, privacyExportObjectPublicationValidateSQL, "", migrations.TransactionModeNone},
	} {
		t.Run(test.name, func(t *testing.T) {
			previous := installed[test.index]
			replacement, err := migrations.NewMigration(previous.Version(), previous.Name(), test.mode, test.upSQL, test.down)
			if err != nil {
				t.Fatal(err)
			}
			changed := append([]migrations.Migration(nil), installed...)
			changed[test.index] = replacement
			source := PrivacyExportObjectCancellationMigrationSource{Base: privacyExportCancellationTestHistory(changed), Version: 20, ValidationVersion: 21}
			if history, err := source.Load(t.Context()); history != nil || !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("changed publication predecessor was accepted", err)
			}
		})
	}
	t.Run("validation before expansion despite increasing versions", func(t *testing.T) {
		validation, err := migrations.NewMigration(18, "identity_privacy_export_object_publication_validate", migrations.TransactionModeDefault, privacyExportObjectPublicationValidateSQL, "")
		if err != nil {
			t.Fatal(err)
		}
		expansion, err := migrations.NewMigration(19, "identity_privacy_export_object_publication", migrations.TransactionModeDefault, privacyExportObjectPublicationSQL, "")
		if err != nil {
			t.Fatal(err)
		}
		source := PrivacyExportObjectCancellationMigrationSource{
			Base: privacyExportCancellationTestHistory([]migrations.Migration{validation, expansion}), Version: 20, ValidationVersion: 21,
		}
		if history, err := source.Load(t.Context()); history != nil || !errors.As(err, new(identity.InvalidInputError)) {
			t.Fatal("publication validation without an earlier exact expansion was accepted", err)
		}
	})
}

func TestPrivacyExportObjectCancellationMigrationPreservesErrorsAndBaseOwnership(t *testing.T) {
	installed, err := privacyExportCancellationTestBase().Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := PrivacyExportObjectCancellationMigrationSource{
		Base: privacyExportCancellationTestHistory(installed), Version: migrations.Version(math.MaxInt64) - 1, ValidationVersion: migrations.Version(math.MaxInt64),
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
	if installed[0] != first || history[len(installed)+1].Version() != migrations.Version(math.MaxInt64) {
		t.Fatal("base history ownership or maximum migration version changed")
	}
	baseFailure := errors.New("base failed")
	source.Base = privacyExportCancellationTestSource(func(context.Context) ([]migrations.Migration, error) {
		return nil, baseFailure
	})
	if history, err := source.Load(t.Context()); history != nil || !errors.Is(err, baseFailure) {
		t.Fatal("base failure lost", err)
	}
}

func privacyExportCancellationTestBase() migrations.Source {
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

type privacyExportCancellationTestSource func(context.Context) ([]migrations.Migration, error)

func (s privacyExportCancellationTestSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return s(ctx)
}

func privacyExportCancellationTestHistory(history []migrations.Migration) migrations.Source {
	return privacyExportCancellationTestSource(func(context.Context) ([]migrations.Migration, error) {
		return history, nil
	})
}
