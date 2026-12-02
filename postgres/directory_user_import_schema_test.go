package postgres

import (
	"context"
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestDirectoryUserImportMigrationSourcePreservesInstalledHistory(t *testing.T) {
	base := StatusMigrationSource{Base: MigrationSource{}, Version: 20}
	installed, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := DirectoryUserImportMigrationSource{Base: base, Version: 21}
	history, err := source.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != len(installed)+1 {
		t.Fatalf("got %d migrations, want %d", len(history), len(installed)+1)
	}
	for i, previous := range installed {
		if history[i] != previous {
			t.Fatalf("installed migration %d changed", i)
		}
	}
	next := history[len(installed)]
	if next.Version() != 21 || next.Name() != "identity_directory_user_imports" {
		t.Fatal("import migration did not append at the allocated version")
	}
	if next.TransactionMode() != migrations.TransactionModeDefault || next.DownSQL() != "" {
		t.Fatal("import migration must be transactional and forward-only")
	}
	const expectedSQL = `SET LOCAL lock_timeout = '5s';
CREATE TABLE identity.directory_user_imports (
 tenant_id identity.directory_id NOT NULL,
 source_id identity.directory_id NOT NULL,
 external_id identity.directory_id NOT NULL,
 user_id identity.directory_id NOT NULL,
 source_version identity.version NOT NULL,
 source_state smallint NOT NULL CHECK (source_state IN (1,2)),
 PRIMARY KEY(tenant_id,source_id,external_id),
 UNIQUE(tenant_id,user_id),
 FOREIGN KEY(tenant_id,user_id) REFERENCES identity.users(tenant_id,user_id)
);
`
	if next.UpSQL() != expectedSQL {
		t.Fatal("import migration returned a different schema")
	}
	history[0] = next
	again, err := source.Load(t.Context())
	if err != nil || again[0] != installed[0] {
		t.Fatal("caller mutated installed migration history", err)
	}
}

func TestDirectoryUserImportMigrationSourceRejectsInvalidComposition(t *testing.T) {
	var nilBase directoryUserImportTestSource
	emptyBase := directoryUserImportTestSource(func(context.Context) ([]migrations.Migration, error) {
		return nil, nil
	})
	for _, test := range []struct {
		name   string
		source DirectoryUserImportMigrationSource
	}{
		{"missing base", DirectoryUserImportMigrationSource{Version: 10}},
		{"typed nil base", DirectoryUserImportMigrationSource{Base: nilBase, Version: 10}},
		{"empty history", DirectoryUserImportMigrationSource{Base: emptyBase, Version: 10}},
		{"zero version", DirectoryUserImportMigrationSource{Base: MigrationSource{}}},
		{"existing version", DirectoryUserImportMigrationSource{Base: MigrationSource{}, Version: 9}},
		{"earlier version", DirectoryUserImportMigrationSource{Base: MigrationSource{}, Version: 8}},
		{"version exceeds SQL range", DirectoryUserImportMigrationSource{Base: MigrationSource{}, Version: migrations.Version(math.MaxInt64) + 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			history, err := test.source.Load(t.Context())
			var invalid identity.InvalidInputError
			if history != nil || !errors.As(err, &invalid) {
				t.Fatalf("invalid composition returned history %v and error %v", history, err)
			}
		})
	}
}

func TestDirectoryUserImportMigrationSourcePreservesErrorsAndCancellation(t *testing.T) {
	source := DirectoryUserImportMigrationSource{Base: MigrationSource{}, Version: 10}
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context returned migration history")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled context lost its error or returned partial history", err)
	}
	baseFailure := errors.New("base migration source failed")
	source.Base = directoryUserImportTestSource(func(context.Context) ([]migrations.Migration, error) {
		return nil, baseFailure
	})
	if history, err := source.Load(t.Context()); !errors.Is(err, baseFailure) || history != nil {
		t.Fatal("base failure lost its error or returned partial history", err)
	}
}

func TestDirectoryUserImportMigrationSourceDoesNotAliasBaseHistory(t *testing.T) {
	installed, err := (MigrationSource{}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	original := installed[0]
	source := DirectoryUserImportMigrationSource{
		Base: directoryUserImportTestSource(func(context.Context) ([]migrations.Migration, error) {
			return installed, nil
		}),
		Version: migrations.Version(math.MaxInt64),
	}
	history, err := source.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	history[0] = history[len(installed)]
	if installed[0] != original {
		t.Fatal("caller mutated the base source's retained migration history")
	}
	if history[len(installed)].Version() != migrations.Version(math.MaxInt64) {
		t.Fatal("maximum supported SQL migration version was not preserved")
	}
}

type directoryUserImportTestSource func(context.Context) ([]migrations.Migration, error)

func (s directoryUserImportTestSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	return s(ctx)
}
