package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyExportWorkerMigrationPreservesJobHistory(t *testing.T) {
	ctx := t.Context()
	base := PrivacyExportJobMigrationSource{
		Base:    PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11},
		Version: 12,
	}
	source := PrivacyExportWorkerMigrationSource{Base: base, Version: 13, ValidationVersion: 14}
	old, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(old)+2 {
		t.Fatalf("expected the lease schema and a subsequent validation, got %d new migrations", len(got)-len(old))
	}
	for i, m := range old {
		if got[i].Version() != m.Version() || got[i].Name() != m.Name() || got[i].UpSQL() != m.UpSQL() || got[i].DownSQL() != m.DownSQL() {
			t.Fatal("worker schema changed immutable job history")
		}
	}
	if got[len(old)].Version() != 13 || got[len(old)+1].Version() != 14 || got[len(old)].DownSQL() != "" || got[len(old)+1].DownSQL() != "" {
		t.Fatal("lease custody must have ordered forward-only history")
	}
	for name, invalid := range map[string]PrivacyExportWorkerMigrationSource{
		"no job precursor": {Base: base.Base, Version: 13, ValidationVersion: 14},
		"reused precursor": {Base: base, Version: 12, ValidationVersion: 14},
		"same transaction": {Base: base, Version: 13, ValidationVersion: 13},
	} {
		t.Run(name, func(t *testing.T) {
			if history, err := invalid.Load(ctx); len(history) != 0 || !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatal("invalid worker history was accepted", err)
			}
		})
	}
}
