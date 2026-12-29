package postgres

import (
	"strings"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestEmailExportSubjectIndexIsAdditiveAndConcurrent(t *testing.T) {
	base := MigrationSource{Base: kernel.MigrationSource{}, Version: 10, WorkerVersion: 11, PolicyVersion: 12, KeyedVersion: 13, StateVersion: 14}
	previous, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	history, err := (EmailExportSubjectIndexMigrationSource{Base: base, Version: 15}).Load(t.Context())
	if err != nil || len(history) != len(previous)+1 {
		t.Fatal("export subject index is not additive", err)
	}
	for i := range previous {
		if previous[i].Checksum() != history[i].Checksum() {
			t.Fatal("export subject index rewrote installed delivery history")
		}
	}
	last := history[len(history)-1]
	if last.TransactionMode() != migrations.TransactionModeNone || last.DownSQL() != "" || !strings.HasPrefix(last.UpSQL(), "CREATE INDEX CONCURRENTLY identity_delivery_export_subject") || strings.Contains(last.UpSQL(), "purpose") {
		t.Fatal("export subject index lost its concurrent, purpose-free shape")
	}
	var nilBase *kernel.MigrationSource
	for _, invalid := range []EmailExportSubjectIndexMigrationSource{{}, {Base: kernel.MigrationSource{}, Version: 15}, {Base: base, Version: 14}, {Base: nilBase, Version: 15}} {
		if _, err := invalid.Load(t.Context()); err == nil {
			t.Fatal("export subject index admitted without the status history")
		}
	}
}
