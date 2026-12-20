package postgres

import (
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestEmailDeliveryMetadataIndexRequiresAuthenticRetainedStatusHistory(t *testing.T) {
	base := MigrationSource{Base: kernel.MigrationSource{}, Version: 10, WorkerVersion: 11, PolicyVersion: 12, KeyedVersion: 13, StateVersion: 14}
	previous, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := EmailMetadataExportIndexMigrationSource{Base: base, Version: 15}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != len(previous)+1 {
		t.Fatal("retained metadata index is not additive", err)
	}
	for i := range previous {
		if previous[i].Checksum() != history[i].Checksum() {
			t.Fatal("metadata index rewrote installed delivery history")
		}
	}
	last := history[len(history)-1]
	if last.TransactionMode() != migrations.TransactionModeNone || last.DownSQL() != "" {
		t.Fatal("concurrent retained metadata index lost forward-only transaction contract")
	}
	for _, invalid := range []EmailMetadataExportIndexMigrationSource{{}, {Base: kernel.MigrationSource{}, Version: 15}, {Base: base, Version: 14}} {
		if _, err := invalid.Load(t.Context()); err == nil {
			t.Fatal("missing original status history qualified metadata export")
		}
	}
}

func TestEmailDeliveryMetadataIndexRejectsTypedNilBase(t *testing.T) {
	var base *kernel.MigrationSource
	if _, err := (EmailMetadataExportIndexMigrationSource{Base: base, Version: 15}).Load(t.Context()); err == nil {
		t.Fatal("nil original migration owner admitted")
	}
}
