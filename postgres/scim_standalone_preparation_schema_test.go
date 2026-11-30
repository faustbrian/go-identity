package postgres

import (
	"context"
	"errors"
	"testing"
)

func TestSCIMStandalonePreparationMigrationPreservesInstalledHistory(t *testing.T) {
	ctx := context.Background()
	requestKeys := RequestKeyMigrationSource{Base: MigrationSource{}, Version: 10}
	base := RequestKeyPreparationMigrationSource{Base: requestKeys, Version: 11}
	old, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source := SCIMStandalonePreparationDispositionMigrationSource{Base: base, Version: 12, ValidationVersion: 13}
	got, err := source.Load(ctx)
	if err != nil || len(got) != len(old)+2 {
		t.Fatal("expected separate forward schema and constraint validation migrations", err)
	}
	for i, before := range old {
		if got[i] != before {
			t.Fatal("existing migration history changed")
		}
	}
	if schema, validation := got[len(old)], got[len(old)+1]; schema.Version() != 12 || validation.Version() != 13 || schema.DownSQL() != "" || validation.DownSQL() != "" {
		t.Fatal("expected irreversible schema and validation in the requested order")
	}
	for _, invalid := range []SCIMStandalonePreparationDispositionMigrationSource{
		{Base: requestKeys, Version: 12, ValidationVersion: 13},
		{Base: base, Version: 11, ValidationVersion: 13},
		{Base: base, Version: 12, ValidationVersion: 12},
	} {
		if h, err := invalid.Load(ctx); err == nil || h != nil {
			t.Fatal("accepted absent preparation history or non-successor versions")
		}
	}
	cancelled, stop := context.WithCancel(ctx)
	stop()
	if h, err := source.Load(cancelled); !errors.Is(err, context.Canceled) || h != nil {
		t.Fatal("cancelled migration returned usable history", err)
	}
}
