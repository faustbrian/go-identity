package mfapostgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestTrustedDeviceUseMigrationSeparatesExpandValidateCutover(t *testing.T) {
	source := TrustedDeviceUseMigrationSource{Version: 40}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 3 {
		t.Fatal("missing separate forward stages", err)
	}
	for i, step := range history {
		if step.Version() != migrations.Version(40+i) || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" || !strings.Contains(step.UpSQL(), "lock_timeout='2s'") {
			t.Fatal("unbounded or destructive migration")
		}
	}
	if !strings.Contains(history[0].UpSQL(), "NOT VALID") || strings.Contains(history[0].UpSQL(), "DROP CONSTRAINT") || !strings.Contains(history[1].UpSQL(), "VALIDATE CONSTRAINT") || !strings.Contains(history[2].UpSQL(), "DROP CONSTRAINT trusted_devices_issuing_purpose_check") {
		t.Fatal("old purpose protection removed before validation")
	}
	for _, source := range []TrustedDeviceUseMigrationSource{{}, {Version: migrations.Version(math.MaxInt64)}} {
		if got, err := source.Load(t.Context()); err == nil || got != nil {
			t.Fatal("invalid allocation admitted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(ctx); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancellation lost", err)
	}
}
