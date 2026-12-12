package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestTrustedDeviceCompletionMigrationPreservesSelectedIssuanceHistory(t *testing.T) {
	source := TrustedDeviceCompletionMigrationSource{Schema: "session_store", PreviousConstraint: "session_issuances_purpose_v6", Version: 90}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 3 {
		t.Fatal("missing separate forward stages", err)
	}
	for i, step := range history {
		if step.Version() != migrations.Version(90+i) || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" || strings.Contains(step.UpSQL(), "@") || !strings.Contains(step.UpSQL(), "lock_timeout='2s'") {
			t.Fatal("unresolved, unbounded or destructive migration")
		}
	}
	if !strings.Contains(history[0].UpSQL(), "pg_catalog.pg_get_expr") || !strings.Contains(history[0].UpSQL(), "NOT VALID") || strings.Contains(history[0].UpSQL(), "DROP CONSTRAINT") || !strings.Contains(history[1].UpSQL(), "VALIDATE CONSTRAINT") || !strings.Contains(history[2].UpSQL(), "DROP CONSTRAINT session_issuances_purpose_v6") {
		t.Fatal("selected purpose predicate lost or removed before validation")
	}
	for _, change := range []func(*TrustedDeviceCompletionMigrationSource){func(s *TrustedDeviceCompletionMigrationSource) { s.Schema = "public" }, func(s *TrustedDeviceCompletionMigrationSource) { s.Version = 0 }, func(s *TrustedDeviceCompletionMigrationSource) { s.PreviousConstraint = "unmanaged" }} {
		invalid := source
		change(&invalid)
		if got, err := invalid.Load(t.Context()); err == nil || got != nil {
			t.Fatal("unknown history admitted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := source.Load(ctx); !errors.Is(err, context.Canceled) || got != nil {
		t.Fatal("cancellation lost", err)
	}
}
