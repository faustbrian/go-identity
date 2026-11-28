package impersonationpostgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestDirectStartMigrationPreservesPublishedHistory(t *testing.T) {
	prefix, err := (ConfigurableQuorumLifecycleMigrationSource{}).Load(t.Context())
	if err != nil || len(prefix) != 11 {
		t.Fatal("load v1-v11 predecessor", err)
	}
	var source migrations.Source = DirectStartMigrationSource{}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 12 {
		t.Fatal("direct start must append exactly v12", err)
	}
	for i := range prefix {
		if history[i] != prefix[i] {
			t.Fatal("direct start rewrote published history", i+1)
		}
	}
	step := history[11]
	if step.Version() != 12 || step.Name() != "identity_impersonation_direct_start" || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
		t.Fatal("direct start changed its maintenance identity or forward-only atomic contract")
	}
	if !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout = '5s';\n") {
		t.Fatal("maintenance DDL lacks bounded lock acquisition")
	}
	history[0], history[11] = migrations.Migration{}, migrations.Migration{}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 12 || again[0] != prefix[0] || again[11] != step {
		t.Fatal("direct start history aliases caller storage or has unstable SQL", err)
	}
}

func TestDirectStartMigrationRetainsExistingAuthorities(t *testing.T) {
	history, err := (DirectStartMigrationSource{}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	sql := history[11].UpSQL()
	for _, forbidden := range []string{
		"CREATE TABLE", "CREATE SCHEMA", "ADD COLUMN", "DROP TABLE", "DROP COLUMN",
		"DROP TRIGGER", "DISABLE TRIGGER", "DROP FUNCTION", "CASCADE", "DROP CONSTRAINT IF EXISTS", "ADD CONSTRAINT IF NOT EXISTS",
		"UPDATE identity_impersonation", "INSERT INTO", "DELETE FROM", "TRUNCATE",
		"ALTER TABLE identity_impersonation.revocations", "ALTER TABLE identity_impersonation.denials",
		"ALTER TABLE identity_impersonation.stops", "ALTER TABLE identity_impersonation.stop_proofs",
		"CREATE OR REPLACE FUNCTION identity_impersonation.preserve_request",
		"CREATE OR REPLACE FUNCTION identity_impersonation.reject_revoked_approval",
		"CREATE OR REPLACE FUNCTION identity_impersonation.reject_revoked_activation",
		"ALTER COLUMN authority_namespace", "DROP CONSTRAINT approvals_",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatal("direct start changes a retained owner or invents another authority", forbidden)
		}
	}
}

func TestDirectStartMigrationRejectsNilAndCanceledContexts(t *testing.T) {
	source := DirectStartMigrationSource{}
	var invalid identity.InvalidInputError
	if history, err := source.Load(nil); !errors.As(err, &invalid) || history != nil {
		t.Fatal("nil context produced history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("canceled context produced history or lost cause", err)
	}
}
