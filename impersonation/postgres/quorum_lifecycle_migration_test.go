package impersonationpostgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestConfigurableQuorumLifecycleMigrationPreservesApprovalHistory(t *testing.T) {
	prefix, err := (ConfigurableQuorumMigrationSource{}).Load(t.Context())
	if err != nil || len(prefix) != 10 {
		t.Fatal("load quorum approval predecessor", err)
	}
	var source migrations.Source = ConfigurableQuorumLifecycleMigrationSource{}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 11 {
		t.Fatal("quorum lifecycle must append one maintenance migration", err)
	}
	for i := range prefix {
		if history[i] != prefix[i] {
			t.Fatal("quorum lifecycle rewrote published predecessor history", i+1)
		}
	}
	step := history[10]
	if step.Version() != 11 || step.Name() != "identity_impersonation_configurable_quorum_lifecycle" || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
		t.Fatal("lifecycle migration changed its atomic maintenance identity or forward-only contract")
	}
	if !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout = '5s';\n") {
		t.Fatal("existing lifecycle-table locks are not bounded to the maintenance transaction")
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != len(history) {
		t.Fatal("reload lifecycle history", err)
	}
	for i := range history {
		if history[i] != again[i] {
			t.Fatal("lifecycle migration identity or SQL is unstable", i)
		}
	}
	history[0], history[10] = migrations.Migration{}, migrations.Migration{}
	reloaded, err := source.Load(t.Context())
	if err != nil || len(reloaded) != 11 || reloaded[0] != again[0] || reloaded[10] != again[10] {
		t.Fatal("lifecycle source aliases caller-owned history", err)
	}
}

func TestConfigurableQuorumLifecycleMigrationWidensOnlyDerivedVersionBounds(t *testing.T) {
	history, err := (ConfigurableQuorumLifecycleMigrationSource{}).Load(t.Context())
	if err != nil || len(history) != 11 {
		t.Fatal("load lifecycle migration", err)
	}
	sql := history[10].UpSQL()
	for _, required := range []string{
		"ALTER TABLE identity_impersonation.active_grants",
		"CHECK((state='active' AND version BETWEEN 3 AND 34) OR (state IN ('stopped','revoked','expired') AND version BETWEEN 4 AND 35))",
		"ALTER TABLE identity_impersonation.revocations",
		"CHECK(before_version BETWEEN 1 AND 34)",
		"ALTER TABLE identity_impersonation.denials",
		"CHECK(before_version BETWEEN 1 AND 32)",
		"CHECK(after_version=before_version+1)",
	} {
		if !strings.Contains(sql, required) {
			t.Fatal("lifecycle suffix lost its threshold-derived version bounds", required)
		}
	}
	if strings.Count(sql, "ALTER TABLE ") != 3 || strings.Count(sql, "DROP CONSTRAINT ") != 4 {
		t.Fatal("lifecycle suffix must replace only the four existing version checks")
	}
	for _, forbidden := range []string{
		"CREATE TABLE", "CREATE SCHEMA", "ADD COLUMN", "required_approvals", "CREATE INDEX",
		"ALTER TABLE identity_impersonation.grants", "ALTER TABLE identity_impersonation.approvals",
		"DROP TABLE", "DROP COLUMN", "DROP TRIGGER", "DISABLE TRIGGER", "DROP FUNCTION",
		"CASCADE", "IF EXISTS", "IF NOT EXISTS", "FOREIGN KEY", "REFERENCES ", "UNIQUE(", "PRIMARY KEY",
		"UPDATE identity_impersonation", "INSERT INTO", "DELETE FROM", "TRUNCATE",
		"reject_revoked_approval", "reject_denied_revocation", "preserve_denial", "preserve_revocation",
	} {
		if strings.Contains(sql, forbidden) {
			t.Fatal("lifecycle suffix changes another owner, duplicates threshold authority, or removes retained guards", forbidden)
		}
	}
}

func TestConfigurableQuorumLifecycleMigrationRetainsImmutableActivationAndSingleAdvance(t *testing.T) {
	history, err := (ConfigurableQuorumLifecycleMigrationSource{}).Load(t.Context())
	if err != nil || len(history) != 11 {
		t.Fatal("load lifecycle migration", err)
	}
	sql := history[10].UpSQL()
	for _, required := range []string{
		"CREATE OR REPLACE FUNCTION identity_impersonation.preserve_activation() RETURNS trigger LANGUAGE plpgsql",
		"IF TG_OP='DELETE' THEN",
		"RAISE EXCEPTION 'impersonation activation is retained' USING ERRCODE='23514'",
		"(to_jsonb(NEW)-'state'-'version') IS DISTINCT FROM (to_jsonb(OLD)-'state'-'version')",
		"OLD.state<>'active'",
		"OLD.version NOT BETWEEN 3 AND 34",
		"NEW.state NOT IN ('stopped','revoked','expired')",
		"NEW.version<>OLD.version+1",
		"RAISE EXCEPTION 'impersonation activation lineage is immutable' USING ERRCODE='23514'",
		"RETURN NEW",
	} {
		if !strings.Contains(sql, required) {
			t.Fatal("activation migration lost its immutable lineage, retained delete guard, or exact terminal advance", required)
		}
	}
	if strings.Count(sql, "CREATE OR REPLACE FUNCTION") != 1 {
		t.Fatal("lifecycle suffix replaces a function outside activation ownership")
	}
}

func TestConfigurableQuorumLifecycleMigrationRejectsNilAndPreservesCancellation(t *testing.T) {
	source := ConfigurableQuorumLifecycleMigrationSource{}
	var invalid identity.InvalidInputError
	if history, err := source.Load(nil); !errors.As(err, &invalid) || history != nil {
		t.Fatal("nil context produced partial lifecycle history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancelled context produced history or lost cancellation", err)
	}
}
