package postgres

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestRiskPolicyMigrationHasExplicitBoundedGenesisWithoutKeys(t *testing.T) {
	cfg := policyChangeConfig(t)
	schema, err := (RiskPolicyMigrationSource{Schema: cfg.Schema, Version: 90}).Load(context.Background())
	if err != nil || len(schema) != 1 {
		t.Fatal("risk policy schema unavailable", err)
	}
	genesis, err := (RiskPolicyProvisioningSource{Config: cfg, Version: 91}).Load(context.Background())
	if err != nil || len(genesis) != 1 {
		t.Fatal("explicit actual policy genesis unavailable", err)
	}
	for _, migration := range append(schema, genesis...) {
		for _, synthetic := range []string{strings.Repeat("A", 32), strings.Repeat("B", 32)} {
			if strings.Contains(migration.UpSQL(), synthetic) || strings.Contains(migration.UpSQL(), hex.EncodeToString([]byte(synthetic))) {
				t.Fatal("startup key bytes entered migration")
			}
		}
	}
	cfg.Generation = 2
	if _, err := (RiskPolicyProvisioningSource{Config: cfg, Version: 91}).Load(context.Background()); err == nil {
		t.Fatal("runtime successor used as genesis")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (RiskPolicyMigrationSource{Schema: "risk_store", Version: 90}).Load(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("migration ignored cancellation", err)
	}
	if _, err := (RiskPolicyMigrationSource{Schema: "risk_store"}).Load(context.Background()); err == nil {
		t.Fatal("zero migration version admitted")
	}
}
