package mfapostgres

import (
	"context"
	"strings"
	"testing"
)

func TestSecurityKeyFactorMigrationAppendsAfterPendingStorage(t *testing.T) {
	native := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	pending := SecurityKeyEnrollmentMigrationSource{Base: FactorReferenceMigrationSource{Base: native, Version: 5}, Version: 6}
	before, err := pending.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after, err := (SecurityKeyFactorMigrationSource{Base: pending, Version: 7}).Load(t.Context())
	if err != nil || len(after) != len(before)+1 {
		t.Fatal("confirmed factor storage unavailable", err)
	}
	for i, old := range before {
		if after[i] != old {
			t.Fatal("shipped history changed")
		}
	}
	step := after[len(before)]
	for _, want := range []string{"identity_mfa.security_key_factors", "CHECK(row_version=2)", "REFERENCES identity_mfa.factor_references", "REFERENCES identity_mfa.security_key_enrollments", "register_factor_reference_v1('security-key')"} {
		if !strings.Contains(step.UpSQL(), want) {
			t.Fatal("confirmed factor storage lacks", want)
		}
	}
	if step.DownSQL() != "" || strings.Contains(step.UpSQL(), "public_key") {
		t.Fatal("confirmed storage has a destructive rollback or duplicates protocol key material")
	}
	for _, source := range []SecurityKeyFactorMigrationSource{{}, {Base: native, Version: 9}, {Base: pending, Version: 6}} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid confirmed history returned migrations")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := (SecurityKeyFactorMigrationSource{Base: pending, Version: 7}).Load(ctx); err != context.Canceled || history != nil {
		t.Fatal("cancellation lost", err)
	}
}
