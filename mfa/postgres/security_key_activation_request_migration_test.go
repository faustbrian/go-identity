package mfapostgres

import (
	"context"
	"strings"
	"testing"
)

func TestSecurityKeyActivationRequestMigrationAppendsAfterFactors(t *testing.T) {
	native := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	pending := SecurityKeyEnrollmentMigrationSource{Base: FactorReferenceMigrationSource{Base: native, Version: 5}, Version: 6}
	factors := SecurityKeyFactorMigrationSource{Base: pending, IndexVersion: 7, Version: 8}
	before, err := factors.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after, err := (SecurityKeyActivationRequestMigrationSource{Base: factors, Version: 9}).Load(t.Context())
	if err != nil || len(after) != len(before)+1 {
		t.Fatal("retained request digest unavailable", err)
	}
	for i, old := range before {
		if after[i] != old {
			t.Fatal("shipped history changed")
		}
	}
	step := after[len(before)]
	if step.Version() != 9 || step.DownSQL() != "" || !strings.Contains(step.UpSQL(), "ADD COLUMN activation_request_digest bytea") || !strings.Contains(step.UpSQL(), "octet_length(activation_request_digest)=32") || !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout") {
		t.Fatal("retained request digest step changed shape")
	}
	for _, source := range []SecurityKeyActivationRequestMigrationSource{{}, {Base: pending, Version: 9}, {Base: factors, Version: 8}, {Base: factors}} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid retained-digest history returned migrations")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := (SecurityKeyActivationRequestMigrationSource{Base: factors, Version: 9}).Load(ctx); err != context.Canceled || history != nil {
		t.Fatal("cancellation lost", err)
	}
}
