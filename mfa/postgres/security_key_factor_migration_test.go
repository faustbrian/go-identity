package mfapostgres

import (
	"context"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSecurityKeyFactorMigrationAppendsAfterPendingStorage(t *testing.T) {
	native := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	pending := SecurityKeyEnrollmentMigrationSource{Base: FactorReferenceMigrationSource{Base: native, Version: 5}, Version: 6}
	before, err := pending.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after, err := (SecurityKeyFactorMigrationSource{Base: pending, IndexVersion: 7, Version: 8}).Load(t.Context())
	if err != nil || len(after) != len(before)+2 {
		t.Fatal("confirmed factor storage unavailable", err)
	}
	for i, old := range before {
		if after[i] != old {
			t.Fatal("shipped history changed")
		}
	}
	index, step := after[len(before)], after[len(before)+1]
	if index.TransactionMode() != migrations.TransactionModeNone || !strings.Contains(index.UpSQL(), "CREATE UNIQUE INDEX CONCURRENTLY mfa_security_key_enrollment_subject") || index.DownSQL() != "" {
		t.Fatal("pending subject index is not a separate concurrent build")
	}
	if !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout") || !strings.Contains(step.UpSQL(), "UNIQUE USING INDEX mfa_security_key_enrollment_subject") || strings.Contains(step.UpSQL(), "UNIQUE(tenant_id,user_id,factor_id);") {
		t.Fatal("constraint does not attach the prebuilt index")
	}
	for _, want := range []string{"identity_mfa.security_key_factors", "CHECK(row_version=2)", "REFERENCES identity_mfa.factor_references", "REFERENCES identity_mfa.security_key_enrollments", "register_factor_reference_v1('security-key')"} {
		if !strings.Contains(step.UpSQL(), want) {
			t.Fatal("confirmed factor storage lacks", want)
		}
	}
	if step.DownSQL() != "" || strings.Contains(step.UpSQL(), "public_key") {
		t.Fatal("confirmed storage has a destructive rollback or duplicates protocol key material")
	}
	forged, err := migrations.NewMigration(1, "identity_mfa_factor_authorities", migrations.TransactionModeDefault, "CREATE SCHEMA identity_mfa;", "")
	if err != nil {
		t.Fatal(err)
	}
	foreignFirst := securityKeyFixedHistory(append([]migrations.Migration{forged}, before[1:]...))
	for _, source := range []SecurityKeyFactorMigrationSource{{}, {Base: native, IndexVersion: 8, Version: 9}, {Base: pending, IndexVersion: 6, Version: 7}, {Base: pending, IndexVersion: 8, Version: 8}, {Base: pending, Version: 9}, {Base: foreignFirst, IndexVersion: 8, Version: 9}} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid confirmed history returned migrations")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := (SecurityKeyFactorMigrationSource{Base: pending, IndexVersion: 7, Version: 8}).Load(ctx); err != context.Canceled || history != nil {
		t.Fatal("cancellation lost", err)
	}
}

// securityKeyFixedHistory is a migration source returning a fixed history.
type securityKeyFixedHistory []migrations.Migration

func (h securityKeyFixedHistory) Load(context.Context) ([]migrations.Migration, error) {
	return append([]migrations.Migration(nil), h...), nil
}
