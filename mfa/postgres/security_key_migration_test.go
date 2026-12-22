package mfapostgres

import (
	"context"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSecurityKeyPendingMigrationPreservesNativeHistory(t *testing.T) {
	base := FactorReferenceMigrationSource{Base: RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}, Version: 5}
	before, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after, err := (SecurityKeyEnrollmentMigrationSource{Base: base, Version: 40}).Load(t.Context())
	if err != nil || len(after) != len(before)+1 {
		t.Fatal("native pending storage unavailable", err)
	}
	for i, old := range before {
		if after[i] != old {
			t.Fatal("existing native MFA history changed")
		}
	}
	step := after[len(before)]
	if step.DownSQL() != "" || step.Name() != "identity_mfa_security_key_enrollments" {
		t.Fatal("wrong pending migration identity")
	}
	for _, constraint := range []string{"identity_mfa.security_key_enrollments", "octet_length(user_handle)=32", "identity.mfa.security-key-register-options", "REFERENCES identity_mfa.factor_authorities", "REFERENCES identity.commands", "created_at+interval '15 minutes'"} {
		if !strings.Contains(step.UpSQL(), constraint) {
			t.Fatal("pending enrollment storage lacks bound", constraint)
		}
	}
	if strings.Contains(step.UpSQL(), "public_key") || strings.Contains(step.UpSQL(), "sign_count") {
		t.Fatal("factor storage duplicated protocol credential ownership")
	}
}

func TestSecurityKeyPendingMigrationRejectsMissingAuthorityAndInvalidHistory(t *testing.T) {
	withoutReferences := TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}
	for _, source := range []SecurityKeyEnrollmentMigrationSource{{}, {Base: MigrationSource{Version: 1}, Version: 1}, {Base: MigrationSource{Version: 1}, Version: ^migrations.Version(0)}, {Base: withoutReferences, Version: 4}} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid history returned migrations")
		}
	}
	source := SecurityKeyEnrollmentMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context returned migrations")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); err != context.Canceled || history != nil {
		t.Fatal("cancellation lost", err)
	}
}
