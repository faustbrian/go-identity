package mfapostgres

import (
	"context"
	"strings"
	"testing"
)

// The binding guard follows the validated replacement expansion as exactly
// one transactional, lock-bounded trigger step, and refuses any history
// without that expansion or a version that does not follow it.
func TestOTPReplacementBindingGuardMigrationSource(t *testing.T) {
	removal := OTPFactorRemovalMigrationSource{Base: OTPFactorManagementMigrationSource{Base: OTPFactorVerificationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	steps, err := otpReplacementMigrationFixtureSource(removal, 21).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	guarded, err := (OTPReplacementBindingGuardMigrationSource{Base: otpReplacementRetainedHistory(steps), Version: 42}).Load(context.Background())
	if err != nil || len(guarded) != len(steps)+1 {
		t.Fatal("the guard did not append exactly one step", err)
	}
	step := guarded[len(guarded)-1]
	if step.Version() != 42 || step.Name() != "identity_mfa_otp_replacement_binding_guard" || step.DownSQL() != "" || !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout = '5s';") || !strings.Contains(step.UpSQL(), "BEFORE UPDATE OF replaces_factor_id,replaces_version,created_purpose ON identity_mfa.otp_factors") {
		t.Fatal("the guard step lost its exact shape or lock bound")
	}
	for name, source := range map[string]OTPReplacementBindingGuardMigrationSource{
		"no replacement": {Base: removal, Version: 42},
		"stale version":  {Base: otpReplacementRetainedHistory(steps), Version: 21},
	} {
		if _, err := source.Load(context.Background()); err == nil {
			t.Fatal("an invalid guard history loaded", name)
		}
	}
}
