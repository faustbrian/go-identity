package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
)

func emailOTPReceiptLegacyHistory() migrations.Source {
	base := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	reset := CredentialResetMigrationSource{Base: CredentialReplacementMigrationSource{Base: base, Version: 13}, Version: 14}
	return AdminPasswordSetMigrationSource{Base: PhonePasswordResetMigrationSource{Base: reset, Version: 15}, Version: 16}
}

func TestEmailOTPResetReceiptMigrationPreservesHistoryAndSeparatesValidation(t *testing.T) {
	ctx := context.Background()
	base := emailOTPReceiptLegacyHistory()
	before, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source := EmailOTPPasswordResetMigrationSource{Base: base, Version: 17}
	after, err := source.Load(ctx)
	if err != nil || len(after) != len(before)+2 {
		t.Fatal("selected receipt expansion/validation missing", err)
	}
	for i, old := range before {
		got := after[i]
		if old.Version() != got.Version() || old.Name() != got.Name() || old.Checksum() != got.Checksum() || old.UpSQL() != got.UpSQL() || old.DownSQL() != got.DownSQL() || old.TransactionMode() != got.TransactionMode() {
			t.Fatal("selected receipt migration rewrote installed history")
		}
	}
	expand, validate := after[len(before)], after[len(before)+1]
	for i, step := range []migrations.Migration{expand, validate} {
		if step.Version() != migrations.Version(17+i) || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" || !strings.Contains(step.UpSQL(), "SET LOCAL lock_timeout='1s';") {
			t.Fatal("selected receipt rollout lost bounded forward-only phases")
		}
	}
	if !strings.Contains(expand.UpSQL(), "DROP CONSTRAINT credential_replacements_operation_check,") || !strings.Contains(expand.UpSQL(), "NOT VALID") || strings.Contains(expand.UpSQL(), "VALIDATE CONSTRAINT") {
		t.Fatal("receipt expansion scans under its metadata lock")
	}
	for _, operation := range []string{"identity.password.change", "identity.password.reset-complete", "identity.phone.password-reset-complete", "identity.admin.user-password-set", "identity.otp.password-reset"} {
		if !strings.Contains(expand.UpSQL(), "'"+operation+"'") {
			t.Fatal("receipt expansion omitted an exact supported operation")
		}
	}
	if !strings.Contains(validate.UpSQL(), "ALTER TABLE identity.credential_replacements VALIDATE CONSTRAINT credential_replacements_operation_check;") {
		t.Fatal("receipt validation does not target the original constraint")
	}
	after[0] = validate
	again, err := source.Load(ctx)
	if err != nil || again[0].Checksum() != before[0].Checksum() {
		t.Fatal("returned history aliases future loads", err)
	}
}

func TestEmailOTPResetReceiptMigrationRejectsPartialOrInvalidHistory(t *testing.T) {
	base := emailOTPReceiptLegacyHistory()
	var typedNil *CredentialReplacementMigrationSource
	for _, source := range []EmailOTPPasswordResetMigrationSource{{}, {Base: base}, {Base: typedNil, Version: 17}, {Base: base, Version: 16}, {Base: base, Version: migrations.Version(math.MaxInt64)}} {
		if history, err := source.Load(context.Background()); err == nil || history != nil {
			t.Fatal("invalid selected receipt suffix returned history")
		}
	}
	source := EmailOTPPasswordResetMigrationSource{Base: base, Version: 17}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if history, err := source.Load(nil); err == nil || history != nil {
		t.Fatal("nil context returned history")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("receipt history lost cancellation", err)
	}
}
