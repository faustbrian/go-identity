//go:build integration

package mfapostgres

import (
	"errors"
	"slices"
	"testing"
)

// The continuation reader and completion fences read kernel terminal and
// preparation columns on identity.commands for every origin. Readiness admits
// a journal carrying them and refuses one without them at startup, naming the
// missing columns, rather than leaving every read to fail as unavailable.
func TestContinuationKernelSchemaReadinessPostgres(t *testing.T) {
	ctx, pool, _ := newOAuthSigninFactorStore(t) // owned database with the kernel terminal and preparation history
	if err := RequireContinuationKernelSchema(ctx, pool); err != nil {
		t.Fatal("a journal with the kernel terminal and preparation history was refused", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity.commands DROP COLUMN preparation_ciphertext_generation CASCADE, DROP COLUMN preparation_ciphertext CASCADE`); err != nil {
		t.Fatal(err)
	}
	var missing ContinuationKernelSchemaError
	if err := RequireContinuationKernelSchema(ctx, pool); !errors.As(err, &missing) || !slices.Equal(missing.Missing, []string{"preparation_ciphertext", "preparation_ciphertext_generation"}) {
		t.Fatal("a journal without the kernel preparation history was not refused by name", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE identity.commands DROP COLUMN terminal_class CASCADE`); err != nil {
		t.Fatal(err)
	}
	if err := RequireContinuationKernelSchema(ctx, pool); !errors.As(err, &missing) || !slices.Equal(missing.Missing, continuationKernelColumns) {
		t.Fatal("a journal without the kernel terminal history was not refused by name", err)
	}
}
