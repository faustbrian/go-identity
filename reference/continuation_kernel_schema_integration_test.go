//go:build integration

package reference_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// A graph that composes MFA continuations refuses to start while the kernel
// command journal lacks the preparation columns every continuation read
// needs, naming them, instead of failing each MFA read at request time. The
// graph's own Initialize then proves the restored columns.
func proveReferenceContinuationsNeedKernelSchema(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity.commands RENAME COLUMN preparation_ciphertext_generation TO displaced_preparation_ciphertext_generation`); err != nil {
		t.Fatal("displace the kernel preparation column in the disposable fixture", err)
	}
	refused := features.Initialize(ctx)
	if _, err := f.pool.Raw().Exec(ctx, `ALTER TABLE identity.commands RENAME COLUMN displaced_preparation_ciphertext_generation TO preparation_ciphertext_generation`); err != nil {
		t.Fatal("restore the disposable kernel preparation column", err)
	}
	var missing mfapg.ContinuationKernelSchemaError
	if !errors.As(refused, &missing) || !slices.Equal(missing.Missing, []string{"preparation_ciphertext_generation"}) {
		t.Fatal("an MFA continuation graph started without the kernel preparation column", refused)
	}
}
