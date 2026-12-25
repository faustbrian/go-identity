//go:build integration

package reference_test

import (
	"context"
	"testing"

	"github.com/faustbrian/go-identity/reference"
)

// Composing user anonymization with phone reset implies aborted preparation
// erasure; Initialize refuses while its exemption is not live, even after its
// migration ledger entry exists. The graph's own Initialize then proves the
// restored exemption.
func proveReferenceAbortedPasswordPreparationNeedsLiveExemption(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet) {
	t.Helper()
	if _, err := f.pool.Raw().Exec(ctx, `ALTER FUNCTION identity.aborted_password_preparation_exempt(identity.commands,identity.commands) RENAME TO displaced_aborted_password_preparation_exempt`); err != nil {
		t.Fatal("displace the exemption marker in the disposable fixture", err)
	}
	refused := features.Initialize(ctx)
	if _, err := f.pool.Raw().Exec(ctx, `ALTER FUNCTION identity.displaced_aborted_password_preparation_exempt(identity.commands,identity.commands) RENAME TO aborted_password_preparation_exempt`); err != nil {
		t.Fatal("restore the disposable exemption marker", err)
	}
	if refused == nil {
		t.Fatal("aborted preparation erasure started without its live exemption")
	}
}
