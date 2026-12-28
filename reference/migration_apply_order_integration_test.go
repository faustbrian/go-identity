//go:build integration

package reference_test

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// TestReferenceSignupOutputAppliesAfterMFAOutputs reproduces the original
// W2-MIGGAP class B refusal: a database that installed the MFA completion
// graph, with its TOTP output dispositions, then selects signup output
// erasure. The signup output step used to replace the whole preparation
// predicate, so Reference refused it (MigrationApplyIncompatible); its
// composing form must now apply.
func TestReferenceSignupOutputAppliesAfterMFAOutputs(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, activeStepUp: true, regeneration: true,
		passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true, anonymizeMFAMaterialCleanup: true,
		migrationApplyOrder: true,
	}, true)
}

func proveReferenceSignupOutputAfterMFAOutputs(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig) {
	t.Helper()
	apply := func(name string, selectFeatures func(*reference.UserAnonymizationConfiguration)) {
		t.Helper()
		_, stores, _, _ := composeReferencePasswordPrivacyCutover(t, c, deps, workers, selectFeatures)
		request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "identity/mfa/postgres"})
		request.CommandID = identity.CommandID("migration_order_" + name)
		var err error
		if request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("migration-order-" + name)); err != nil {
			t.Fatal(err)
		}
		result, err := stores.ReferenceMigrationApply(ctx, request)
		if err != nil || result.Result.State() != reference.MigrationApplied {
			t.Fatal("apply the "+name+" graph", result.Result.State(), err)
		}
	}
	mfa := func(n *reference.UserAnonymizationConfiguration) { selectReferenceMFACompletion(t, n) }
	apply("mfa_outputs", mfa)
	apply("signup_output", func(n *reference.UserAnonymizationConfiguration) {
		mfa(n)
		n.EnableSignupOutputErasure = true
	})
}
