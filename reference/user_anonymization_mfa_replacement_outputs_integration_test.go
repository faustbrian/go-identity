//go:build integration

package reference_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresUserAnonymizationMFAReplacementOutputPages(t *testing.T) {
	t.Run("totp", func(t *testing.T) {
		proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
			postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
			passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true,
			anonymizeMFAReplacementOutputCleanup: true,
			anonymizeNativeTOTPReplacementOutput: proveReferenceTOTPReplacementOutputPages,
		}, true)
	})
	t.Run("otp", func(t *testing.T) {
		proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
			postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
			passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true,
			anonymizeMFAReplacementOutputCleanup: true,
			anonymizeNativeOTPReplacementOutput:  proveReferenceOTPReplacementOutputPages,
		}, true)
	})
}

func proveReferenceTOTPReplacementOutputPages(t *testing.T, ctx context.Context, f liveStores,
	_ reference.StoreConfiguration, admitted identity.CommandResult, original identity.CommandID,
	recoverOriginal func(context.Context) (mfa.FactorUpdateResult, error),
) {
	t.Helper()
	proveReferenceMFAReplacementOutputTraversal(t, ctx, f, admitted, original, recoverOriginal, "totp-factor",
		func(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after string) (mfapg.UserAnonymizeReplacementOutputPageResult, error) {
			return f.mfaReplacementOutputCleanupWorker.SweepTOTPReplacementOutputs(ctx, scope,
				mfapg.UserAnonymizeTOTPReplacementOutputPage{AfterFactorID: after, Limit: 1})
		}, func(scope kernel.UserAnonymizeCascadeScope) referenceNativeTOTPReplacementOutputSnapshot {
			return observeReferenceNativeTOTPReplacementOutput(t, ctx, f.pool.Raw(), scope, original)
		})
}

func proveReferenceOTPReplacementOutputPages(t *testing.T, ctx context.Context, f liveStores,
	_ reference.StoreConfiguration, admitted identity.CommandResult, origin referenceNativeOTPReplacementOrigin,
) {
	t.Helper()
	proveReferenceMFAReplacementOutputTraversal(t, ctx, f, admitted, origin.command, origin.recover, "otp-factor",
		func(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, after string) (mfapg.UserAnonymizeReplacementOutputPageResult, error) {
			return f.mfaReplacementOutputCleanupWorker.SweepOTPReplacementOutputs(ctx, scope,
				mfapg.UserAnonymizeOTPReplacementOutputPage{AfterFactorID: after, Limit: 1})
		}, func(scope kernel.UserAnonymizeCascadeScope) referenceNativeTOTPReplacementOutputSnapshot {
			return referenceNativeTOTPReplacementOutputSnapshot(observeReferenceNativeOTPReplacementOutput(t, ctx, f.pool.Raw(), scope, origin.command))
		})
}

func proveReferenceMFAReplacementOutputTraversal(t *testing.T, ctx context.Context, f liveStores,
	admitted identity.CommandResult, original identity.CommandID,
	recoverOriginal func(context.Context) (mfa.FactorUpdateResult, error), factorKind string,
	sweep func(context.Context, kernel.UserAnonymizeCascadeScope, string) (mfapg.UserAnonymizeReplacementOutputPageResult, error),
	observeOutput func(kernel.UserAnonymizeCascadeScope) referenceNativeTOTPReplacementOutputSnapshot,
) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if f.mfaReplacementOutputCleanupWorker == nil || admitted.Outcome != identity.CommitOutcomeCommitted ||
		admitted.Binding.OperationID != "identity.user.anonymize" || receipt == nil || !receipt.LegalHold ||
		receipt.Status != identity.RevocationPending || admitted.Binding.UserID == "" ||
		admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) || recoverOriginal == nil {
		t.Fatal("replacement output pages require the real worker, held administrative admission and native original recovery")
	}
	if _, err := identity.ParseCommandID(string(original)); err != nil {
		t.Fatal("replacement output pages require a genuinely committed original for the independent oracle")
	}
	scope := kernel.UserAnonymizeCascadeScope{
		TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation,
	}
	before := observeOutput(scope)
	if !before.generated || before.empty || before.marked || before.exactMarker {
		t.Fatal("native replacement output must remain generated before worker discovery")
	}
	material := observeReferenceMFAMaterial(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID)
	var factors []string
	for _, row := range material.rows {
		if row.kind == factorKind {
			factors = append(factors, row.id)
		}
	}
	if len(factors) < 2 {
		t.Fatal("replacement traversal requires genuine predecessor and successor factor origins")
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	assertRecovery := func() {
		t.Helper()
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		result, err := recoverOriginal(bounded)
		if result.Replacement != nil {
			for _, code := range result.Replacement.RecoveryMaterial.Codes {
				code.Destroy()
			}
			clear(result.Replacement.RecoveryMaterial.Codes)
		}
		if err != nil || result.CommandID != original || result.Outcome != identity.CommitOutcomeCommitted ||
			result.Factor != (mfa.FactorProjection{}) || result.Replacement != nil {
			t.Fatal("replacement cleanup changed original commitment or disclosed generated output through recovery", err)
		}
	}
	assertCustody := func(held bool, want referenceNativeTOTPReplacementOutputSnapshot) {
		t.Helper()
		assertRecovery()
		if observeOutput(scope) != want ||
			!reflect.DeepEqual(observeReferenceMFAMaterial(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID), material) ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, held) != pending {
			t.Fatal("replacement output pages changed retained receipt, fingerprint, unrelated custody or pending admission")
		}
		assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
	}
	call := func(after string) mfapg.UserAnonymizeReplacementOutputPageResult {
		t.Helper()
		bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		result, err := sweep(bounded, scope, after)
		if err != nil {
			t.Fatal("trusted worker could not commit bounded native replacement output page", err)
		}
		return result
	}
	assertCustody(true, before)
	for range 2 {
		if call("") != (mfapg.UserAnonymizeReplacementOutputPageResult{Held: true}) {
			t.Fatal("current hold exposed replacement output counts, cursor or progress")
		}
		assertCustody(true, before)
	}

	// This disposable fixture has independent hold authority; the worker does not.
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	tag, err := f.pool.Raw().Exec(bounded, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	cancel()
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the genuinely admitted disposable target's hold", err)
	}
	pending.holdVersion++
	assertCustody(false, before)

	want := before
	after := ""
	staged := 0
	for ordinal, factor := range factors {
		result := call(after)
		if result.Held || result.Examined != 1 || result.Staged > 1 || result.NextFactorID != factor ||
			result.More != (ordinal+1 < len(factors)) {
			t.Fatal("replacement traversal did not return the exact bounded retained-factor prefix")
		}
		if result.Staged == 1 {
			staged++
			if staged != 1 {
				t.Fatal("replacement traversal staged more than its one genuinely committed replacement")
			}
			want.generated, want.empty, want.marked, want.exactMarker = false, true, true, true
			want.outputDigest = before.emptyOutputDigest
		}
		assertCustody(false, want)
		if call(after) != result {
			t.Fatal("exact committed replacement page retry changed its original page outcome")
		}
		assertCustody(false, want)
		after = result.NextFactorID
	}
	if staged != 1 || !want.empty || !want.exactMarker {
		t.Fatal("empty-start traversal did not rediscover and erase its genuine replacement output")
	}
	for range 2 {
		if call(after) != (mfapg.UserAnonymizeReplacementOutputPageResult{}) {
			t.Fatal("exhausted replacement traversal exposed a cursor or invented additional progress")
		}
		assertCustody(false, want)
	}
}
