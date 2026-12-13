//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// Run in a separate selected journey from the direct-output witness: both
// require genuinely live outputs before the fixture releases its hold. The
// returned proof runs before native material pages change factor/set custody.
func proveReferenceMFAGeneratedOutputHold(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	admitted identity.CommandResult, worker *reference.UserAnonymizationMFAMaterialWorker,
	totp, otp referenceNativeEnrollmentRecoveryOrigin, otpSibling *referenceNativeEnrollmentRecoveryOrigin,
	regenerated referenceNativeRecoveryRegenerationOrigin, foreignOriginals ...identity.CommandID) func() {
	t.Helper()
	receipt := admitted.UserAnonymize
	if worker == nil || admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold ||
		receipt.Status != identity.RevocationPending || admitted.Binding.UserID == "" ||
		admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) {
		t.Fatal("generated output pages require the genuine held admission and selected public worker")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	hasTOTP, hasOTP, hasRegeneration := totp.query.CommandID != "", otp.query.CommandID != "", regenerated.query.CommandID != ""
	if !hasTOTP && !hasOTP && !hasRegeneration {
		t.Fatal("generated output pages require a captured genuine producer of the admitted subject")
	}
	material := observeReferenceMFAMaterial(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID)
	contains := func(kind, id string) bool {
		for _, row := range material.rows {
			if row.kind == kind && row.id == id {
				return true
			}
		}
		return false
	}
	var enrollments []referenceNativeEnrollmentRecoveryOrigin
	if hasTOTP {
		enrollments = append(enrollments, totp)
		if !contains("totp-factor", totp.query.RecordID) {
			t.Fatal("captured TOTP producer has no retained native factor")
		}
	}
	var otpOrigins []referenceNativeEnrollmentRecoveryOrigin
	if hasOTP {
		otpOrigins = append(otpOrigins, otp)
	}
	if otpSibling != nil {
		if !hasOTP {
			t.Fatal("an OTP sibling requires the target's captured OTP enrollment")
		}
		otpOrigins = append(otpOrigins, *otpSibling)
	}
	for _, origin := range otpOrigins {
		if !contains("otp-factor", origin.query.RecordID) {
			t.Fatal("captured OTP producer has no retained native factor")
		}
		enrollments = append(enrollments, origin)
	}
	own := make(map[identity.CommandID]bool)
	for _, origin := range enrollments {
		if origin.query.OperationID != "identity.mfa.enable" || origin.query.TenantID != scope.TenantID ||
			origin.query.UserID != scope.UserID || origin.query.CommandID == "" || origin.query.RecordID == "" || own[origin.query.CommandID] {
			t.Fatal("generated output pages require distinct captured genuine enrollments of the admitted subject")
		}
		own[origin.query.CommandID] = true
	}
	if hasRegeneration {
		if regenerated.query.OperationID != "identity.mfa.recovery-regenerate" || regenerated.query.TenantID != scope.TenantID ||
			regenerated.query.UserID != scope.UserID || own[regenerated.query.CommandID] ||
			len(regenerated.original.RecoveryCodes.Codes) != 0 || !contains("recovery", string(regenerated.query.CommandID)) {
			t.Fatal("generated output pages require the captured credential-free native regeneration")
		}
		own[regenerated.query.CommandID] = true
	}
	foreignBefore := make(map[identity.CommandID]string)
	for _, original := range foreignOriginals {
		if own[original] {
			t.Fatal("foreign output custody must not substitute the target's own producer")
		}
		foreignBefore[original] = observeReferenceMFAGeneratedOutputCommand(t, ctx, f.pool.Raw(), scope.TenantID, original)
	}

	var wantTOTP referenceNativeTOTPEnrollmentOutputSnapshot
	if hasTOTP {
		wantTOTP = observeReferenceNativeTOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, scope.UserID)
		if wantTOTP.commandID != totp.query.CommandID || wantTOTP.factorID != totp.query.RecordID || !wantTOTP.generated || wantTOTP.marked {
			t.Fatal("captured TOTP producer must retain its live generated output before paging")
		}
	}
	wantOTP := make([]referenceOTPEnrollmentOutputSnapshot, len(otpOrigins))
	for i, origin := range otpOrigins {
		wantOTP[i] = observeReferenceOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, origin)
		if !wantOTP[i].generated || wantOTP[i].marked {
			t.Fatal("captured OTP producers must retain their live generated outputs before paging")
		}
	}
	var wantRegeneration referenceNativeRecoveryRegenerationOutputSnapshot
	if hasRegeneration {
		wantRegeneration = observeReferenceNativeRecoveryRegenerationOutput(t, ctx, f.pool.Raw(), scope, regenerated)
		if !wantRegeneration.generated || wantRegeneration.marked {
			t.Fatal("captured regeneration must retain its live generated output before paging")
		}
	}
	admin := identity.UserID(admitted.Binding.ActorID)
	adminBefore := observeReferenceNativeTOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, admin)
	if !adminBefore.generated || adminBefore.marked {
		t.Fatal("unrelated administrator must retain its own live generated output")
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	held := true
	assertCustody := func() {
		t.Helper()
		if !reflect.DeepEqual(observeReferenceMFAMaterial(t, ctx, f.pool.Raw(), scope.TenantID, scope.UserID), material) ||
			observeReferenceSignupOutputAdmission(t, ctx, f, scope, held) != pending ||
			observeReferenceNativeTOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, admin) != adminBefore {
			t.Fatal("generated output page changed native material, unrelated administrator output or pending admission")
		}
		assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
		for original, before := range foreignBefore {
			if observeReferenceMFAGeneratedOutputCommand(t, ctx, f.pool.Raw(), scope.TenantID, original) != before {
				t.Fatal("generated output page changed another subject's captured original output or history")
			}
		}
		if hasTOTP {
			if observeReferenceNativeTOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, scope.UserID) != wantTOTP {
				t.Fatal("generated output page changed TOTP custody beyond exact output disposal")
			}
			totp.assertRecovery(t, ctx, features)
		}
		for i, origin := range otpOrigins {
			if observeReferenceOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, origin) != wantOTP[i] {
				t.Fatal("generated output page changed OTP custody beyond exact output disposal")
			}
			assertReferenceOTPEnrollmentRecovery(t, ctx, features, origin)
		}
		if hasRegeneration {
			if observeReferenceNativeRecoveryRegenerationOutput(t, ctx, f.pool.Raw(), scope, regenerated) != wantRegeneration {
				t.Fatal("generated output page changed regeneration custody beyond exact output disposal")
			}
			regenerated.assertRecovery(t, ctx, features)
		}
	}
	assertCustody()
	for range 2 {
		if got, err := worker.SweepTOTPEnrollmentOutputs(ctx, scope, mfapg.UserAnonymizeTOTPEnrollmentOutputPage{Limit: 1}); err != nil ||
			got != (mfapg.UserAnonymizeEnrollmentOutputPageResult{Held: true}) {
			t.Fatal("TOTP generated output page did not preserve the lawful hold without progress", err)
		}
		assertCustody()
		if got, err := worker.SweepOTPEnrollmentOutputs(ctx, scope, mfapg.UserAnonymizeOTPEnrollmentOutputPage{Limit: 1}); err != nil ||
			got != (mfapg.UserAnonymizeEnrollmentOutputPageResult{Held: true}) {
			t.Fatal("OTP generated output page did not preserve the lawful hold without progress", err)
		}
		assertCustody()
		if got, err := worker.SweepRecoveryRegenerationOutputs(ctx, scope, mfapg.UserAnonymizeRecoveryRegenerationOutputPage{Limit: 1}); err != nil ||
			got != (mfapg.UserAnonymizeRecoveryRegenerationOutputPageResult{Held: true}) {
			t.Fatal("regeneration output page did not preserve the lawful hold without progress", err)
		}
		assertCustody()
	}

	return func() {
		t.Helper()
		held = false
		pending.holdVersion++
		// Another independently admitted subject may have completed its own
		// output pages between our held proof and this callback. Freeze its
		// current custody before this subject's first released page.
		for original := range foreignBefore {
			foreignBefore[original] = observeReferenceMFAGeneratedOutputCommand(t, ctx, f.pool.Raw(), scope.TenantID, original)
		}
		assertCustody()
		proveReferenceMFAGeneratedOutputTraversal(t, material, "totp-factor",
			func(after string) (mfapg.UserAnonymizeEnrollmentOutputPageResult, error) {
				return worker.SweepTOTPEnrollmentOutputs(ctx, scope, mfapg.UserAnonymizeTOTPEnrollmentOutputPage{AfterFactorID: after, Limit: 1})
			}, func(row referenceMFAMaterialRow, more bool) mfapg.UserAnonymizeEnrollmentOutputPageResult {
				var staged uint16
				if hasTOTP && row.id == totp.query.RecordID {
					staged = 1
				}
				return mfapg.UserAnonymizeEnrollmentOutputPageResult{Examined: 1, Staged: staged, NextFactorID: row.id, More: more}
			}, func(result mfapg.UserAnonymizeEnrollmentOutputPageResult) string { return result.NextFactorID },
			func(row referenceMFAMaterialRow) {
				if hasTOTP && row.id == totp.query.RecordID {
					wantTOTP.generated, wantTOTP.empty, wantTOTP.marked, wantTOTP.exactMarker = false, true, true, true
					wantTOTP.outputDigest = wantTOTP.emptyOutputDigest
				}
			}, assertCustody)
		proveReferenceMFAGeneratedOutputTraversal(t, material, "otp-factor",
			func(after string) (mfapg.UserAnonymizeEnrollmentOutputPageResult, error) {
				return worker.SweepOTPEnrollmentOutputs(ctx, scope, mfapg.UserAnonymizeOTPEnrollmentOutputPage{AfterFactorID: after, Limit: 1})
			}, func(row referenceMFAMaterialRow, more bool) mfapg.UserAnonymizeEnrollmentOutputPageResult {
				var staged uint16
				for _, origin := range otpOrigins {
					if row.id == origin.query.RecordID {
						staged = 1
					}
				}
				return mfapg.UserAnonymizeEnrollmentOutputPageResult{Examined: 1, Staged: staged, NextFactorID: row.id, More: more}
			}, func(result mfapg.UserAnonymizeEnrollmentOutputPageResult) string { return result.NextFactorID },
			func(row referenceMFAMaterialRow) {
				for i, origin := range otpOrigins {
					if row.id == origin.query.RecordID {
						wantOTP[i].generated, wantOTP[i].empty, wantOTP[i].marked, wantOTP[i].exactMarker, wantOTP[i].output = false, true, true, true, ""
					}
				}
			}, assertCustody)
		proveReferenceMFAGeneratedOutputTraversal(t, material, "recovery",
			func(after string) (mfapg.UserAnonymizeRecoveryRegenerationOutputPageResult, error) {
				return worker.SweepRecoveryRegenerationOutputs(ctx, scope, mfapg.UserAnonymizeRecoveryRegenerationOutputPage{AfterSetID: after, Limit: 1})
			}, func(row referenceMFAMaterialRow, more bool) mfapg.UserAnonymizeRecoveryRegenerationOutputPageResult {
				var staged uint16
				if hasRegeneration && row.id == string(regenerated.query.CommandID) {
					staged = 1
				}
				return mfapg.UserAnonymizeRecoveryRegenerationOutputPageResult{Examined: 1, Staged: staged, NextSetID: row.id, More: more}
			}, func(result mfapg.UserAnonymizeRecoveryRegenerationOutputPageResult) string { return result.NextSetID },
			func(row referenceMFAMaterialRow) {
				if hasRegeneration && row.id == string(regenerated.query.CommandID) {
					wantRegeneration.generated, wantRegeneration.empty, wantRegeneration.marked, wantRegeneration.exactMarker, wantRegeneration.outputDigest = false, true, true, true, ""
				}
			}, assertCustody)
	}
}

func proveReferenceMFAGeneratedOutputTraversal[R comparable](t *testing.T, material referenceMFAMaterialSnapshot, kind string,
	sweep func(string) (R, error), wantPage func(referenceMFAMaterialRow, bool) R, cursor func(R) string,
	applied func(referenceMFAMaterialRow), assertCustody func(),
) {
	t.Helper()
	var selected []referenceMFAMaterialRow
	for _, row := range material.rows {
		if row.kind == kind {
			selected = append(selected, row)
		}
	}
	for range 2 {
		after := ""
		for ordinal, row := range selected {
			got, err := sweep(after)
			if err != nil || got != wantPage(row, ordinal+1 < len(selected)) {
				t.Fatal(kind, "generated output page lost exact bounded progress or its committed retry", err)
			}
			applied(row)
			assertCustody()
			// Only committed worker results become cursors. Captured producer
			// command identities remain read-only expectations, never API inputs.
			after = cursor(got)
		}
		var zero R
		if got, err := sweep(after); err != nil || got != zero {
			t.Fatal(kind, "generated output cursor did not drain without progress", err)
		}
		assertCustody()
	}
}

func observeReferenceMFAGeneratedOutputCommand(t *testing.T, ctx context.Context, q referenceNativeTOTPQuery,
	tenant identity.TenantID, original identity.CommandID,
) string {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil || len(command) != 16 {
		t.Fatal("foreign output observation requires a captured canonical original")
	}
	var digest string
	// This keyed read hashes retained history and sealed output in PostgreSQL;
	// no generated output or private command payload leaves its original custody.
	err = q.QueryRow(ctx, `SELECT encode(sha256(convert_to(to_jsonb(c)::text,'UTF8')),'hex')
 FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id=$2`, string(tenant), command).Scan(&digest)
	if err != nil || len(digest) != 64 {
		t.Fatal("foreign original lost its retained command and output custody", err)
	}
	return digest
}
