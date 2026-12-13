//go:build integration

package reference_test

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// The returned proof must run after the fixture releases the hold and before
// material pages change factor, recovery-set or proof custody. The caller owns
// that ordering so every selected worker can first prove its held no-op.
// Zero-valued origins omit that producer for this subject; foreign originals
// come from the fixture's captured results for another genuine subject.
func proveReferenceMFAMaterialOutputHold(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet,
	admitted identity.CommandResult, worker *reference.UserAnonymizationMFAMaterialWorker,
	totp, otp referenceNativeEnrollmentRecoveryOrigin, otpSibling *referenceNativeEnrollmentRecoveryOrigin,
	regenerated referenceNativeRecoveryRegenerationOrigin, foreignOriginals ...identity.CommandID) func() {
	t.Helper()
	receipt := admitted.UserAnonymize
	if worker == nil || admitted.Outcome != identity.CommitOutcomeCommitted || receipt == nil || !receipt.LegalHold ||
		receipt.Status != identity.RevocationPending || admitted.Binding.UserID == "" ||
		admitted.Binding.ActorID == identity.ActorID(admitted.Binding.UserID) {
		t.Fatal("MFA material output proof requires the genuine held admission and selected public worker")
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	hasTOTP := totp.query.CommandID != ""
	hasOTP := otp.query.CommandID != ""
	hasRegeneration := regenerated.query.CommandID != ""
	if !hasTOTP && !hasOTP && !hasRegeneration {
		t.Fatal("MFA output proof requires at least one captured original of the admitted subject")
	}
	enrollments := make([]referenceNativeEnrollmentRecoveryOrigin, 0, 3)
	if hasTOTP {
		enrollments = append(enrollments, totp)
	}
	if hasOTP {
		enrollments = append(enrollments, otp)
	}
	if otpSibling != nil {
		if !hasOTP {
			t.Fatal("an OTP sibling requires the target's captured original OTP enrollment")
		}
		enrollments = append(enrollments, *otpSibling)
	}
	for _, origin := range enrollments {
		if origin.query.OperationID != "identity.mfa.enable" || origin.query.TenantID != scope.TenantID ||
			origin.query.UserID != scope.UserID || origin.query.CommandID == "" || origin.query.RecordID == "" {
			t.Fatal("MFA output proof requires captured genuine enrollments of the admitted subject")
		}
	}
	if hasRegeneration && (regenerated.query.OperationID != "identity.mfa.recovery-regenerate" ||
		regenerated.query.TenantID != scope.TenantID || regenerated.query.UserID != scope.UserID ||
		len(regenerated.original.RecoveryCodes.Codes) != 0) {
		t.Fatal("MFA output proof requires the captured credential-free original regeneration")
	}
	var commands []identity.CommandID
	for _, origin := range enrollments {
		commands = append(commands, origin.query.CommandID)
	}
	if hasRegeneration {
		commands = append(commands, regenerated.query.CommandID)
	}
	for i, command := range commands {
		for _, other := range commands[i+1:] {
			if command == other {
				t.Fatal("MFA output origins must identify distinct genuine commands")
			}
		}
	}
	for _, foreign := range foreignOriginals {
		if _, err := identity.ParseCommandID(string(foreign)); err != nil {
			t.Fatal("foreign absence proof requires a captured canonical command", err)
		}
		for _, own := range commands {
			if foreign == own {
				t.Fatal("foreign absence proof must not substitute a target's own original")
			}
		}
	}

	var wantTOTP referenceNativeTOTPEnrollmentOutputSnapshot
	if hasTOTP {
		wantTOTP = observeReferenceNativeTOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, scope.UserID)
		if wantTOTP.commandID != totp.query.CommandID || wantTOTP.factorID != totp.query.RecordID ||
			!wantTOTP.generated || wantTOTP.marked {
			t.Fatal("captured target TOTP enrollment must retain its own live generated output")
		}
	}
	var wantOTP referenceOTPEnrollmentOutputSnapshot
	if hasOTP {
		wantOTP = observeReferenceOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, otp)
		if !wantOTP.generated || wantOTP.marked {
			t.Fatal("captured target OTP enrollment must retain its own live generated output")
		}
	}
	var siblingBefore referenceOTPEnrollmentOutputSnapshot
	if otpSibling != nil {
		siblingBefore = observeReferenceOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, *otpSibling)
		if !siblingBefore.generated || siblingBefore.marked {
			t.Fatal("captured OTP sibling must retain its own live generated output")
		}
	}
	var wantRegeneration referenceNativeRecoveryRegenerationOutputSnapshot
	if hasRegeneration {
		wantRegeneration = observeReferenceNativeRecoveryRegenerationOutput(t, ctx, f.pool.Raw(), scope, regenerated)
		if !wantRegeneration.generated || wantRegeneration.marked {
			t.Fatal("captured target regeneration must retain its own live generated output")
		}
	}
	admin := identity.UserID(admitted.Binding.ActorID)
	adminBefore := observeReferenceNativeTOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, admin)
	if !adminBefore.generated || adminBefore.marked {
		t.Fatal("unrelated administrator must retain its own live generated output")
	}
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	assertCustody := func(held bool) {
		t.Helper()
		if hasTOTP && observeReferenceNativeTOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, scope.UserID) != wantTOTP {
			t.Fatal("public MFA output disposal changed original TOTP custody")
		}
		if hasOTP && observeReferenceOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, otp) != wantOTP {
			t.Fatal("public MFA output disposal changed original OTP custody")
		}
		if hasRegeneration && observeReferenceNativeRecoveryRegenerationOutput(t, ctx, f.pool.Raw(), scope, regenerated) != wantRegeneration {
			t.Fatal("public MFA output disposal changed original regeneration custody")
		}
		if observeReferenceNativeTOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, admin) != adminBefore {
			t.Fatal("public MFA output disposal changed unrelated administrator output")
		}
		if otpSibling != nil && observeReferenceOTPEnrollmentOutput(t, ctx, f.pool.Raw(), scope, *otpSibling) != siblingBefore {
			t.Fatal("public MFA output disposal changed the unrelated OTP sibling output")
		}
		if observeReferenceSignupOutputAdmission(t, ctx, f, scope, held) != pending {
			t.Fatal("public MFA output disposal changed or acknowledged the original pending admission")
		}
		assertReferenceNativeTOTPPending(t, ctx, f.pool.Raw(), scope)
		if hasTOTP {
			totp.assertRecovery(t, ctx, features)
		}
		if hasOTP {
			assertReferenceOTPEnrollmentRecovery(t, ctx, features, otp)
		}
		if otpSibling != nil {
			assertReferenceOTPEnrollmentRecovery(t, ctx, features, *otpSibling)
		}
		if hasRegeneration {
			regenerated.assertRecovery(t, ctx, features)
		}
	}
	assertCustody(true)
	totpOriginal, otpOriginal, regenerationOriginal := totp.query.CommandID, otp.query.CommandID, regenerated.query.CommandID
	if !hasTOTP {
		totpOriginal = commands[0]
	}
	if !hasOTP {
		otpOriginal = commands[0]
	}
	if !hasRegeneration {
		regenerationOriginal = commands[0]
	}
	for range 2 {
		if got, err := worker.DisposeTOTPEnrollmentOutput(ctx, scope, totpOriginal); err != nil ||
			got != (kernel.UserAnonymizeTOTPEnrollmentOutputResult{Status: kernel.UserAnonymizeTOTPEnrollmentOutputHeld}) {
			t.Fatal("public TOTP output owner did not preserve the current lawful hold", err)
		}
		assertCustody(true)
		if got, err := worker.DisposeOTPEnrollmentOutput(ctx, scope, otpOriginal); err != nil ||
			got != (kernel.UserAnonymizeOTPEnrollmentOutputResult{Status: kernel.UserAnonymizeOTPEnrollmentOutputHeld}) {
			t.Fatal("public OTP output owner did not preserve the current lawful hold", err)
		}
		assertCustody(true)
		if got, err := worker.DisposeRecoveryRegenerationOutput(ctx, scope, regenerationOriginal); err != nil ||
			got != (kernel.UserAnonymizeRecoveryRegenerationOutputResult{Status: kernel.UserAnonymizeRecoveryRegenerationOutputHeld}) {
			t.Fatal("public regeneration output owner did not preserve the current lawful hold", err)
		}
		assertCustody(true)
	}

	return func() {
		t.Helper()
		pending.holdVersion++
		assertCustody(false)
		assertAbsent := func() {
			t.Helper()
			originals := append([]identity.CommandID{adminBefore.commandID}, commands...)
			originals = append(originals, foreignOriginals...)
			for _, original := range originals {
				if original != totp.query.CommandID {
					if got, err := worker.DisposeTOTPEnrollmentOutput(ctx, scope, original); err != nil ||
						got != (kernel.UserAnonymizeTOTPEnrollmentOutputResult{Status: kernel.UserAnonymizeTOTPEnrollmentOutputAbsent}) {
						t.Fatal("public TOTP output owner attributed another method or subject's original", err)
					}
					assertCustody(false)
				}
				isOTPSibling := otpSibling != nil && original == otpSibling.query.CommandID
				if original != otp.query.CommandID && !isOTPSibling {
					if got, err := worker.DisposeOTPEnrollmentOutput(ctx, scope, original); err != nil ||
						got != (kernel.UserAnonymizeOTPEnrollmentOutputResult{Status: kernel.UserAnonymizeOTPEnrollmentOutputAbsent}) {
						t.Fatal("public OTP output owner attributed another method or subject's original", err)
					}
					assertCustody(false)
				}
				if original != regenerated.query.CommandID {
					if got, err := worker.DisposeRecoveryRegenerationOutput(ctx, scope, original); err != nil ||
						got != (kernel.UserAnonymizeRecoveryRegenerationOutputResult{Status: kernel.UserAnonymizeRecoveryRegenerationOutputAbsent}) {
						t.Fatal("public regeneration output owner attributed another operation or subject's original", err)
					}
					assertCustody(false)
				}
			}
		}
		assertAbsent()
		for range 2 {
			if hasTOTP {
				if got, err := worker.DisposeTOTPEnrollmentOutput(ctx, scope, totp.query.CommandID); err != nil ||
					got != (kernel.UserAnonymizeTOTPEnrollmentOutputResult{Status: kernel.UserAnonymizeTOTPEnrollmentOutputStaged}) {
					t.Fatal("public TOTP output owner lost the exact committed disposition or its replay", err)
				}
				wantTOTP.generated, wantTOTP.empty, wantTOTP.marked, wantTOTP.exactMarker = false, true, true, true
				wantTOTP.outputDigest = wantTOTP.emptyOutputDigest
				assertCustody(false)
			}
			if hasOTP {
				if got, err := worker.DisposeOTPEnrollmentOutput(ctx, scope, otp.query.CommandID); err != nil ||
					got != (kernel.UserAnonymizeOTPEnrollmentOutputResult{Status: kernel.UserAnonymizeOTPEnrollmentOutputStaged}) {
					t.Fatal("public OTP output owner lost the exact committed disposition or its replay", err)
				}
				wantOTP.generated, wantOTP.empty, wantOTP.marked, wantOTP.exactMarker, wantOTP.output = false, true, true, true, ""
				assertCustody(false)
			}
			if hasRegeneration {
				if got, err := worker.DisposeRecoveryRegenerationOutput(ctx, scope, regenerated.query.CommandID); err != nil ||
					got != (kernel.UserAnonymizeRecoveryRegenerationOutputResult{Status: kernel.UserAnonymizeRecoveryRegenerationOutputStaged}) {
					t.Fatal("public regeneration output owner lost the exact committed disposition or its replay", err)
				}
				wantRegeneration.generated, wantRegeneration.empty, wantRegeneration.marked, wantRegeneration.exactMarker, wantRegeneration.outputDigest = false, true, true, true, ""
				assertCustody(false)
			}
		}
		assertAbsent()
	}
}
