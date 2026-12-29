//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

// TestReferencePostgresUserAnonymizationPasswordCompletion selects the
// identity/password checkpoint on a graph that committed every staged Password
// preparation, erases the admitted target's Password residue through the
// implied workers, then seals, applies and reads the checkpoint.
func TestReferencePostgresUserAnonymizationPasswordCompletion(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true,
		anonymizePasswordCompletion: true,
	}, true)
}

const referencePasswordAnonymizationKeyVersion = 17

func preparePasswordCompletionCutovers(selected *reference.UserAnonymizationConfiguration) {
	selected.PreparePasswordMaterialErasureHistory = true
	selected.PreparePasswordSigninRecordSweepHistory = true
	selected.PreparePasswordReauthenticationRecordSweepHistory = true
	selected.PreparePasswordMFAPrimarySweepHistory = true
}

func selectReferencePasswordCompletion(t *testing.T, selected *reference.UserAnonymizationConfiguration) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referencePasswordAnonymizationKeyVersion, [32]byte{0x70})
	if err != nil {
		t.Fatal(err)
	}
	selected.PreparePasswordMaterialErasureHistory = false
	selected.PreparePasswordSigninRecordSweepHistory = false
	selected.PreparePasswordReauthenticationRecordSweepHistory = false
	selected.PreparePasswordMFAPrimarySweepHistory = false
	// The genuine signup leaves kernel-owned output and input custody that
	// the residue gate reads, so select their erasers beside the checkpoint.
	selected.EnableSignupOutputErasure = true
	selected.EnableSignupInputErasure = true
	selected.PasswordCompletion = &reference.UserAnonymizationPasswordCompletionConfig{
		CurrentKeyVersion: referencePasswordAnonymizationKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referencePasswordAnonymizationKeyVersion: key},
	}
}

func proveReferencePasswordCompletion(t *testing.T, ctx context.Context, f liveStores, admitted identity.CommandResult) {
	t.Helper()
	stores, features := f.recomposePasswordCompletion()
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := stores.Close(bounded); err != nil {
			t.Error("close the Password completion graph", err)
		}
	})
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("Password completion initialized before its implied cutovers and storage")
	}
	request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/postgres", "identity/password/postgres"})
	request.CommandID = "migration_password_completion_01"
	var err error
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("password-completion-rollout"))
	if err != nil {
		t.Fatal(err)
	}
	if result, err := stores.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("apply the implied Password cutovers and the completion storage", err)
	}
	// The implied origin indexes build concurrently, outside the plan.
	installReferencePasswordAnonymizationOriginIndex(t, ctx, features, f.pool, stores.UserAnonymizationPasswordSigninRecordOriginMigrationSource,
		reference.UserAnonymizationPasswordSigninRecordIndexNamespace)
	installReferencePasswordAnonymizationOriginIndex(t, ctx, features, f.pool, stores.UserAnonymizationPasswordReauthenticationRecordOriginMigrationSource,
		reference.UserAnonymizationPasswordReauthenticationRecordIndexNamespace)
	installReferencePasswordAnonymizationOriginIndex(t, ctx, features, f.pool, stores.UserAnonymizationPasswordMFAPrimaryOriginMigrationSource,
		reference.UserAnonymizationPasswordMFAPrimaryIndexNamespace)
	// The implied input observation history installs through its own runner.
	installReferencePasswordChangeInputObservation(t, ctx, f)
	if err := features.Initialize(ctx); err != nil {
		var steps []string
		for _, step := range request.Plan.Steps {
			steps = append(steps, step.ID)
		}
		t.Fatal("initialize the Password completion graph", err, steps)
	}
	worker, err := features.UserAnonymizationPasswordCompletion()
	if err != nil {
		t.Fatal("the Password completion graph did not expose its worker", err)
	}
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	// The dedicated journey still holds the target; the settlement journeys'
	// webauthn proof has already released it. Release only the held case,
	// never re-hold here: a second hold-version bump after the proofs that
	// snapshotted it breaks them. The MFA settlement row does re-place the
	// hold, but before the signup output and MFA material proofs it feeds,
	// each of which releases it again before this proof runs.
	var held bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT legal_hold FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)).Scan(&held); err != nil {
		t.Fatal("read the target's fixture hold", err)
	}
	settlement := settlementGraph(t)
	switch {
	case settlement && held:
		t.Fatal("the settlement journey reached the Password proof with the target still held")
	case !settlement && !held:
		t.Fatal("the Password journey reached its proof with the target already released")
	case held:
		setReferenceUserLegalHold(t, ctx, f, scope, false)
	}
	if _, err := worker.ApplyToOwner(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) {
		t.Fatal("the owner did not report the absent Password checkpoint as pending", err)
	}
	if _, err := worker.CompletionStatus(ctx, scope); !errors.Is(err, passwordpg.ErrPasswordAnonymizationCheckpointAbsent) {
		t.Fatal("an absent Password checkpoint was readable", err)
	}
	if pending, err := worker.Complete(ctx, scope); err != nil || pending.State != passwordpg.PasswordAnonymizationRemaining {
		t.Fatal("the target's Password residue did not keep the checkpoint pending", pending.State, err)
	}
	erasePasswordCompletionResidue(t, ctx, features, scope)
	sealed, err := worker.Complete(ctx, scope)
	if err != nil || sealed.State != passwordpg.PasswordAnonymizationApplied {
		t.Fatal("seal the Password checkpoint once the residue is erased", sealed.State, sealed.Reason, err)
	}
	status, err := worker.CompletionStatus(ctx, scope)
	if err != nil || status.Record().ConsumerID != "identity/password" || status.Record().CascadeID != scope.CascadeID {
		t.Fatal("read the sealed Password checkpoint", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.EvidenceKeyVersion != referencePasswordAnonymizationKeyVersion || applied.AcknowledgementDigest == ([32]byte{}) {
		t.Fatal("apply the Password checkpoint to the owner", applied, err)
	}
	if again, err := worker.ApplicationStatus(ctx, scope); err != nil || again != applied {
		t.Fatal("the owner status did not read the applied Password record", again, err)
	}
	var recorded int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_consumer_applications
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1 AND consumer_id='identity/password'`, string(scope.TenantID), string(scope.CascadeID)).Scan(&recorded); err != nil || recorded != 1 {
		t.Fatal("the identity owner did not record exactly one Password application", recorded, err)
	}
}

// erasePasswordCompletionResidue drains every implied Password eraser and the
// selected signup output and input erasers for the target.
func erasePasswordCompletionResidue(t *testing.T, ctx context.Context, features reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope) {
	t.Helper()
	material, err := features.UserAnonymizationPasswordMaterial()
	if err != nil {
		t.Fatal("Password completion did not imply the verifier eraser", err)
	}
	if _, err := material.Erase(ctx, scope); err != nil {
		t.Fatal("erase the current verifier", err)
	}
	signin, err := features.UserAnonymizationPasswordSigninRecords()
	if err != nil {
		t.Fatal("Password completion did not imply the sign-in record sweep", err)
	}
	reauthentication, err := features.UserAnonymizationPasswordReauthenticationRecords()
	if err != nil {
		t.Fatal("Password completion did not imply the reauthentication record sweep", err)
	}
	primaries, err := features.UserAnonymizationPasswordMFAPrimaries()
	if err != nil {
		t.Fatal("Password completion did not imply the MFA primary sweep", err)
	}
	for name, sweep := range map[string]func(identity.CommandID) (identity.CommandID, bool, error){
		"sign-in records": func(after identity.CommandID) (identity.CommandID, bool, error) {
			got, err := signin.Sweep(ctx, scope, after, 16)
			return got.NextAfter, got.More, errors.Join(err, heldError(got.Held))
		},
		"reauthentication records": func(after identity.CommandID) (identity.CommandID, bool, error) {
			got, err := reauthentication.Sweep(ctx, scope, after, 16)
			return got.NextAfter, got.More, errors.Join(err, heldError(got.Held))
		},
		"MFA primaries": func(after identity.CommandID) (identity.CommandID, bool, error) {
			got, err := primaries.Sweep(ctx, scope, after, 16)
			return got.NextAfter, got.More, errors.Join(err, heldError(got.Held))
		},
	} {
		var after identity.CommandID
		for page := 0; ; page++ {
			next, more, err := sweep(after)
			if err != nil || page > 16 {
				t.Fatal("sweep "+name, page, err)
			}
			if !more {
				break
			}
			after = next
		}
	}
	output, err := features.UserAnonymizationSignupOutput()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := output.Erase(ctx, scope); err != nil {
		t.Fatal("erase the signup output", err)
	}
	input, err := features.UserAnonymizationSignupInput()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := input.Erase(ctx, scope); err != nil {
		t.Fatal("erase the signup input", err)
	}
}

func heldError(held bool) error {
	if held {
		return errors.New("held")
	}
	return nil
}
