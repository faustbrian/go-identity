//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// referenceWebAuthnRows is the target's WebAuthn state the consumer erases.
type referenceWebAuthnRows struct {
	handles, credentials, keyed, ceremonies, effects, snapshots int
}

func readReferenceWebAuthnRows(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) referenceWebAuthnRows {
	t.Helper()
	var r referenceWebAuthnRows
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM webauthn.user_handles WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM webauthn.credentials WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM webauthn.credentials WHERE tenant_id=$1 AND user_id=$2 AND COALESCE(record->>'PublicKey','')<>''),
 (SELECT count(*) FROM webauthn.ceremonies WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM webauthn.effects WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM webauthn.effects WHERE tenant_id=$1 AND user_id=$2 AND (ceremony<>'{}'::jsonb OR COALESCE(before_credential,'{}'::jsonb)<>'{}'::jsonb OR COALESCE(after_credential,'{}'::jsonb)<>'{}'::jsonb))`,
		string(otpTenant), string(user)).Scan(&r.handles, &r.credentials, &r.keyed, &r.ceremonies, &r.effects, &r.snapshots); err != nil {
		t.Fatal(err)
	}
	return r
}

// proveReferenceWebAuthnAnonymization erases the anonymized target's real
// WebAuthn state through the Reference worker: a hold erases nothing; once
// released, batches end in the applied acknowledgement, credentials become
// keyless tombstones with their IDs, ceremonies are deleted, effect snapshots
// are emptied and only the opaque user handle row remains; the owner
// application then records it, and every read replays without erasing again.
func proveReferenceWebAuthnAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	if f.passkeyAnonymization {
		// The passkey consumer runs first, on the same held target, and puts
		// the fixture hold back for the webauthn proof that follows.
		proveReferencePasskeyAnonymization(t, ctx, f, features, admitted)
		tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND NOT legal_hold`, string(scope.TenantID), string(scope.UserID))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("restore the disposable target's fixture hold", err)
		}
	}
	worker, err := features.UserAnonymizationWebAuthn()
	if err != nil {
		t.Fatal("initialized Reference webauthn anonymization worker", err)
	}
	before := readReferenceWebAuthnRows(t, ctx, f, scope.UserID)
	if f.webauthnAbsent {
		// The not-applicable partition: this target's WebAuthn rows are
		// removed before the consumer first observes the cascade.
		for _, statement := range []string{
			`DELETE FROM webauthn.effects WHERE tenant_id=$1 AND user_id=$2`,
			`DELETE FROM webauthn.ceremonies WHERE tenant_id=$1 AND user_id=$2`,
			`DELETE FROM webauthn.credentials WHERE tenant_id=$1 AND user_id=$2`,
			`DELETE FROM webauthn.user_handles WHERE tenant_id=$1 AND user_id=$2`,
		} {
			if _, err := f.pool.Raw().Exec(ctx, statement, string(scope.TenantID), string(scope.UserID)); err != nil {
				t.Fatal("remove the target's WebAuthn fixture state", err)
			}
		}
		proveReferenceWebAuthnNotApplicable(t, ctx, f, worker, scope, readReferenceWebAuthnRows(t, ctx, f, scope.UserID))
		return
	}
	if before.credentials == 0 || before.keyed != before.credentials || before.handles != 1 || before.effects == 0 {
		t.Fatal("the target has no genuine WebAuthn state to erase", before)
	}
	var held bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT legal_hold FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)).Scan(&held); err != nil {
		t.Fatal(err)
	}
	// The admission fixture holds the target, so the held branch always runs.
	if !held {
		t.Fatal("the webauthn journey target is not held, so the hold refusal went unproved")
	}
	{
		if got, err := worker.Contribute(ctx, scope, 1); err != nil || got.State != webauthnpg.UserAnonymizePending || !got.Held || got.Acknowledgement.Valid() {
			t.Fatal("a held target must not erase or acknowledge", err)
		}
		if after := readReferenceWebAuthnRows(t, ctx, f, scope.UserID); after != before {
			t.Fatal("a hold erased WebAuthn state", after)
		}
		if got, err := worker.ApplicationStatus(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeWebAuthnApplicationAbsent) || got != (kernel.AppliedUserAnonymizeWebAuthn{}) {
			t.Fatal("an owner application was recorded before the acknowledgement", err)
		}
		t.Logf("webauthn erased nothing for the held target of cascade %s", scope.CascadeID)
		tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("release only the disposable target's fixture hold", err)
		}
	}
	// One row per batch: every non-final batch stays pending.
	var completed webauthnpg.UserAnonymizeResult
	for range 64 {
		completed, err = worker.Contribute(ctx, scope, 1)
		if err != nil {
			t.Fatal("webauthn erasure batch", err)
		}
		if completed.State != webauthnpg.UserAnonymizePending {
			break
		}
	}
	record := completed.Acknowledgement.Record()
	if completed.State != webauthnpg.UserAnonymizeApplied || record.ConsumerID != "webauthn" || record.CascadeID != scope.CascadeID || record.Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("the worker did not erase and acknowledge the admitted cascade", completed.State)
	}
	after := readReferenceWebAuthnRows(t, ctx, f, scope.UserID)
	if after.handles != 1 || after.credentials != before.credentials || after.keyed != 0 || after.ceremonies != 0 || after.effects != before.effects || after.snapshots != 0 {
		t.Fatal("erasure did not tombstone credentials, delete ceremonies and empty effect snapshots", after)
	}
	if again, err := worker.Contribute(ctx, scope, 1); err != nil || again.Acknowledgement.Record() != record {
		t.Fatal("a repeated contribution did not return the original acknowledgement", err)
	}
	if status, err := worker.AcknowledgementStatus(ctx, scope); err != nil || status.Record() != record {
		t.Fatal("acknowledgement status did not return the original", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != record.Digest || applied.EvidenceKeyVersion != record.EvidenceKeyVersion || applied.AppliedAt.IsZero() {
		t.Fatal("the owner did not apply the exact webauthn acknowledgement", err)
	}
	if again, err := worker.ApplyToOwner(ctx, scope); err != nil || again != applied {
		t.Fatal("a repeated owner application was not idempotent", err)
	}
	if status, err := worker.ApplicationStatus(ctx, scope); err != nil || status != applied {
		t.Fatal("application status did not return the original owner application", err)
	}
	if final := readReferenceWebAuthnRows(t, ctx, f, scope.UserID); final != after {
		t.Fatal("replays erased again", final)
	}
	t.Logf("webauthn erased %d credentials and %d effects of cascade %s and applied it to the owner", after.credentials, after.effects, scope.CascadeID)
}

// proveReferenceWebAuthnNotApplicable proves a target without WebAuthn rows is
// acknowledged not-applicable once its hold is released, and applied.
func proveReferenceWebAuthnNotApplicable(t *testing.T, ctx context.Context, f liveStores, worker *reference.UserAnonymizationWebAuthnWorker, scope kernel.UserAnonymizeCascadeScope, before referenceWebAuthnRows) {
	t.Helper()
	if before != (referenceWebAuthnRows{}) {
		t.Fatal("the not-applicable target holds WebAuthn state", before)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	completed, err := worker.Contribute(ctx, scope, 1)
	record := completed.Acknowledgement.Record()
	if err != nil || completed.State != webauthnpg.UserAnonymizeNotApplicable || record.ConsumerID != "webauthn" || record.Status != identity.LifecycleAcknowledgementNotApplicable {
		t.Fatal("a target without WebAuthn state was not acknowledged not-applicable", completed.State, err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != record.Digest {
		t.Fatal("the owner did not apply the not-applicable acknowledgement", err)
	}
}
