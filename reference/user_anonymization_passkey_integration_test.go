//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	passkeypg "github.com/faustbrian/go-passkey/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

const referencePasskeyAnonymizationKeyVersion = 41

// The passkey consumer erases the target's real passkey mapping state after
// its hold is released and applies the acknowledgement to the owner.
func TestReferencePostgresUserAnonymizationPasskey(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true, userAnonymization: true, anonymizePasskey: true,
	}, true)
}

func configureReferencePasskeyAnonymization(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.UserAnonymization == nil || c.Passkey == nil {
		t.Fatal("the passkey consumer needs account anonymization on a passkey graph")
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referencePasskeyAnonymizationKeyVersion, [32]byte{0x41})
	if err != nil {
		t.Fatal(err)
	}
	c.UserAnonymization.Passkey = &reference.UserAnonymizationPasskeyConfig{
		CurrentKeyVersion: referencePasskeyAnonymizationKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referencePasskeyAnonymizationKeyVersion: key},
	}
}

func installReferenceUserAnonymizationPasskeyHistory(t *testing.T, ctx context.Context, stores reference.StoreSet, pool *database.Pool) {
	t.Helper()
	source, err := stores.UserAnonymizationPasskeyConsumerMigrations(ctx)
	if err != nil {
		t.Fatal("obtain selected passkey anonymization history", err)
	}
	db := stdlib.OpenDBFromPool(pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.UserAnonymizationPasskeyConsumerMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply native passkey anonymization history", err)
	}
}

// referencePasskeyRows is the target's passkey mapping state the consumer
// erases or keeps as tombstones.
type referencePasskeyRows struct {
	mappings, labelled, used, enrollments, signins int
}

func readReferencePasskeyRows(t *testing.T, ctx context.Context, f liveStores, user identity.UserID) referencePasskeyRows {
	t.Helper()
	var r referencePasskeyRows
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity_passkey.credentials WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity_passkey.credentials WHERE tenant_id=$1 AND user_id=$2 AND display_label IS NOT NULL),
 (SELECT count(*) FROM identity_passkey.credentials WHERE tenant_id=$1 AND user_id=$2 AND last_used_at IS NOT NULL),
 (SELECT count(*) FROM identity_passkey.enrollment_contexts WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM identity_passkey.signin_contexts WHERE tenant_id=$1 AND user_id=$2)`,
		string(otpTenant), string(user)).Scan(&r.mappings, &r.labelled, &r.used, &r.enrollments, &r.signins); err != nil {
		t.Fatal(err)
	}
	return r
}

// proveReferencePasskeyAnonymization erases the anonymized target's real
// passkey mapping state through the Reference worker: a hold erases nothing;
// once released, batches end in the applied acknowledgement, mappings keep
// their IDs without label or last use and every context is deleted; the
// owner application then records it, and every read replays without
// erasing again.
func proveReferencePasskeyAnonymization(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult) {
	t.Helper()
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	worker, err := features.UserAnonymizationPasskey()
	if err != nil {
		t.Fatal("initialized Reference passkey anonymization worker", err)
	}
	before := readReferencePasskeyRows(t, ctx, f, scope.UserID)
	if before.mappings == 0 {
		t.Fatal("the target has no genuine passkey mapping to erase", before)
	}
	var held bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT legal_hold FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if !held {
		t.Fatal("the passkey journey target is not held, so the hold refusal went unproved")
	}
	if got, err := worker.Contribute(ctx, scope, 1); err != nil || got.State != passkeypg.UserAnonymizePending || !got.Held || got.Acknowledgement.Valid() {
		t.Fatal("a held target must not erase or acknowledge", err, got.State)
	}
	if after := readReferencePasskeyRows(t, ctx, f, scope.UserID); after != before {
		t.Fatal("a hold erased passkey state", after)
	}
	if got, err := worker.ApplicationStatus(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizePasskeyApplicationAbsent) || got != (kernel.AppliedUserAnonymizePasskey{}) {
		t.Fatal("an owner application was recorded before the acknowledgement", err)
	}
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("release only the disposable target's fixture hold", err)
	}
	// One row per batch: every non-final batch stays pending.
	var completed passkeypg.UserAnonymizeResult
	for range 64 {
		completed, err = worker.Contribute(ctx, scope, 1)
		if err != nil {
			t.Fatal("passkey erasure batch", err)
		}
		if completed.State != passkeypg.UserAnonymizePending {
			break
		}
	}
	record := completed.Acknowledgement.Record()
	if completed.State != passkeypg.UserAnonymizeApplied || record.ConsumerID != "passkey" || record.CascadeID != scope.CascadeID || record.Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("the worker did not erase and acknowledge the admitted cascade", completed.State)
	}
	after := readReferencePasskeyRows(t, ctx, f, scope.UserID)
	if after.mappings != before.mappings || after.labelled != 0 || after.used != 0 || after.enrollments != 0 || after.signins != 0 {
		t.Fatal("erasure did not tombstone mappings and delete contexts", after)
	}
	if again, err := worker.Contribute(ctx, scope, 1); err != nil || again.Acknowledgement.Record() != record {
		t.Fatal("a repeated contribution did not return the original acknowledgement", err)
	}
	if status, err := worker.AcknowledgementStatus(ctx, scope); err != nil || status.Record() != record {
		t.Fatal("acknowledgement status did not return the original", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != record.Digest || applied.EvidenceKeyVersion != record.EvidenceKeyVersion || applied.AppliedAt.IsZero() {
		t.Fatal("the owner did not apply the exact passkey acknowledgement", err)
	}
	if again, err := worker.ApplyToOwner(ctx, scope); err != nil || again != applied {
		t.Fatal("a repeated owner application was not idempotent", err)
	}
	if status, err := worker.ApplicationStatus(ctx, scope); err != nil || status != applied {
		t.Fatal("application status did not return the original owner application", err)
	}
	if final := readReferencePasskeyRows(t, ctx, f, scope.UserID); final != after {
		t.Fatal("replays erased again", final)
	}
	t.Logf("passkey tombstoned %d mappings of cascade %s and applied it to the owner", after.mappings, scope.CascadeID)
}
