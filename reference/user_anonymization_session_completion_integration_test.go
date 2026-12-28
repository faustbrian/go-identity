//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationSessionCompletion(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeSessionCompletion: true,
	}, true)
}

func installReferenceSessionCompletionNativeIndexes(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("completion initialized without all selected physical indexes")
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct {
		name   string
		source func() (migrations.Source, error)
	}{
		{reference.UserAnonymizationAccountMemberMigrationNamespace, stores.UserAnonymizationAccountMemberMigrationSource},
		{reference.UserAnonymizationUpdateSnapshotMigrationNamespace, stores.UserAnonymizationUpdateSnapshotMigrationSource},
		{reference.UserAnonymizationRotationSnapshotMigrationNamespace, stores.UserAnonymizationRotationSnapshotMigrationSource},
		{reference.UserAnonymizationOrganizationSelectionMigrationNamespace, stores.UserAnonymizationOrganizationSelectionMigrationSource},
		{reference.UserAnonymizationSSORecoverySessionMigrationNamespace, stores.UserAnonymizationSSORecoverySessionMigrationSource},
		{reference.UserAnonymizationSSOPreAuthMigrationNamespace, stores.UserAnonymizationSSOPreAuthMigrationSource},
	} {
		source, err := entry.source()
		if err != nil {
			t.Fatal("load the selected native index source", entry.name, err)
		}
		namespace, err := backend.ForNamespace(entry.name)
		if err != nil {
			t.Fatal(err)
		}
		runner, err := migrations.NewRunner(source, namespace)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runner.Up(ctx); err != nil {
			t.Fatal("apply the selected native index history", entry.name, err)
		}
	}
}

func configureReferenceSessionAnonymizationCompletion(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x54})
	if err != nil {
		t.Fatal(err)
	}
	n, s := c.UserAnonymization, c.Session
	n.SessionCompletion = &reference.UserAnonymizationSessionCompletionConfig{
		CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}, EnableOwnerApplication: true,
	}
	n.EnableSessionPayloadSweep, n.EnableAccountMemberSweep, n.EnableLastLoginMethodSweep = true, true, true
	n.EnableUpdateSnapshotSweep, n.EnableRotationSnapshotSweep, n.EnableOrganizationSelectionSweep = true, true, true
	n.EnableSSORecoverySessionSweep, n.EnableSSOPreAuthSweep = true, true
	s.RotationHistory, s.AccountSetHistory, s.AccountSetAnonymizationHistory, s.LastLoginMethodHistory = true, true, true, true
	s.DeviceHistory, s.UpdateSnapshotAnonymizationHistory, s.RotationSnapshotAnonymizationHistory = true, true, true
	s.OrganizationSelectionHistory, s.OrganizationSelectionAnonymizationHistory = true, true
	s.SSORecoverySessionHistory, s.SSORecoverySessionAnonymizationHistory, s.SSORecoveryPreAuthAnonymizationHistory = true, true, true
}

func proveReferenceSessionCompletionRequiresPhysicalStorage(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, schema string) {
	t.Helper()
	for _, entry := range [][2]string{{schema, "user_anonymize_acknowledgements"}, {"identity", "user_anonymize_consumer_applications"}} {
		func() {
			original := pgx.Identifier{entry[0], entry[1]}.Sanitize()
			displaced := pgx.Identifier{entry[0], "displaced_session_acknowledgements"}.Sanitize()
			if _, err := f.pool.Raw().Exec(ctx, "ALTER TABLE "+original+" RENAME TO displaced_session_acknowledgements"); err != nil {
				t.Fatal("displace the selected disposable checkpoint table", err)
			}
			defer func() {
				if _, err := f.pool.Raw().Exec(ctx, "ALTER TABLE "+displaced+" RENAME TO "+pgx.Identifier{entry[1]}.Sanitize()); err != nil {
					t.Error("restore the selected disposable checkpoint table", err)
				}
			}()
			if err := features.Initialize(ctx); err == nil {
				t.Fatal("an applied ledger must not mask a missing session owner table", entry[1])
			}
		}()
	}
}

func proveReferenceSessionAnonymizationCompletion(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, admitted identity.CommandResult, schema string, expectHeld bool) {
	t.Helper()
	r := admitted.UserAnonymize
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID, CascadeID: r.CascadeID, Generation: r.Generation}
	worker, err := features.UserAnonymizationSessionCompletion()
	if err != nil {
		t.Fatal("the explicitly initialized graph must expose completion", err)
	}
	// The settlement journey reaches this proof after an earlier owner proof
	// released the admission's hold; every other journey must still hold it,
	// so the caller states which and the hold proof cannot be skipped.
	var held bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT legal_hold FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)).Scan(&held); err != nil || held != expectHeld {
		t.Fatal("the target's admission hold is not in the journey's expected state", held, expectHeld, err)
	}
	if got, err := worker.ApplyToOwner(ctx, scope); err == nil || got != (kernel.AppliedUserAnonymizeSession{}) {
		t.Fatal("owner application must refuse a generation without the native checkpoint", err)
	}
	if held {
		if got, err := worker.Complete(ctx, scope); err != nil || got.State != sessionpg.SessionAnonymizationHeld || got.Acknowledgement.Valid() {
			t.Fatal("a real admitted hold must prevent acknowledgement", err)
		}
		if got, err := worker.Status(ctx, scope); !errors.Is(err, sessionpg.ErrRecordAbsent) || got.Valid() {
			t.Fatal("held session data must not produce status evidence", err)
		}
		tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("release only the disposable target's current fixture hold", err)
		}
	}
	if got, err := worker.Complete(ctx, scope); err != nil || got.State != sessionpg.SessionAnonymizationRemaining || got.Acknowledgement.Valid() {
		t.Fatal("real session data must prevent completion after release", err)
	}
	cleaner, err := features.UserAnonymizationSessionPayloads()
	if err != nil {
		t.Fatal(err)
	}
	removed := 0
	for range 16 {
		batch, err := cleaner.Sweep(ctx, scope, 1)
		if err != nil {
			t.Fatal("drain genuine sessions through the selected native Go worker", err)
		}
		removed += batch.Removed
		if batch.State == sessionpg.SessionPayloadsDrained {
			break
		}
	}
	if removed == 0 {
		t.Fatal("the journey must have removed genuine session data")
	}
	result, err := worker.Complete(ctx, scope)
	if err != nil || result.State != sessionpg.SessionAnonymizationApplied || !result.Acknowledgement.Valid() {
		t.Fatal("drained admitted session history must produce the sole acknowledgement", err)
	}
	record := result.Acknowledgement.Record()
	if record.CascadeID != scope.CascadeID || record.Generation != scope.Generation || record.ConsumerID != "identity/session" || record.Status != identity.LifecycleAcknowledgementApplied {
		t.Fatal("completion did not bind the exact consumer and generation")
	}
	if got, err := worker.Status(ctx, scope); err != nil || got.Record() != record {
		t.Fatal("status must authenticate the same original evidence", err)
	}
	if got, err := worker.Complete(ctx, scope); err != nil || got.State != sessionpg.SessionAnonymizationApplied || got.Acknowledgement.Record() != record {
		t.Fatal("retry must recover the same original evidence", err)
	}
	if got, err := worker.ApplicationStatus(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeSessionApplicationAbsent) || got != (kernel.AppliedUserAnonymizeSession{}) {
		t.Fatal("session completion must not implicitly apply its receipt to the owner", err)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != record.Digest || applied.EvidenceKeyVersion != record.EvidenceKeyVersion || applied.AppliedAt.IsZero() {
		t.Fatal("the owner must apply the actual native acknowledgement in its own transaction", err)
	}
	if got, err := worker.ApplyToOwner(ctx, scope); err != nil || got != applied {
		t.Fatal("exact retry must recover the immutable owner's application", err)
	}
	if got, err := worker.ApplicationStatus(ctx, scope); err != nil || got != applied {
		t.Fatal("owner status must recover the same application without replaying it", err)
	}
	var state, disposition string
	var checkpoints int
	table := pgx.Identifier{schema, "user_anonymize_acknowledgements"}.Sanitize()
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state FROM identity.user_anonymize_cascades WHERE tenant_id=$1 AND cascade_id=$3),
 (SELECT privacy_disposition FROM identity.users WHERE tenant_id=$1 AND user_id=$2),
 (SELECT count(*) FROM `+table+` WHERE tenant_id=$1 AND cascade_id=$3)`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID)).Scan(&state, &disposition, &checkpoints); err != nil ||
		state != "pending" || disposition != "anonymization-pending" || checkpoints != 1 {
		t.Fatal("session completion must not finalize the user or create multiple acknowledgements", err)
	}
}
