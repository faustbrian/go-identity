//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestAnonymizedSessionCompletionChecksCurrentResidueAndCommitsOnce(t *testing.T) {
	ctx, pool, _ := anonymizedSessionPayloadDatabase(t)
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	const tenant, subject = "completion-tenant", "target"
	storeAnonymizedSessionPayload(t, ctx, pool, tenant, subject, "target-completion-session", "active")
	storeAnonymizedSessionPayload(t, ctx, pool, tenant, "neighbor", "unrelated-completion-session", "active")
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	seedDisposedUpdateRecoveryAdmission(t, ctx, pool, tenant, subject, cascade)
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: subject, CascadeID: cascade, Generation: 1}
	var fingerprint [32]byte
	for i := range fingerprint {
		fingerprint[i] = 0x41
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x51})
	if err != nil {
		t.Fatal(err)
	}
	config := SessionAnonymizationCompletionConfiguration{Repository: Config{Schema: "session_store", MaximumDuration: 4 * time.Second},
		ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: fingerprint}, RetentionPolicyVersion: 7,
		CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
	worker, err := NewAnonymizedSessionCompletion(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	applySessionCompletionFixtureMigrations(t, ctx, pool, []migrations.Source{
		UserAnonymizeSessionAcknowledgementMigrationSource{Schema: "session_store", Version: 1},
	})
	if got, err := worker.Complete(ctx, scope); err == nil || got.Acknowledgement.Valid() {
		t.Fatal("missing selected history must not be interpreted as drained", err)
	}
	if got, err := worker.Status(ctx, scope); !errors.Is(err, ErrRecordAbsent) || got.Valid() {
		t.Fatal("missing history cannot persist an acknowledgement", err)
	}
	installSessionCompletionCleanupFixture(t, ctx, pool)
	setHold := func(held bool) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=$3,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+CASE WHEN $3 THEN 1 ELSE 0 END
 WHERE tenant_id=$1 AND user_id=$2`, tenant, subject, held); err != nil {
			t.Fatal(err)
		}
	}
	setHold(true)
	if got, err := worker.Complete(ctx, scope); err != nil || got.State != SessionAnonymizationHeld || got.Acknowledgement.Valid() {
		t.Fatal("current hold cannot acknowledge the session consumer", err)
	}
	setHold(false)
	if got, err := worker.Complete(ctx, scope); err != nil || got.State != SessionAnonymizationRemaining || got.Acknowledgement.Valid() {
		t.Fatal("a real session payload must prevent completion", err)
	}
	wrong := scope
	wrong.Generation++
	if got, err := worker.Complete(ctx, wrong); err == nil || got.Acknowledgement.Valid() {
		t.Fatal("a foreign generation cannot acknowledge this session consumer", err)
	}
	cleaner, err := NewAnonymizedSessionPayloadCleaner(pool, config.Repository, config.ConsumerContract, config.RetentionPolicyVersion)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := cleaner.Sweep(ctx, scope, 1); err != nil || got.Removed != 1 || got.State != SessionPayloadsDrained {
		t.Fatal("remove the only target payload through the owned native cleaner", got, err)
	}
	type outcome struct {
		result SessionAnonymizationCompletionResult
		err    error
	}
	results := make(chan outcome, 2)
	for range 2 {
		go func() {
			result, callErr := worker.Complete(ctx, scope)
			results <- outcome{result, callErr}
		}()
	}
	first, second := <-results, <-results
	if first.err != nil || second.err != nil || first.result.State != SessionAnonymizationApplied || second.result.State != SessionAnonymizationApplied ||
		!first.result.Acknowledgement.Valid() || first.result.Acknowledgement.Record() != second.result.Acknowledgement.Record() {
		t.Fatal("concurrent deliveries must return only the original applied acknowledgement", first.err, second.err)
	}
	// A hold placed after the acknowledgement never hides it.
	setHold(true)
	if got, err := worker.Complete(ctx, scope); err != nil || got.State != SessionAnonymizationApplied || got.Acknowledgement.Record() != first.result.Acknowledgement.Record() {
		t.Fatal("a hold after the acknowledgement hid the committed completion", got.State, err)
	}
	setHold(false)
	_, err = pool.Raw().Exec(ctx, `UPDATE session_store.user_anonymize_acknowledgements
 SET occurred_at=occurred_at+interval '1 second' WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1`, tenant, string(cascade))
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "user_anonymize_acknowledgement_guard" {
		t.Fatal("the installed storage guard must reject a checkpoint rewrite", err)
	}
	newKey, err := identity.NewLifecycleAcknowledgementEvidenceKey(6, [32]byte{0x61})
	if err != nil {
		t.Fatal(err)
	}
	config.CurrentKeyVersion = 6
	config.RetainedKeys[6] = newKey
	restarted, err := NewAnonymizedSessionCompletion(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.Status(ctx, scope); err != nil || got.Record() != first.result.Acknowledgement.Record() {
		t.Fatal("restart and key rotation must preserve original acknowledgement bytes", err)
	}
	ownerTx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ownerTx.Rollback(ctx) }()
	if _, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, ownerTx, scope, kernel.UserAnonymizeConsumerSelection{
		ID: "identity/session", Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion,
	}); err != nil {
		t.Fatal("owner must hold the original admission for a borrowed read", err)
	}
	if got, err := restarted.ReadUserAnonymizeSessionCompletion(ctx, ownerTx, scope); err != nil || got.Record() != first.result.Acknowledgement.Record() {
		t.Fatal("the borrowed owner transaction must recover the original acknowledgement with the retained key", err)
	}
	if err := ownerTx.Commit(ctx); err != nil {
		t.Fatal("reading the checkpoint must not consume the owner's transaction", err)
	}
	wrong = scope
	wrong.UserID = "neighbor"
	if got, err := restarted.Status(ctx, wrong); !errors.Is(err, ErrRecordAbsent) || got.Valid() {
		t.Fatal("an unrelated subject cannot read this acknowledgement", err)
	}
	var checkpointCount, neighborCount int
	var state, userDisposition string
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.user_anonymize_acknowledgements WHERE tenant_id=$1),
 (SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND user_id='neighbor'),
 (SELECT state FROM identity.user_anonymize_cascades WHERE tenant_id=$1 AND cascade_id=$3),
 (SELECT privacy_disposition FROM identity.users WHERE tenant_id=$1 AND user_id=$2)`, tenant, subject, string(cascade)).Scan(&checkpointCount, &neighborCount, &state, &userDisposition); err != nil ||
		checkpointCount != 1 || neighborCount != 1 || state != "pending" || userDisposition != "anonymization-pending" {
		t.Fatal("completion must not acknowledge other accounts or move the owner lifecycle", err)
	}
}

func installSessionCompletionCleanupFixture(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	const schema = "session_store"
	applySessionCompletionFixtureMigrations(t, ctx, pool, []migrations.Source{
		AccountSetMigrationSource{Schema: schema, Version: 2},
		UserAnonymizeAccountMemberMigrationSource{Schema: schema, Version: 3},
		LastLoginMethodMigrationSource{Schema: schema, Version: 4, ValidationVersion: 5},
		UserAnonymizeUpdateDispositionMigrationSource{Schema: schema, Version: 6, ValidationVersion: 7},
		UserAnonymizeUpdateSubjectMigrationSource{Schema: schema, Version: 8},
		UserAnonymizeRotationDispositionMigrationSource{Schema: schema, Version: 9, ValidationVersion: 10},
		UserAnonymizeRotationSubjectMigrationSource{Schema: schema, Version: 11},
		UserAnonymizeRotationPredecessorMigrationSource{Schema: schema, Version: 12},
		OrganizationSelectionMigrationSource{Schema: schema, Version: 13},
		UserAnonymizeOrganizationSelectionDispositionMigrationSource{Schema: schema, Version: 14, ValidationVersion: 15},
		UserAnonymizeOrganizationSelectionSubjectMigrationSource{Schema: schema, Version: 16},
		SSORecoverySessionMigrationSource{Schema: schema, Version: 17},
		SSORecoverySessionUseMigrationSource{Schema: schema, Version: 18},
		UserAnonymizeSSORecoveryDispositionMigrationSource{Schema: schema, Version: 19, ValidationVersion: 20},
		UserAnonymizeSSORecoveryRecipientMigrationSource{Schema: schema, Version: 21},
		PreAuthMigrationSource{Schema: schema, Version: 22},
		PreAuthIssueMigrationSource{Schema: schema, Version: 23},
		UserAnonymizeSSOPreAuthDispositionMigrationSource{Schema: schema, Version: 24, ValidationVersion: 25},
		UserAnonymizeSSOPreAuthRecipientProjectionMigrationSource{Schema: schema, Version: 26},
		UserAnonymizeSSOPreAuthRecipientIndexMigrationSource{Schema: schema, Version: 27},
	})
}

func applySessionCompletionFixtureMigrations(t *testing.T, ctx context.Context, pool *database.Pool, sources []migrations.Source) {
	t.Helper()
	for _, source := range sources {
		steps, err := source.Load(ctx)
		if err != nil {
			t.Fatalf("load %T: %v", source, err)
		}
		for _, step := range steps {
			if step.TransactionMode() == migrations.TransactionModeNone {
				if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("install concurrent cleanup history", step.Name(), err)
				}
				continue
			}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal("install transactional cleanup history", step.Name(), err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
}
