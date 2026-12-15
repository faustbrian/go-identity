//go:build integration

package postgres

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

func TestBearerAliasOrphanPayloadPreventsAnonymizationAcknowledgement(t *testing.T) {
	ctx, pool, _ := anonymizedSessionPayloadDatabase(t)
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	installSessionCompletionCleanupFixture(t, ctx, pool)
	history, err := (BearerAliasMigrationSource{Schema: "session_store", Version: 900}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	const tenant, subject = "alias-completion-tenant", "target"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, tenant, subject); err != nil {
		t.Fatal(err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	seedDisposedUpdateRecoveryAdmission(t, ctx, pool, tenant, subject, cascade)
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: subject, CascadeID: cascade, Generation: 1}
	seedBearerAliasDispositionPayload(t, ctx, pool, tenant, subject, "already-deleted-source", "orphan-target")
	seedBearerAliasDispositionPayload(t, ctx, pool, tenant, "neighbor", "neighbor-source", "orphan-neighbor")
	var fingerprint [32]byte
	for i := range fingerprint {
		fingerprint[i] = 0x41
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x51})
	if err != nil {
		t.Fatal(err)
	}
	config := SessionAnonymizationCompletionConfiguration{Repository: Config{Schema: "session_store", MaximumDuration: 4 * time.Second}, ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: fingerprint}, RetentionPolicyVersion: 7, CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
	applySessionCompletionFixtureMigrations(t, ctx, pool, []migrations.Source{UserAnonymizeSessionAcknowledgementMigrationSource{Schema: "session_store", Version: 901}})
	completion, err := NewAnonymizedSessionCompletion(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := completion.Complete(ctx, scope); err != nil || got.State != SessionAnonymizationRemaining || got.Acknowledgement.Valid() {
		t.Fatal("orphan bearer lookup payload falsely acknowledged complete", got.State, err)
	}
	cleaner, err := NewAnonymizedSessionPayloadCleaner(pool, config.Repository, config.ConsumerContract, config.RetentionPolicyVersion)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := cleaner.Sweep(ctx, scope, 1); err != nil || got != (SessionPayloadSweepResult{Removed: 1, State: SessionPayloadsDrained}) {
		t.Fatal("admitted unheld alias-only scope did not drain within cap", got, err)
	}
	if got, err := completion.Complete(ctx, scope); err != nil || got.State != SessionAnonymizationApplied || !got.Acknowledgement.Valid() {
		t.Fatal("disposed alias did not permit original sealed acknowledgement", got.State, err)
	}
	var payloads, effects int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.bearer_alias_payloads),(SELECT count(*) FROM session_store.bearer_aliases)`).Scan(&payloads, &effects); err != nil || payloads != 1 || effects != 2 {
		t.Fatal("alias acknowledgement crossed scope or destroyed retained effects", payloads, effects, err)
	}
}

// These are structural payloads for the admitted cleanup-owner fixture, not
// credentials or authorizations. The genuine issuer path is exercised by the
// canonical password-browser acceptance test before native cleanup is invoked.
func seedBearerAliasDispositionPayload(t *testing.T, ctx context.Context, pool *database.Pool, tenant, user, source, seed string) {
	t.Helper()
	id := md5.Sum([]byte("alias-disposition:" + seed))
	digest := sha256.Sum256([]byte("alias-disposition:" + seed))
	if _, err := pool.Raw().Exec(ctx, `WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.session.bearer-issue',$3,1,decode('01','hex')) RETURNING command_id,tenant_id,purpose
) INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM claim`, id[:], tenant, digest[:]); err != nil {
		t.Fatal(err)
	}
	issued := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := pool.Raw().Exec(ctx, bearerAliasInsertSQL(`"session_store"`), tenant, id[:], "identity.session.bearer-issue", digest[:], issued, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, bearerAliasPayloadInsertSQL(`"session_store"`), tenant, id[:], user, source, "1", "api", int64(1), digest[:], issued.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
}
