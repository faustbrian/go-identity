//go:build integration

package postgres

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type testUserAnonymizeNativeSessionSource struct {
	key identity.LifecycleAcknowledgementEvidenceKey
}

func (s testUserAnonymizeNativeSessionSource) ReadUserAnonymizeSessionCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.read(ctx, tx, scope, userAnonymizeAppliedSessionConsumer)
}

func (s testUserAnonymizeNativeSessionSource) ReadUserAnonymizeSessionCacheCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.read(ctx, tx, scope, userAnonymizeAppliedSessionCacheConsumer)
}

func (s testUserAnonymizeNativeSessionSource) ReadUserAnonymizePreferenceCompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.read(ctx, tx, scope, "identity/i18n")
}

func (s testUserAnonymizeNativeSessionSource) read(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope, consumer string) (identity.LifecycleAcknowledgementV1, error) {
	var wire []byte
	if err := tx.QueryRow(ctx, `SELECT wire FROM public.identity_test_applied_session_source
 WHERE tenant_id=$1 AND user_id=$2 AND cascade_id=$3 AND generation=$4::text::numeric AND consumer_id=$5`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), consumer).Scan(&wire); err != nil {
		return identity.LifecycleAcknowledgementV1{}, readFailure(ctx, err)
	}
	return identity.ParseLifecycleAcknowledgementV1(wire, s.key)
}

func proveUserAnonymizeSessionApplication(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contract, cacheContract, localeContract StatusConsumerContract) {
	t.Helper()
	admission := result.UserAnonymize
	scope := UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID, CascadeID: admission.CascadeID, Generation: admission.Generation}
	steps, err := (UserAnonymizeSessionApplicationMigrationSource{Version: 17}).Load(ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load the selected native owner migration", err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rollbackPreparation(tx) }()
	if _, err := tx.Exec(ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("install the exact owner application schema", err)
	}
	// This test supplies only canonical consumer-owned history. The caller is
	// the genuine coordinator admission above. The native session adapter and
	// its actual cleanup/migration are exercised in the session module.
	if _, err := tx.Exec(ctx, `CREATE TABLE public.identity_test_applied_session_source(
 tenant_id text NOT NULL,user_id text NOT NULL,cascade_id text NOT NULL,generation numeric NOT NULL,consumer_id text NOT NULL,wire bytea NOT NULL,
 PRIMARY KEY(tenant_id,user_id,cascade_id,generation,consumer_id))`); err != nil {
		t.Fatal("install the test session store output boundary", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x5E})
	if err != nil {
		t.Fatal(err)
	}
	worker, err := NewUserAnonymizeSessionApplication(pool, UserAnonymizeSessionApplicationConfig{
		ConsumerContract: contract, RetentionPolicyVersion: admission.RetentionPolicyVersion,
		MaximumDuration: 4 * time.Second, Completion: testUserAnonymizeNativeSessionSource{key: key},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeSession{}) {
		t.Fatal("absence of original session evidence must leave the owner row pending", err)
	}
	if got, err := worker.Status(ctx, scope); !errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) || got != (AppliedUserAnonymizeSession{}) {
		t.Fatal("missing source evidence cannot produce a durable application", err)
	}
	seed := func(consumer string, contract StatusConsumerContract, event string, revision uint64) identity.LifecycleAcknowledgementV1 {
		t.Helper()
		ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
			CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: consumer, ContractVersion: contract.Version,
			EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: event, EventSchemaMajor: 1,
			CheckpointVersion: revision, MutationVersion: revision, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: time.Now().UTC().UnixMicro(),
		}, key)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := ack.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_applied_session_source VALUES($1,$2,$3,$4::text::numeric,$5,$6)
 ON CONFLICT(tenant_id,user_id,cascade_id,generation,consumer_id) DO UPDATE SET wire=EXCLUDED.wire`,
			string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), consumer, wire); err != nil {
			t.Fatal("persist canonical selected test consumer evidence", err)
		}
		return ack
	}
	seed(userAnonymizeAppliedSessionConsumer, contract, lifecycleEventID(result.Binding.CommandID, 1), 1)
	if got, err := worker.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeSession{}) {
		t.Fatal("a signed acknowledgement for another event must not settle this consumer", err)
	}
	proof := seed(userAnonymizeAppliedSessionConsumer, contract, lifecycleEventID(result.Binding.CommandID, 0), 1).Record()
	wrong := scope
	wrong.Generation++
	if got, err := worker.Apply(ctx, wrong); err == nil || got != (AppliedUserAnonymizeSession{}) {
		t.Fatal("a stale generation must not borrow the original session evidence", err)
	}
	// A hold may be placed after the session consumer commits cleanup, so the
	// owner only projects the prior exact receipt. It never removes held data.
	type outcome struct {
		value AppliedUserAnonymizeSession
		err   error
	}
	results := make(chan outcome, 2)
	for range 2 {
		go func() {
			value, err := worker.Apply(ctx, scope)
			results <- outcome{value: value, err: err}
		}()
	}
	first, second := <-results, <-results
	if first.err != nil || second.err != nil || first.value != second.value || first.value.AppliedAt.IsZero() ||
		first.value.AcknowledgementDigest != proof.Digest || first.value.EvidenceKeyVersion != proof.EvidenceKeyVersion {
		t.Fatal("concurrent owner delivery must retain exactly the same application", first.err, second.err)
	}
	if got, err := worker.Status(ctx, scope); err != nil || got != first.value {
		t.Fatal("owner status must recover the original application", err)
	}
	wrong = scope
	wrong.UserID = "test-admin"
	if got, err := worker.Status(ctx, wrong); !errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) || got != (AppliedUserAnonymizeSession{}) {
		t.Fatal("a different subject cannot read the application", err)
	}
	_, err = pool.Raw().Exec(ctx, `UPDATE identity.user_anonymize_consumer_applications SET applied_at=applied_at+interval '1 second'
 WHERE tenant_id=$1 AND cascade_id=$2`, string(scope.TenantID), string(scope.CascadeID))
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != "user_anonymize_consumer_application_guard" {
		t.Fatal("installed owner history must refuse replacement", err)
	}

	cacheSteps, err := (UserAnonymizeCacheApplicationMigrationSource{Version: 18, ValidationVersion: 19}).Load(ctx)
	if err != nil || len(cacheSteps) != 2 {
		t.Fatal("load the forward Valkey owner application migrations", err)
	}
	for i, step := range cacheSteps {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("upgrade the populated owner application table", err)
		}
		var validated bool
		if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint
 WHERE conrelid='identity.user_anonymize_consumer_applications'::regclass
 AND conname='user_anonymize_consumer_applications_supported_owner'`).Scan(&validated); err != nil || validated != (i == 1) {
			t.Fatal("forward migration must install and then validate the exact constraint", validated, err)
		}
	}
	cache, err := NewUserAnonymizeSessionCacheApplication(pool, UserAnonymizeSessionCacheApplicationConfig{
		ConsumerContract: cacheContract, RetentionPolicyVersion: admission.RetentionPolicyVersion,
		MaximumDuration: 4 * time.Second, Completion: testUserAnonymizeNativeSessionSource{key: key},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := cache.Status(ctx, scope); !errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) || got != (AppliedUserAnonymizeSession{}) {
		t.Fatal("an existing PostgreSQL session application is not a Valkey application", err)
	}
	if got, err := cache.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeSession{}) {
		t.Fatal("an absent Valkey acknowledgement must not apply", err)
	}
	seed(userAnonymizeAppliedSessionCacheConsumer, cacheContract, lifecycleEventID(result.Binding.CommandID, 1), 3)
	if got, err := cache.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeSession{}) {
		t.Fatal("a signed Valkey acknowledgement for another event must not apply", err)
	}
	cacheProof := seed(userAnonymizeAppliedSessionCacheConsumer, cacheContract, lifecycleEventID(result.Binding.CommandID, 0), 3).Record()
	wrong = scope
	wrong.Generation++
	if got, err := cache.Apply(ctx, wrong); err == nil || got != (AppliedUserAnonymizeSession{}) {
		t.Fatal("a different generation cannot borrow the Valkey acknowledgement", err)
	}
	applied, err := cache.Apply(ctx, scope)
	if err != nil || applied.AppliedAt.IsZero() || applied.AcknowledgementDigest != cacheProof.Digest || applied.EvidenceKeyVersion != cacheProof.EvidenceKeyVersion {
		t.Fatal("Valkey application must retain the exact signed exhausted evidence for the original generation", err)
	}
	if got, err := cache.Apply(ctx, scope); err != nil || got != applied {
		t.Fatal("Valkey retry must recover the same application", err)
	}
	if got, err := cache.Status(ctx, scope); err != nil || got != applied {
		t.Fatal("Valkey status must recover the same application", err)
	}
	wrong = scope
	wrong.TenantID = "other-tenant"
	if got, err := cache.Status(ctx, wrong); !errors.Is(err, ErrUserAnonymizeSessionApplicationAbsent) || got != (AppliedUserAnonymizeSession{}) {
		t.Fatal("a different tenant cannot read the Valkey application", err)
	}
	if got, err := worker.Status(ctx, scope); err != nil || got != first.value {
		t.Fatal("upgrading and applying Valkey must preserve the original PostgreSQL session application", err)
	}
	_, err = pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumer_applications
 (tenant_id,cascade_id,generation,consumer_id,acknowledgement_digest,evidence_key_version,applied_at)
 SELECT tenant_id,cascade_id,generation,'identity/password',acknowledgement_digest,evidence_key_version,applied_at
 FROM identity.user_anonymize_consumer_applications WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id='identity/session'`,
		string(scope.TenantID), string(scope.CascadeID))
	if !errors.As(err, &pgErr) || pgErr.ConstraintName != "user_anonymize_consumer_applications_supported_owner" {
		t.Fatal("the widened owner table must still refuse nonselected consumers", err)
	}
	localeSteps, err := (UserAnonymizeLocaleApplicationMigrationSource{Version: 20, ValidationVersion: 21}).Load(ctx)
	if err != nil || len(localeSteps) != 2 {
		t.Fatal("load the locale successor over existing session and cache applications", err)
	}
	for i, step := range localeSteps {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("upgrade populated application history for locale", err)
		}
		var validated bool
		if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint
 WHERE conrelid='identity.user_anonymize_consumer_applications'::regclass
 AND conname='user_anonymize_consumer_applications_supported_owner'
 AND position('identity/i18n' in pg_catalog.pg_get_constraintdef(oid))>0`).Scan(&validated); err != nil || validated != (i == 1) {
			t.Fatal("locale allowance must expand first and validate separately", validated, err)
		}
	}
	locale, err := NewUserAnonymizeLocaleApplication(pool, UserAnonymizeLocaleApplicationConfig{
		ConsumerContract: localeContract, RetentionPolicyVersion: admission.RetentionPolicyVersion,
		MaximumDuration: 4 * time.Second, Completion: testUserAnonymizeNativeSessionSource{key: key},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := locale.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeLocale{}) {
		t.Fatal("existing session and cache rows cannot supply absent locale evidence", err)
	}
	if got, err := locale.Status(ctx, scope); !errors.Is(err, ErrUserAnonymizeLocaleApplicationAbsent) || got != (AppliedUserAnonymizeLocale{}) {
		t.Fatal("no locale evidence must leave the locale application missing", err)
	}
	localeProof := seed("identity/i18n", localeContract, lifecycleEventID(result.Binding.CommandID, 0), 4).Record()
	localeResult, err := locale.Apply(ctx, scope)
	if err != nil || localeResult.AppliedAt.IsZero() || localeResult.AcknowledgementDigest != localeProof.Digest || localeResult.EvidenceKeyVersion != localeProof.EvidenceKeyVersion {
		t.Fatal("record the exact locale evidence without changing the prior owners", err)
	}
	if got, err := locale.Apply(ctx, scope); err != nil || got != localeResult {
		t.Fatal("locale retry must recover the same application", err)
	}
	if got, err := locale.Status(ctx, scope); err != nil || got != localeResult {
		t.Fatal("locale status must recover the same application", err)
	}
	if got, err := worker.Status(ctx, scope); err != nil || got != first.value {
		t.Fatal("locale rollout must preserve the original session application", err)
	}
	if got, err := cache.Status(ctx, scope); err != nil || got != applied {
		t.Fatal("locale rollout must preserve the original Valkey application", err)
	}
	var owners, applications int
	var disposition, state string
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.user_anonymize_consumers WHERE tenant_id=$1 AND cascade_id=$3),
 (SELECT count(*) FROM identity.user_anonymize_consumer_applications WHERE tenant_id=$1 AND cascade_id=$3),
 (SELECT privacy_disposition FROM identity.users WHERE tenant_id=$1 AND user_id=$2),
 (SELECT state FROM identity.user_anonymize_cascades WHERE tenant_id=$1 AND cascade_id=$3)`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID)).Scan(&owners, &applications, &disposition, &state); err != nil ||
		owners != 28 || applications != 3 || disposition != "anonymization-pending" || state != "pending" {
		t.Fatal("independent applications must preserve the original frozen owners and pending account", err)
	}
}
