//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	auditpostgres "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestUserAnonymizePayloadErasesOnlyQueuedOriginalOwnerInBoundedBatches(t *testing.T) {
	ctx, pool, owned, custody, binding, intents := anonymizePayloadFixture(t)
	config := UserAnonymizePayloadConfig{
		MaximumDuration:        2 * time.Second,
		ConsumerContract:       kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{17}},
		RetentionPolicyVersion: 1, AuditActorID: "worker-service",
		AuditCorrelationID: "privacy-cleanup", AuditPolicyID: "privacy-policy", AuditPolicyVersion: 1,
	}
	scope := admitPayloadAnonymization(t, ctx, pool, binding, config)
	history, err := (UserAnonymizePayloadMigrationSource{Version: 504, IndexVersion: 505}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("install queued payload ownership", err)
	}
	cleaner, err := NewUserAnonymizePayloadCleaner(owned, custody, config)
	if err != nil {
		t.Fatal(err)
	}
	retryID := intents[1].EffectID
	if _, err := pool.Exec(ctx, `UPDATE identity.delivery_intents SET state='retry-wait' WHERE effect_id=$1`, retryID); err != nil {
		t.Fatal("set retained retry state", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO identity.delivery_processing(deployment,tenant_id,effect_id,generation,attempt_number,policy_digest,next_attempt_at)
 SELECT deployment,tenant_id,effect_id,1,1,decode(repeat('12',32),'hex'),clock_timestamp()+interval '1 minute'
 FROM identity.delivery_intents WHERE effect_id=$1`, retryID); err != nil {
		t.Fatal("set retained retry schedule", err)
	}
	immutable := anonymizePayloadDigest(t, ctx, pool, true)
	unchanged := anonymizePayloadDigest(t, ctx, pool, false)
	unrelatedCustody := func() string {
		t.Helper()
		var digest string
		if err := pool.QueryRow(ctx, `SELECT md5(jsonb_agg(to_jsonb(d) ORDER BY d.deployment,d.tenant_id,d.effect_id)::text)
 FROM identity.delivery_intents d WHERE command_id<>$1 OR effect_index IN (2,3)`, anonymizePayloadCommandKey(t, binding.CommandID)).Scan(&digest); err != nil {
			t.Fatal("read exact unaffected namespaces and unresolved provider custody", err)
		}
		return digest
	}
	unrelatedBefore := unrelatedCustody()
	held, err := cleaner.EraseQueued(ctx, scope, 1)
	if err != nil || !held.Held || held.Erased != 0 {
		t.Fatal("live lawful hold must retain queued custody", err)
	}
	if anonymizePayloadDigest(t, ctx, pool, false) != unchanged {
		t.Fatal("held invocation changed retained payloads or command history")
	}
	if _, err := pool.Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	unready, err := cleaner.EraseQueued(ctx, scope, 1)
	if !errors.Is(err, delivery.ErrUnavailable) || unready != (UserAnonymizePayloadResult{}) || anonymizePayloadDigest(t, ctx, pool, false) != unchanged {
		t.Fatal("projection-only installation must not erase queued custody", err)
	}
	if _, err := pool.Exec(ctx, history[1].UpSQL()); err != nil {
		t.Fatal("install queued payload index", err)
	}
	if _, err := pool.Exec(ctx, `CREATE FUNCTION audit.fail_payload_cleanup_test() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN RAISE EXCEPTION 'synthetic audit unavailable' USING ERRCODE='23514'; END; $$;
 CREATE TRIGGER fail_payload_cleanup_test BEFORE INSERT ON audit.records FOR EACH ROW EXECUTE FUNCTION audit.fail_payload_cleanup_test()`); err != nil {
		t.Fatal("arrange unavailable audit fixture", err)
	}
	failed, err := cleaner.EraseQueued(ctx, scope, 2)
	if !errors.Is(err, delivery.ErrUnavailable) || failed != (UserAnonymizePayloadResult{}) || anonymizePayloadDigest(t, ctx, pool, false) != unchanged {
		t.Fatal("audit failure must roll back queued retirement", err)
	}
	if _, err := pool.Exec(ctx, `DROP TRIGGER fail_payload_cleanup_test ON audit.records; DROP FUNCTION audit.fail_payload_cleanup_test()`); err != nil {
		t.Fatal("restore ordinary audit fixture", err)
	}
	first, err := cleaner.EraseQueued(ctx, scope, 1)
	if err != nil || first.Held || first.Erased != 1 || !first.QueuedRemaining {
		t.Fatal("first batch must erase exactly one queued payload and report remaining work", err)
	}
	var queued, erased int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER(WHERE ciphertext IS NOT NULL),count(*) FILTER(WHERE ciphertext IS NULL AND state='cancelled' AND payload_erased_at IS NOT NULL AND status_version=2)
 FROM identity.delivery_intents WHERE command_id=$1 AND effect_index IN (0,1)`, anonymizePayloadCommandKey(t, binding.CommandID)).Scan(&queued, &erased); err != nil || queued != 1 || erased != 1 {
		t.Fatal("batch limit was not observed by actual queued ciphertext", err)
	}
	last, err := cleaner.EraseQueued(ctx, scope, 1)
	if err != nil || last.Held || last.Erased != 1 || last.QueuedRemaining {
		t.Fatal("final queued batch did not exhaust the original owner", err)
	}
	for i, intent := range intents[:2] {
		before := uint64(i + 1)
		var stopped bool
		if err := pool.QueryRow(ctx, `SELECT state='cancelled' AND ciphertext IS NULL AND envelope_key_id IS NULL AND payload_erased_at IS NOT NULL AND status_version=$2 FROM identity.delivery_intents WHERE effect_id=$1`, intent.EffectID, int64(before+1)).Scan(&stopped); err != nil || !stopped {
			t.Fatal("queued retirement did not atomically erase custody and preserve a terminal status", err)
		}
		assertWorkerAudit(t, ctx, pool, delivery.IntentID(intent.EffectID), "identity.delivery.cancel", before, before+1)
	}
	var retryStopped bool
	if err := pool.QueryRow(ctx, `SELECT cancel_requested AND next_attempt_at IS NULL AND generation=1 FROM identity.delivery_processing WHERE effect_id=$1`, retryID).Scan(&retryStopped); err != nil || !retryStopped {
		t.Fatal("retained retry schedule was not stopped with original generation", err)
	}
	var unaffected int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE ciphertext IS NOT NULL AND
 ((command_id<>$1 AND status_version=1) OR (command_id=$1 AND state IN ('submitted','outcome-unknown') AND status_version=2))`, anonymizePayloadCommandKey(t, binding.CommandID)).Scan(&unaffected); err != nil || unaffected != 5 {
		t.Fatal("queued cleanup changed submitted, unknown, foreign-user, anonymous, or foreign-tenant custody", err)
	}
	if anonymizePayloadDigest(t, ctx, pool, true) != immutable {
		t.Fatal("payload cleanup rewrote immutable intent, original command, or cascade admission")
	}
	if unrelatedCustody() != unrelatedBefore {
		t.Fatal("queued cleanup changed unrelated or unresolved ciphertext and outcome evidence")
	}
	beforeReplay := anonymizePayloadDigest(t, ctx, pool, false)
	replay, err := cleaner.EraseQueued(ctx, scope, 1)
	if err != nil || replay.Held || replay.Erased != 0 || replay.QueuedRemaining {
		t.Fatal("queued cleanup replay reported new work", err)
	}
	if anonymizePayloadDigest(t, ctx, pool, false) != beforeReplay {
		t.Fatal("replay changed retained state or duplicated protected audit")
	}
}

func anonymizePayloadCommandKey(t *testing.T, id identity.CommandID) []byte {
	t.Helper()
	key, err := base64.RawURLEncoding.DecodeString(string(id))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func anonymizePayloadDigest(t *testing.T, ctx context.Context, pool *pgxpool.Pool, immutable bool) string {
	t.Helper()
	projection := "to_jsonb(d)"
	if immutable {
		projection += "-ARRAY['ciphertext','envelope_key_id','payload_erased_at','state','status_version']"
	}
	var digest string
	query := `SELECT md5(COALESCE((SELECT jsonb_agg(` + projection + ` ORDER BY d.deployment,d.tenant_id,d.effect_id)::text FROM identity.delivery_intents d),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(j) ORDER BY j.tenant_id,j.purpose,j.command_id)::text FROM identity.commands j),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id)::text FROM identity.identity_command_id_claims c),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.tenant_id,c.cascade_id)::text FROM identity.user_anonymize_cascades c),'')||
 COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.tenant_id,c.cascade_id,c.ordinal)::text FROM identity.user_anonymize_consumers c),'')`
	if !immutable {
		query += `||COALESCE((SELECT jsonb_agg(to_jsonb(a) ORDER BY a.record_id)::text FROM audit.records a),'')`
		query += `||COALESCE((SELECT jsonb_agg(to_jsonb(p) ORDER BY p.deployment,p.tenant_id,p.effect_id)::text FROM identity.delivery_processing p),'')`
	}
	query += ")"
	if err := pool.QueryRow(ctx, query).Scan(&digest); err != nil {
		t.Fatal("read retained payload and original admission custody", err)
	}
	return digest
}

func anonymizePayloadFixture(t *testing.T) (context.Context, *pgxpool.Pool, *database.Pool, *Contributor, identity.CommandBinding, []kernel.DeliveryIntentPlan) {
	t.Helper()
	ctx, pool := intentDatabase(t)
	reserveIntentAuditRoles(t, ctx, pool)
	for _, source := range []fs.FS{auditpostgres.Migrations(), identityoutbox.Migrations()} {
		files, err := fs.ReadDir(source, ".")
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			data, err := fs.ReadFile(source, file.Name())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, strings.Split(string(data), "-- +migrations Down")[0]); err != nil {
				t.Fatal("install protected audit and lifecycle owners", err)
			}
		}
	}
	for _, sql := range []string{attemptSchemaSQL, stateSchemaSQL} {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	connection := pool.Config().ConnConfig
	owned, err := database.Connect(ctx, database.Config{DSN: connection.ConnString(), MaxConns: 4, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database = connection.Database
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := owned.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	field := identity.FieldPolicy{Name: "display_name", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPersonal, MigrationVersion: 1}
	repo, err := kernel.NewRepository(owned, kernel.Config{MaximumDuration: 2 * time.Second, AttributeSchemas: []identity.AttributeSchema{{ID: "fields", Version: 1, Fields: []identity.FieldPolicy{field}}}, ProfileSchema: kernel.ProfileSchemaRef{ID: "fields", Version: 1}})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpostgres.NewIdentityContributor(auditpostgres.Config{})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	custody, binding, input := compositionPreparation(t)
	inputs := make([]IntentInput, 4)
	for index := range inputs {
		inputs[index] = input
		inputs[index].EffectIndex = uint16(index)
	}
	// An installed ordinary binding may name an effect subject different from
	// its actual command owner; privacy cleanup follows that immutable owner.
	inputs[0].SubjectID = "historical-effect-subject"
	prepared, err := custody.Prepare(ctx, binding, inputs)
	if err != nil {
		t.Fatal(err)
	}
	deliveryPlan, err := prepared.Plan()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repo, audits, lifecycle, custody})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(owned, registry, kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewUserCreationCommand(identity.CreateUserCommand{Binding: binding, Status: identity.StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	record := compositionRecord(t, ctx, binding, time.Now().UTC().Truncate(time.Microsecond))
	digest, err := kernel.AuditBindingDigest(binding, record)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(binding, command, kernel.CommandPlan{Contributors: registry.Descriptors(), Audits: []kernel.AuditPlan{{EventType: binding.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}, Lifecycle: &kernel.LifecyclePlan{EventType: "identity.created.v1", AfterVersion: 1}, Delivery: &deliveryPlan})
	if err != nil {
		t.Fatal(err)
	}
	reservation, _, err := coordinator.ReserveCommand(ctx, binding, command, plan)
	if err != nil {
		t.Fatal(err)
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		t.Fatal(err)
	}
	defer coordinator.Abort(work, identity.UnavailableError{})
	user, err := repo.ApplyUserCreation(ctx, work, command)
	if err != nil {
		t.Fatal(err)
	}
	now, err := work.DatabaseTime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	record = compositionRecord(t, ctx, binding, now)
	if err := work.StageAudit(0, record); err != nil {
		t.Fatal(err)
	}
	if err := work.StageLifecycle(0, now); err != nil {
		t.Fatal(err)
	}
	if err := custody.Stage(ctx, work, prepared); err != nil {
		t.Fatal(err)
	}
	result, err := coordinator.Commit(work, identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, User: user, AuditEventID: record.ID()})
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit genuine ordinary original owner and delivery payloads", err)
	}
	for index, state := range []string{"submitted", "outcome-unknown"} {
		if _, err := pool.Exec(ctx, `UPDATE identity.delivery_intents SET state=$2 WHERE effect_id=$1`, deliveryPlan.Intents[index+2].EffectID, state); err != nil {
			t.Fatal(err)
		}
	}
	for _, namespace := range []string{"neighbor", "anonymous", "other-tenant"} {
		codec, bound, message := custodyFixture(t)
		bound.Intent.SubjectID = string(binding.UserID)
		switch namespace {
		case "neighbor":
			bound.Command.UserID = "neighbor"
		case "anonymous":
			bound.Command.UserID, bound.Command.AnonymousFlowID = "", string(binding.UserID)
		default:
			bound.Command.TenantID, bound.Command.UserID = "other-tenant", binding.UserID
		}
		bound.Intent.EffectID = deliveryEffectID(bound.Deployment, bound.Command, 0)
		frozen, envelope, err := codec.seal(ctx, bound, message, "envelope-a")
		if err != nil {
			t.Fatal(err)
		}
		rows, err := custody.store.prepare(bound.Command, kernel.DeliveryPlan{Contributor: custody.Descriptor(), Intents: []kernel.DeliveryIntentPlan{frozen.Intent}}, []kernel.DeliveryEnvelope{envelope})
		if err != nil {
			t.Fatal(err)
		}
		seedIntentCommand(t, ctx, pool, rows[0])
		tx := beginIntentTestTransaction(t, ctx, pool)
		if err := persistInTestTransaction(ctx, custody.store, rows, tx); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	return ctx, pool, owned, custody, binding, deliveryPlan.Intents
}

func admitPayloadAnonymization(t *testing.T, ctx context.Context, pool *pgxpool.Pool, original identity.CommandBinding, config UserAnonymizePayloadConfig) kernel.UserAnonymizeCascadeScope {
	t.Helper()
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 500}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 501, ValidationVersion: 502}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 503}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() >= 10 {
			if _, err := pool.Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install native pending-cascade admission", err)
			}
		}
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	key := anonymizePayloadCommandKey(t, id)
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	frame := []byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + string(id))
	event := sha256.Sum256(frame)
	tx := beginIntentTestTransaction(t, ctx, pool)
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,tenant_id,'identity.user.anonymize',fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2`, []any{key, anonymizePayloadCommandKey(t, original.CommandID)}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT $1,tenant_id,'identity.user.anonymize',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at FROM identity.commands WHERE command_id=$2`, []any{key, anonymizePayloadCommandKey(t, original.CommandID)}},
		{`UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,legal_hold=true WHERE tenant_id=$1 AND user_id=$2`, []any{string(original.TenantID), string(original.UserID)}},
		{`INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$3,1,user_id,$4,'identity.user.anonymize','identity-lifecycle-consumers-v1',$5,version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,true,legal_hold_version,1,$6,'identity.anonymization_requested.v1',1,transaction_timestamp(),transaction_timestamp()+interval '1 hour','pending' FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, []any{string(original.TenantID), string(original.UserID), string(cascade), key, config.ConsumerContract.Fingerprint[:], hex.EncodeToString(event[:])}},
		{`INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint) VALUES($1,$2,1,0,'identity/delivery',1,$3)`, []any{string(original.TenantID), string(cascade), config.ConsumerContract.Fingerprint[:]}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("seed frozen native lifecycle admission", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: original.TenantID, UserID: original.UserID, CascadeID: cascade, Generation: 1}
}
