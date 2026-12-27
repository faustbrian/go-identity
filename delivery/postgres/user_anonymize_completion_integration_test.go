//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// The delivery acknowledgement is recorded only once no payload attributable
// to the user holds ciphertext: queued payloads are erased first, and
// submitted or unknown ones keep the consumer pending until they are due and
// the expired eraser removes them. Foreign payloads never block it.
func TestUserAnonymizeDeliveryCompletionWaitsForEveryAttributablePayload(t *testing.T) {
	ctx, pool, owned, custody, binding, _ := anonymizePayloadFixture(t)
	for _, sql := range []string{receiptSchemaSQL, reconciliationSchemaSQL, reconciliationCommandSchemaSQL, reconciliationQuerySchemaSQL} {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal("install retained provider outcome and cursor custody", err)
		}
	}
	payloadConfig := UserAnonymizePayloadConfig{
		MaximumDuration:        2 * time.Second,
		ConsumerContract:       kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{17}},
		RetentionPolicyVersion: 1, AuditActorID: "worker-service",
		AuditCorrelationID: "privacy-completion", AuditPolicyID: "privacy-policy", AuditPolicyVersion: 1,
	}
	scope := admitPayloadAnonymization(t, ctx, pool, binding, payloadConfig)
	queued, err := (UserAnonymizePayloadMigrationSource{Version: 504, IndexVersion: 505}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	expired, err := (UserAnonymizeExpiredPayloadMigrationSource{Version: 506}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	completionHistory, err := (UserAnonymizeDeliveryCompletionMigrationSource{Version: 507}).Load(ctx)
	if err != nil || len(completionHistory) != 1 {
		t.Fatal("completion history", err)
	}
	for _, migration := range append(append(queued, expired...), completionHistory...) {
		if _, err := pool.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install delivery erasure and completion storage", migration.Name(), err)
		}
	}
	cleaner, err := NewUserAnonymizePayloadCleaner(owned, custody, payloadConfig)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(3, [32]byte{0x33})
	if err != nil {
		t.Fatal(err)
	}
	completion, err := NewUserAnonymizeDeliveryCompletion(owned, custody, UserAnonymizeDeliveryCompletionConfig{
		MaximumDuration: 2 * time.Second, ConsumerContract: payloadConfig.ConsumerContract, RetentionPolicyVersion: 1,
		CurrentKeyVersion: 3, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{3: key},
	})
	if err != nil {
		t.Fatal(err)
	}
	pending := func(name string, held bool) {
		t.Helper()
		got, err := completion.Complete(ctx, scope)
		if err != nil || got.State != UserAnonymizeDeliveryCompletionPending || got.Held != held || got.Acknowledgement.Valid() {
			t.Fatal("completion was not pending", name, err, got.State)
		}
		if _, err := completion.Status(ctx, scope); !errors.Is(err, ErrUserAnonymizeDeliveryCompletionAbsent) {
			t.Fatal("pending completion recorded evidence", name, err)
		}
	}
	pending("held", true)
	if _, err := pool.Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	pending("queued payloads remain", false)
	for range 8 {
		result, err := cleaner.EraseQueued(ctx, scope, 16)
		if err != nil {
			t.Fatal("erase queued payloads", err)
		}
		if !result.QueuedRemaining {
			break
		}
	}
	var unresolved int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE command_id=$1 AND state IN ('submitted','outcome-unknown') AND ciphertext IS NOT NULL`,
		anonymizePayloadCommandKey(t, binding.CommandID)).Scan(&unresolved); err != nil || unresolved == 0 {
		t.Fatal("the fixture has no submitted or unknown payload to wait for", err)
	}
	pending("submitted payloads not yet due", false)
	// The provider settles the not-yet-due messages, which clears their
	// ciphertext as erasure does; a due message is left for the expired eraser.
	if _, err := pool.Exec(ctx, `UPDATE identity.delivery_intents SET ciphertext=NULL,envelope_key_id=NULL,payload_erased_at=clock_timestamp()
 WHERE command_id=$1 AND state IN ('submitted','outcome-unknown') AND ciphertext IS NOT NULL`, anonymizePayloadCommandKey(t, binding.CommandID)); err != nil {
		t.Fatal("settle the target's unresolved payloads", err)
	}
	seedExpiredPrivacyPayload(t, ctx, pool, custody.store, binding, 6, "submitted")
	pending("a due payload remains", false)
	for range 8 {
		result, err := cleaner.EraseExpiredUncertain(ctx, scope, 16)
		if err != nil {
			t.Fatal("erase due unresolved payloads", err)
		}
		if !result.DueRemaining {
			break
		}
	}
	var foreign int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE command_id<>$1 AND ciphertext IS NOT NULL`,
		anonymizePayloadCommandKey(t, binding.CommandID)).Scan(&foreign); err != nil || foreign == 0 {
		t.Fatal("the fixture has no foreign payload that must not block completion", err)
	}
	completed, err := completion.Complete(ctx, scope)
	record := completed.Acknowledgement.Record()
	if err != nil || completed.State != UserAnonymizeDeliveryCompletionApplied || record.ConsumerID != "identity/delivery" || record.CascadeID != scope.CascadeID ||
		record.Status != identity.LifecycleAcknowledgementApplied || record.CheckpointVersion != 1 || record.EvidenceKeyVersion != 3 {
		t.Fatal("completion did not record the applied delivery acknowledgement", err, completed.State)
	}
	if again, err := completion.Complete(ctx, scope); err != nil || again.Acknowledgement.Record() != record {
		t.Fatal("a repeated completion did not return the original acknowledgement", err)
	}
	if status, err := completion.Status(ctx, scope); err != nil || status.Record() != record {
		t.Fatal("status did not authenticate the original acknowledgement", err)
	}
	tx, err := owned.Raw().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if read, err := completion.ReadUserAnonymizeDeliveryCompletion(ctx, tx, scope); err != nil || read.Record() != record {
		t.Fatal("the trusted same-primary read did not return the original acknowledgement", err)
	}
	other := scope
	other.Generation++
	if _, err := completion.ReadUserAnonymizeDeliveryCompletion(ctx, tx, other); !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) || !errors.Is(err, ErrUserAnonymizeDeliveryCompletionAbsent) {
		t.Fatal("an absent completion is not the kernel's pending class", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE identity.delivery_user_anonymize_completions SET key_version=4`); err == nil {
		t.Fatal("the retained delivery acknowledgement was rewritable")
	}
}

// The Capability attributions join each retained base64url origin to its
// intent's command key. A reset message holding ciphertext keeps the user
// pending until erased, and a magic-link message is classified only while it
// still holds ciphertext.
func TestUserAnonymizeDeliveryResidualJoinsCapabilityOrigins(t *testing.T) {
	ctx, pool := intentDatabase(t)
	if _, err := pool.Exec(ctx, attemptSchemaSQL+stateSchemaSQL); err != nil {
		t.Fatal("install native delivery state", err)
	}
	queued, err := (UserAnonymizePayloadMigrationSource{Version: 504, IndexVersion: 505}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Only the projection function: the account index would evaluate it on
	// these synthetic bindings.
	if _, err := pool.Exec(ctx, queued[0].UpSQL()); err != nil {
		t.Fatal("install the account payload projection", err)
	}
	// Planner-only Capability columns, as the reset and magic-link plan tests
	// copy them from go-capability/postgres/identity.
	if _, err := pool.Exec(ctx, `CREATE TABLE public.capability_identity_one_use(
 tenant_id text COLLATE "C" NOT NULL,purpose text COLLATE "C" NOT NULL,replay_key_version bigint NOT NULL,
 replay_digest bytea NOT NULL,capability_id text COLLATE "C" NOT NULL,proof_fingerprint bytea NOT NULL,
 expires_at timestamptz NOT NULL,max_uses integer NOT NULL,state text COLLATE "C" NOT NULL,
 origin_command_id text COLLATE "C",origin_fingerprint bytea,origin_generation numeric,subject_id text COLLATE "C",
 PRIMARY KEY(tenant_id,purpose,replay_key_version,replay_digest),UNIQUE(tenant_id,purpose,capability_id));
 CREATE INDEX capability_magic_link_delivery_origins ON public.capability_identity_one_use(tenant_id, subject_id, origin_command_id)
 WHERE purpose='identity.magic-link.consume' AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL`); err != nil {
		t.Fatal("install the Capability origin fixture", err)
	}
	const tenant, user = "tenant-residual", "residual-user"
	seed := func(n byte, requestPurpose, grantPurpose string) []byte {
		t.Helper()
		command := make([]byte, 16)
		command[0], command[15] = 71, n
		original := identity.CommandBinding{TenantID: tenant, CommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(command))}
		effect := deliveryEffectID("test", original, 0)
		if _, err := pool.Exec(ctx, `WITH claim AS (
 INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$5,$4,sha256($1),1,decode('a0','hex')) RETURNING *
 ), original AS (
 INSERT INTO identity.commands (command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,
 created_at,updated_at,result_version,terminal_class,result,terminal_at)
 SELECT command_id,tenant_id,purpose,'committed',1,1,command_id,statement_timestamp(),statement_timestamp(),statement_timestamp(),
 statement_timestamp(),1,'committed',decode('a0','hex'),statement_timestamp() FROM claim RETURNING *
 ) INSERT INTO identity.delivery_intents (deployment,tenant_id,effect_id,command_purpose,command_id,effect_index,
 purpose,subject_id,template_id,template_version,provider,provider_version,policy_version,intent_digest,digest_key_version,
 no_op,binding_aad,envelope_key_id,ciphertext,payload_erased_at,state,expires_at)
 SELECT $2,tenant_id,$3,purpose,command_id,0,purpose,'synthetic-flow','residual',1,'test-provider',1,1,sha256(command_id),1,
 false,decode('a0','hex'),'envelope-plan',decode(repeat('01',384),'hex'),NULL,'submitted','2099-01-01T00:00:00Z' FROM original`,
			command, "test", effect, requestPurpose, tenant); err != nil {
			t.Fatal("seed a retained message holding ciphertext", err)
		}
		digest := sha256.Sum256(command)
		if _, err := pool.Exec(ctx, `INSERT INTO public.capability_identity_one_use VALUES($1,$2,1,$3,$4,$3,'2099-01-01T00:00:00Z',1,'finalized',$5,$3,1,$6)`,
			tenant, grantPurpose, digest[:], "capability-"+string(rune('a'+n)), string(original.CommandID), user); err != nil {
			t.Fatal("seed the retained Capability origin", err)
		}
		return command
	}
	completion := &UserAnonymizeDeliveryCompletion{deployment: "test"}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: user}
	remains := func() (bool, error) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
		return completion.remains(ctx, tx, scope)
	}
	if got, err := remains(); err != nil || got {
		t.Fatal("a user without attributable messages is pending", got, err)
	}
	reset := seed(1, "identity.password.reset-request", "identity.password.reset-complete")
	if got, err := remains(); err != nil || !got {
		t.Fatal("a reset message holding ciphertext did not keep the user pending", got, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE identity.delivery_intents SET ciphertext=NULL,envelope_key_id=NULL,payload_erased_at=clock_timestamp(),state='expired' WHERE command_id=$1`, reset); err != nil {
		t.Fatal(err)
	}
	if got, err := remains(); err != nil || got {
		t.Fatal("an erased reset message still kept the user pending", got, err)
	}
	magic := seed(2, "identity.magic-link.request", "identity.magic-link.consume")
	// The synthetic origin has no native magic-link request, so classifying
	// it fails closed; that proves the pre-filter selected it.
	if _, err := remains(); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a magic-link message holding ciphertext was not classified", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE identity.delivery_intents SET ciphertext=NULL,envelope_key_id=NULL,payload_erased_at=clock_timestamp(),state='expired' WHERE command_id=$1`, magic); err != nil {
		t.Fatal(err)
	}
	if got, err := remains(); err != nil || got {
		t.Fatal("an erased magic-link message was classified or kept the user pending", got, err)
	}
}
