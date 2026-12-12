//go:build integration

package magiclinkpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/magiclink"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// The enclosing request harness supplies the genuine fresh browser flow and
// installed native worker history. A separate verified account preserves the
// earlier cases' retained MFA authorities while this account becomes pending.
func testUserAnonymizeQueuedMagicLinkDeliveryErasure(t *testing.T, ctx context.Context, service *RequestService, request magiclink.RequestRequest, preparations ...func(magiclink.RequestRequest) func(*testing.T, kernel.UserAnonymizeCascadeScope, kernel.StatusConsumerContract)) {
	t.Helper()
	pool := service.pool
	const cleanupUser = "AAAAAAAAAAAAAAAAAAAAAw"
	request.Email = "magic-link-erasure@example.test"
	signup, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	signupCommand := mustCommandBytes(t, signup)
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, []any{string(request.TenantID), cleanupUser}},
		{`INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,verified,is_primary,version,verification_state,verification_version,verified_at)
 VALUES($1,$2,'magic-erasure-email','email',$3,true,true,1,2,1,clock_timestamp())`, []any{string(request.TenantID), cleanupUser, string(request.Email)}},
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 VALUES($1,$2,'identity.password.signup',decode(repeat('03',32),'hex'),1,decode('01','hex'))`, []any{signupCommand, string(request.TenantID)}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,'identity.password.signup')`, []any{signupCommand, string(request.TenantID)}},
		{`INSERT INTO identity_mfa.factor_authorities(tenant_id,user_id,version,active_factors,initialized_command_id,initialized_purpose)
 VALUES($1,$2,1,0,$3,'identity.password.signup')`, []any{string(request.TenantID), cleanupUser, signupCommand}},
	} {
		if _, err := pool.Raw().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("bootstrap the separate verified existing account and zero-factor authority", err)
		}
	}
	if _, err := authoritypg.InitializeAuthority(ctx, pool.Raw(), authoritypg.AuthorityScope{TenantID: authorization.TenantID(request.TenantID), PolicyNamespace: "users", SubjectID: cleanupUser}, time.Second); err != nil {
		t.Fatal("initialize native directory authorization for the separate cleanup account", err)
	}
	index := issuerpg.MagicLinkDeliveryIndexMigrations()
	files, err := fs.ReadDir(index, ".")
	if err != nil {
		t.Fatal("load the optional native magic-link origin index", err)
	}
	for _, file := range files {
		wire, err := fs.ReadFile(index, file.Name())
		if err != nil {
			t.Fatal("read the optional native magic-link origin history", err)
		}
		if _, err := pool.Raw().Exec(ctx, strings.Split(string(wire), "-- +migrations Down")[0]); err != nil {
			t.Fatal("install the optional native magic-link origin history", err)
		}
	}
	checks := make([]func(*testing.T, kernel.UserAnonymizeCascadeScope, kernel.StatusConsumerContract), 0, len(preparations))
	for _, prepare := range preparations {
		checks = append(checks, prepare(request))
	}
	original, err := service.Request(ctx, request)
	if err != nil || original.Validate() != nil || !original.Accepted || original.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native existing-account magic link did not commit issuance and queued delivery", err)
	}
	command := mustCommandBytes(t, original.CommandID)
	var subject, effect string
	if err := pool.Raw().QueryRow(ctx, `SELECT c.subject_id,d.effect_id
 FROM public.capability_identity_one_use c
 JOIN identity.delivery_intents d ON d.tenant_id=c.tenant_id AND d.command_id=$2
 AND d.command_purpose='identity.magic-link.request' AND d.effect_index=0
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(d.tenant_id,d.command_purpose,d.command_id)
 WHERE c.tenant_id=$1 AND c.origin_command_id=$3 AND c.purpose='identity.magic-link.consume'
 AND c.subject_id IS NOT NULL AND j.state='committed' AND d.state='planned' AND NOT d.no_op
 AND d.ciphertext IS NOT NULL AND d.envelope_key_id IS NOT NULL`, string(request.TenantID), command, string(original.CommandID)).Scan(&subject, &effect); err != nil || subject != cleanupUser {
		t.Fatal("native magic-link grant did not retain the actual existing-account queued origin", err)
	}
	assertPersistedMagicLinkRecipientClass(t, ctx, pool, request.TenantID, original.CommandID, kernel.MagicLinkRecipientClassExisting)

	// The cursor identifies inspected origins, not a consumer acknowledgement
	// or completion of the entire account cascade.
	var cursor string
	if err := pool.Raw().QueryRow(ctx, `SELECT COALESCE(max(origin_command_id),'')
 FROM public.capability_identity_one_use
 WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.magic-link.consume'
 AND origin_command_id IS NOT NULL AND origin_command_id<$3`, string(request.TenantID), subject, string(original.CommandID)).Scan(&cursor); err != nil {
		t.Fatal("read the preceding retained origin for the native bounded window", err)
	}
	scope, contract := admitQueuedMagicLinkErasureFixture(t, ctx, pool, request.TenantID, identity.UserID(subject), command)
	cleaner, err := deliverypg.NewUserAnonymizePayloadCleaner(pool, service.config().Delivery.Owner, deliverypg.UserAnonymizePayloadConfig{
		MaximumDuration: 2 * time.Second, ConsumerContract: contract, RetentionPolicyVersion: 1,
		AuditActorID: "worker-service", AuditCorrelationID: "magic-link-privacy-cleanup", AuditPolicyID: "privacy-policy", AuditPolicyVersion: 1,
	})
	if err != nil {
		t.Fatal("compose the cleaner with the original native delivery custody owner", err)
	}
	read := func() queuedMagicLinkErasureSnapshot {
		t.Helper()
		return readQueuedMagicLinkErasureSnapshot(t, ctx, pool, request.TenantID, command, effect)
	}
	before := read()
	if before.attempts != 0 || before.scheduled != 0 || before.audits != 0 {
		t.Fatal("native queued fixture was already dispatched or scheduled before cleanup")
	}
	held, err := cleaner.EraseQueuedMagicLink(ctx, scope, identity.CommandID(cursor), 1)
	if err != nil || !held.Held || held.Erased != 0 || held.Unclassified != 0 || held.More || held.NextAfter != "" || read() != before {
		t.Fatal("a live hold changed native magic-link custody or advanced the origin window", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the pending fixture's lawful hold", err)
	}
	got, err := cleaner.EraseQueuedMagicLink(ctx, scope, identity.CommandID(cursor), 1)
	if err != nil || got.Held || got.Erased != 1 || got.Unclassified != 0 || got.NextAfter != original.CommandID {
		t.Fatal("native origin cleanup did not retire exactly the bounded existing-account delivery", err)
	}
	var retired bool
	if err := pool.Raw().QueryRow(ctx, `SELECT state='cancelled' AND ciphertext IS NULL AND envelope_key_id IS NULL
 AND payload_erased_at IS NOT NULL AND status_version=2
 FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$2 AND effect_index=0`, string(scope.TenantID), command).Scan(&retired); err != nil || !retired {
		t.Fatal("native magic-link cleanup did not retire the queued envelope and key atomically", err)
	}
	after := read()
	if after.journal != before.journal || after.grants != before.grants || after.immutablePayload != before.immutablePayload ||
		after.unrelated != before.unrelated || after.payload == before.payload || after.audits != 1 || after.attempts != 0 || after.scheduled != 0 {
		t.Fatal("cleanup changed retained grants, original receipts, unrelated custody or provider scheduling")
	}
	retry, err := cleaner.EraseQueuedMagicLink(ctx, scope, identity.CommandID(cursor), 1)
	if err != nil || retry.Held || retry.Erased != 0 || retry.Unclassified != 0 || retry.NextAfter != got.NextAfter || retry.More != got.More || read() != after {
		t.Fatal("exact native origin-window retry changed retired custody or duplicated its audit", err)
	}
	query := identity.RecoveryQuery{
		TenantID: request.TenantID, CommandID: original.CommandID, AnonymousFlowID: string(request.PreAuthID),
		ActorID: identity.ActorID(request.Caller.Request.Subject.ID), ActorKind: request.Caller.Request.Subject.Kind,
		OperationID: requestOperation().OperationID,
	}
	if recovered, err := service.RecoverRequest(ctx, query, request.Caller); err != nil || recovered != original {
		t.Fatal("payload cleanup changed proof-free native request recovery", err)
	}
	if replayed, err := service.Request(ctx, request); err != nil || replayed != original {
		t.Fatal("payload cleanup changed the genuine keyed request acknowledgement", err)
	}
	if read() != after {
		t.Fatal("native retry or recovery restored erased payload or changed retained evidence")
	}
	for _, check := range checks {
		t.Run("expired uncertain delivery", func(t *testing.T) { check(t, scope, contract) })
	}
}

// Admission is isolated fixture bootstrap, like the neighboring native reset
// erasure journey. Issuance, original recipient classification, queued custody,
// and the cleaner itself still run through their real native owners.
func admitQueuedMagicLinkErasureFixture(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, user identity.UserID, original []byte) (kernel.UserAnonymizeCascadeScope, kernel.StatusConsumerContract) {
	t.Helper()
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 500}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 501, ValidationVersion: 502}
	history, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 503}).Load(ctx)
	if err != nil {
		t.Fatal("load native pending-cascade history", err)
	}
	for _, migration := range history {
		if migration.Version() >= 500 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install native pending-cascade history", err)
			}
		}
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command := mustCommandBytes(t, id)
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	// Protocol-v1 canonical CBOR for lifecycle effect zero, matching the native
	// cascade reader's original event identity; this is not an erasure receipt.
	event := sha256.Sum256([]byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + string(id)))
	contract := kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{37}}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,tenant_id,'identity.user.anonymize',fingerprint,fingerprint_key_version,safe_fields
 FROM identity.identity_command_id_claims WHERE command_id=$2`, []any{command, original}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT $1,tenant_id,'identity.user.anonymize',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at
 FROM identity.commands WHERE command_id=$2`, []any{command, original}},
		{`UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',version=version+1,
 authority_version=authority_version+1,privacy_epoch=privacy_epoch+1,legal_hold=true
 WHERE tenant_id=$1 AND user_id=$2`, []any{string(tenant), string(user)}},
		{`INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$3,1,user_id,$4,'identity.user.anonymize','identity-lifecycle-consumers-v1',$5,version-1,version,
 authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,true,legal_hold_version,1,$6,
 'identity.anonymization_requested.v1',1,transaction_timestamp(),transaction_timestamp()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, []any{string(tenant), string(user), string(cascade), command, contract.Fingerprint[:], hex.EncodeToString(event[:])}},
		{`INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($1,$2,1,0,'identity/delivery',1,$3)`, []any{string(tenant), string(cascade), contract.Fingerprint[:]}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("seed the exact native consumer admission fixture", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: user, CascadeID: cascade, Generation: 1}, contract
}

type queuedMagicLinkErasureSnapshot struct {
	journal, grants, payload, immutablePayload, unrelated string
	audits, attempts, scheduled                           int
}

func readQueuedMagicLinkErasureSnapshot(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, command []byte, effect string) queuedMagicLinkErasureSnapshot {
	t.Helper()
	var out queuedMagicLinkErasureSnapshot
	if err := pool.Raw().QueryRow(ctx, `SELECT
 md5(COALESCE((SELECT jsonb_agg(to_jsonb(j) ORDER BY tenant_id,purpose,command_id)::text FROM identity.commands j),'') ||
 COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY command_id)::text FROM identity.identity_command_id_claims c),'')),
 COALESCE((SELECT md5(jsonb_agg(to_jsonb(c) ORDER BY tenant_id,purpose,capability_id)::text) FROM public.capability_identity_one_use c),''),
 md5(to_jsonb(d)::text),
 md5((to_jsonb(d)-ARRAY['state','status_version','ciphertext','envelope_key_id','payload_erased_at'])::text),
 COALESCE((SELECT md5(jsonb_agg(to_jsonb(i) ORDER BY deployment,tenant_id,effect_id)::text)
 FROM identity.delivery_intents i WHERE i.tenant_id<>$1 OR i.command_id<>$2),''),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND subject_id=$3),
 (SELECT count(*) FROM identity.delivery_attempt_history WHERE tenant_id=$1 AND effect_id=$3),
 (SELECT count(*) FROM identity.delivery_processing WHERE tenant_id=$1 AND effect_id=$3)
 FROM identity.delivery_intents d WHERE d.tenant_id=$1 AND d.command_id=$2 AND d.effect_index=0`, string(tenant), command, effect).Scan(
		&out.journal, &out.grants, &out.payload, &out.immutablePayload, &out.unrelated, &out.audits, &out.attempts, &out.scheduled); err != nil {
		t.Fatal("read opaque native receipts, grants, payload custody and provider scheduling", err)
	}
	return out
}
