//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// Run last in the public reset request journey: its verified account becomes
// anonymization-pending. The enclosing harness installs the separate capability
// PasswordResetDeliveryIndexMigrations source before invoking this fixture.
func testUserAnonymizeResetDeliveryErasure(t *testing.T, ctx context.Context, service *ResetService, base password.ResetRequestRequest) nativeResetRequestOutputFixture {
	t.Helper()
	pool := service.pool
	fresh := func(suffix string) password.ResetRequestRequest {
		t.Helper()
		r := base
		var err error
		r.CommandID, err = identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		r.Caller = base.Caller.Clone()
		r.Caller.CorrelationID = string(r.CommandID)
		r.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("native-reset-delivery-erasure-" + suffix))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	request := fresh("original")
	original, err := service.ResetRequest(ctx, request)
	if err != nil || original.Validate() != nil || !original.Accepted || original.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native verified-account reset did not commit original issuance and queued delivery", err)
	}
	command, err := base64.RawURLEncoding.DecodeString(string(original.CommandID))
	if err != nil || len(command) != 16 {
		t.Fatal("native reset lost its original command identity", err)
	}
	var subject, effect string
	var aad []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT c.subject_id,d.effect_id,d.binding_aad
 FROM public.capability_identity_one_use c
 JOIN identity.delivery_intents d ON d.tenant_id=c.tenant_id AND d.command_id=$2
 AND d.command_purpose='identity.password.reset-request' AND d.effect_index=0
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(d.tenant_id,d.command_purpose,d.command_id)
 WHERE c.tenant_id=$1 AND c.origin_command_id=$3 AND c.purpose='identity.password.reset-complete'
 AND c.subject_id IS NOT NULL AND j.state='committed' AND d.state='planned' AND NOT d.no_op
 AND d.ciphertext IS NOT NULL AND d.envelope_key_id IS NOT NULL`, string(request.TenantID), command, string(original.CommandID)).Scan(&subject, &effect, &aad); err != nil {
		t.Fatal("native capability owner did not retain the reset account and original queued command", err)
	}
	bound := readSignupDeliveryAAD(t, aad)
	if bound["profile"] != "identity-delivery-payload-anonymous-v1" || bound["user"] != "" ||
		bound["anonymous_flow"] != string(request.CommandID) || bound["subject"] != string(request.CommandID) ||
		bound["command"] != string(original.CommandID) || bound["tenant"] != string(request.TenantID) ||
		bound["operation"] != "identity.password.reset-request" || bound["purpose"] != "identity.password.reset-request" ||
		bound["effect"] != effect || bound["effect_index"] != "0" || bound["no_op"] != "false" {
		t.Fatal("native email reset did not retain its original anonymous-flow delivery binding")
	}
	neutralRequest := fresh("missing")
	neutralRequest.Identifier = "missing-reset-erasure@example.test"
	neutral, err := service.ResetRequest(ctx, neutralRequest)
	if err != nil || neutral.Validate() != nil || !neutral.Accepted || neutral.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native missing-address reset did not retain its neutral acknowledgement", err)
	}
	neutralCommand, err := base64.RawURLEncoding.DecodeString(string(neutral.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var neutralEffects int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$2)+
 (SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND origin_command_id=$3)`, string(request.TenantID), neutralCommand, string(neutral.CommandID)).Scan(&neutralEffects); err != nil || neutralEffects != 0 {
		t.Fatal("neutral reset acquired delivery or capability ownership", err)
	}

	// Other real reset cases already supplied this account with retained origins.
	// Select the one-entry window immediately preceding this new native origin;
	// the cursor describes processed work, not completion of the account cascade.
	var cursor string
	if err := pool.Raw().QueryRow(ctx, `SELECT COALESCE(max(origin_command_id),'')
 FROM public.capability_identity_one_use
 WHERE tenant_id=$1 AND subject_id=$2 AND purpose='identity.password.reset-complete'
 AND subject_id IS NOT NULL AND origin_command_id IS NOT NULL AND origin_command_id<$3`, string(request.TenantID), subject, string(original.CommandID)).Scan(&cursor); err != nil {
		t.Fatal("read the preceding retained origin for the bounded native window", err)
	}
	scope, pin := userAnonymizeMaterialPendingFixture(t, ctx, pool, password.CredentialKey{TenantID: request.TenantID, SubjectID: identity.UserID(subject)}, command)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES($1,$2,1,1,'identity/delivery',$3,$4)`, string(scope.TenantID), string(scope.CascadeID), int64(pin.Contract.Version), pin.Contract.Fingerprint[:]); err != nil {
		t.Fatal("select the exact trusted delivery consumer admission", err)
	}
	history, err := (deliverypg.UserAnonymizePayloadMigrationSource{Version: 504, IndexVersion: 505}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install the existing optional delivery payload ownership profile", err)
		}
	}
	cleaner, err := deliverypg.NewUserAnonymizePayloadCleaner(pool, service.request.delivery.owner, deliverypg.UserAnonymizePayloadConfig{
		MaximumDuration: 2 * time.Second, ConsumerContract: pin.Contract, RetentionPolicyVersion: pin.RetentionPolicyVersion,
		AuditActorID: "worker-service", AuditCorrelationID: "reset-privacy-cleanup", AuditPolicyID: "privacy-policy", AuditPolicyVersion: 1,
	})
	if err != nil {
		t.Fatal("compose cleanup with the native reset's retained delivery custody owner", err)
	}
	read := func() resetDeliveryErasureSnapshot {
		t.Helper()
		return readResetDeliveryErasureSnapshot(t, ctx, pool, scope.TenantID, command, effect)
	}
	before := read()
	held, err := cleaner.EraseQueuedEmailReset(ctx, scope, identity.CommandID(cursor), 1)
	if err != nil || !held.Held || held.Erased != 0 || held.More || held.NextAfter != "" || read() != before {
		t.Fatal("a live hold changed native reset custody or advanced its origin window", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the pending fixture's lawful hold", err)
	}
	ordinary, err := cleaner.EraseQueued(ctx, scope, 1)
	if err != nil || ordinary != (deliverypg.UserAnonymizePayloadResult{}) || read() != before {
		t.Fatal("ordinary account-profile cleanup reinterpreted the anonymous reset label as account ownership", err)
	}
	got, err := cleaner.EraseQueuedEmailReset(ctx, scope, identity.CommandID(cursor), 1)
	if err != nil || got.Held || got.Erased != 1 || got.NextAfter != original.CommandID {
		t.Fatal("capability-origin cleanup did not retire exactly the bounded native reset command", err)
	}
	var retired bool
	if err := pool.Raw().QueryRow(ctx, `SELECT state='cancelled' AND ciphertext IS NULL AND envelope_key_id IS NULL
 AND payload_erased_at IS NOT NULL AND status_version=2
 FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$2 AND effect_index=0`, string(scope.TenantID), command).Scan(&retired); err != nil || !retired {
		t.Fatal("native reset cleanup did not atomically retire the queued payload and envelope key", err)
	}
	after := read()
	if after.commands != before.commands || after.grants != before.grants || after.immutablePayload != before.immutablePayload ||
		after.unrelated != before.unrelated || after.audits != before.audits+1 || after.payload == before.payload {
		t.Fatal("reset cleanup changed retained commands, grants, authenticated bindings or unrelated custody")
	}
	retry, err := cleaner.EraseQueuedEmailReset(ctx, scope, identity.CommandID(cursor), 1)
	if err != nil || retry.Held || retry.Erased != 0 || retry.NextAfter != got.NextAfter || retry.More != got.More || read() != after {
		t.Fatal("exact native origin-window retry changed retired custody or duplicated its audit", err)
	}
	for _, retained := range []struct {
		request password.ResetRequestRequest
		result  password.ResetRequestResult
	}{{request, original}, {neutralRequest, neutral}} {
		query := identity.RecoveryQuery{
			TenantID: retained.request.TenantID, CommandID: retained.result.CommandID,
			AnonymousFlowID: string(retained.request.CommandID), ActorID: identity.ActorID(retained.request.Caller.Request.Subject.ID),
			ActorKind: retained.request.Caller.Request.Subject.Kind, OperationID: resetRequestOperation().OperationID,
		}
		if recovered, err := service.RecoverResetRequest(ctx, query, retained.request.Caller); err != nil || recovered != retained.result {
			t.Fatal("payload cleanup changed the genuine positive or neutral proof-free reset recovery", err)
		}
		if replayed, err := service.ResetRequest(ctx, retained.request); err != nil || replayed != retained.result {
			t.Fatal("payload cleanup changed the genuine positive or neutral keyed reset acknowledgement", err)
		}
	}
	if read() != after {
		t.Fatal("native reset retry or recovery restored erased payload or changed retained evidence")
	}
	return nativeResetRequestOutputFixture{scope: scope, pin: pin, request: request, result: original, neutral: neutral.CommandID, effect: effect}
}

type nativeResetRequestOutputFixture struct {
	scope   kernel.UserAnonymizeCascadeScope
	pin     UserAnonymizeMaterialSelection
	request password.ResetRequestRequest
	result  password.ResetRequestResult
	neutral identity.CommandID
	effect  string
}

type resetDeliveryErasureSnapshot struct {
	commands, grants, payload, immutablePayload, unrelated string
	audits                                                 int
}

func readResetDeliveryErasureSnapshot(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, command []byte, effect string) resetDeliveryErasureSnapshot {
	t.Helper()
	var out resetDeliveryErasureSnapshot
	out.commands = readSignupDeliveryJournal(t, ctx, pool)
	if err := pool.Raw().QueryRow(ctx, `SELECT
 COALESCE((SELECT md5(jsonb_agg(to_jsonb(c) ORDER BY tenant_id,purpose,capability_id)::text) FROM public.capability_identity_one_use c),''),
 md5(to_jsonb(d)::text),
 md5((to_jsonb(d)-ARRAY['state','status_version','ciphertext','envelope_key_id','payload_erased_at'])::text),
 COALESCE((SELECT md5(jsonb_agg(to_jsonb(i) ORDER BY deployment,tenant_id,effect_id)::text)
 FROM identity.delivery_intents i WHERE i.tenant_id<>$1 OR i.command_id<>$2),''),
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND subject_id=$3)
 FROM identity.delivery_intents d WHERE d.tenant_id=$1 AND d.command_id=$2 AND d.effect_index=0`, string(tenant), command, effect).Scan(
		&out.grants, &out.payload, &out.immutablePayload, &out.unrelated, &out.audits); err != nil {
		t.Fatal("read opaque native reset command, grant, payload and unrelated custody", err)
	}
	return out
}
