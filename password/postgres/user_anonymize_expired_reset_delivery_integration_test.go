//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// Prepare immediately before the existing queued-erasure fixture. A later
// ordinary worker claim would itself sweep expired payloads, so no worker runs
// between these genuine uncertain submissions and the returned cleanup check.
func prepareUserAnonymizeExpiredResetDelivery(t *testing.T, ctx context.Context, service *ResetService, keys *keyring.Provider, deliveryService *deliverypg.EnqueueService, base password.ResetRequestRequest) func(*testing.T, nativeResetRequestOutputFixture) {
	t.Helper()
	config := service.config()
	requestConfig := *config.Request
	requestConfig.Lifetime = 3 * time.Second
	config.Request = &requestConfig
	short, err := NewResetService(service.pool, config, keys)
	if err != nil {
		t.Fatal("compose native reset with a genuine short expiry", err)
	}
	type issuedReset struct {
		service *ResetService
		request password.ResetRequestRequest
		result  password.ResetRequestResult
		command []byte
		effect  string
		subject string
		expires time.Time
	}
	issue := func(owner *ResetService, suffix string) issuedReset {
		t.Helper()
		request := base
		request.CommandID, err = identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		request.Caller = base.Caller.Clone()
		request.Caller.CorrelationID = string(request.CommandID)
		request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("native-expired-reset-delivery-" + suffix))
		if err != nil {
			t.Fatal(err)
		}
		result, err := owner.ResetRequest(ctx, request)
		if err != nil || result.Validate() != nil || !result.Accepted || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("native reset did not commit its original issuance and delivery", err)
		}
		command, err := base64.RawURLEncoding.DecodeString(string(result.CommandID))
		if err != nil || len(command) != 16 {
			t.Fatal("native reset lost its original command identity", err)
		}
		out := issuedReset{service: owner, request: request, result: result, command: command}
		var aad []byte
		if err := service.pool.Raw().QueryRow(ctx, `SELECT c.subject_id,d.effect_id,d.expires_at,d.binding_aad
 FROM public.capability_identity_one_use c
 JOIN identity.delivery_intents d ON d.tenant_id=c.tenant_id AND d.command_id=$2
 AND d.command_purpose='identity.password.reset-request' AND d.effect_index=0
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(d.tenant_id,d.command_purpose,d.command_id)
 WHERE c.tenant_id=$1 AND c.origin_command_id=$3 AND c.purpose='identity.password.reset-complete'
 AND c.subject_id IS NOT NULL AND c.expires_at=d.expires_at AND j.state='committed'
 AND d.state='planned' AND NOT d.no_op AND d.ciphertext IS NOT NULL AND d.envelope_key_id IS NOT NULL`, string(request.TenantID), command, string(result.CommandID)).Scan(&out.subject, &out.effect, &out.expires, &aad); err != nil {
			t.Fatal("native issuer did not retain the real account origin and original delivery expiry", err)
		}
		binding := readSignupDeliveryAAD(t, aad)
		if binding["profile"] != "identity-delivery-payload-anonymous-v1" || binding["user"] != "" ||
			binding["anonymous_flow"] != string(request.CommandID) || binding["subject"] != string(request.CommandID) ||
			binding["command"] != string(result.CommandID) || binding["effect"] != out.effect {
			t.Fatal("native reset substituted account labels for its original anonymous-flow binding")
		}
		return out
	}
	expired := issue(short, "short")
	live := issue(service, "live")
	if expired.subject != live.subject || !expired.expires.Before(live.expires) {
		t.Fatal("native reset controls did not retain the same admitted account and different genuine expiries")
	}

	calls := map[delivery.IntentID]int{}
	worker, err := deliveryService.NewWorker(deliverypg.WorkerConfig{
		Scope: authorization.DecisionContext{PolicyRevision: 3, CorrelationID: "reset-expiry-worker", Request: authorization.Request{
			Tenant: authorization.TenantID(base.TenantID), Action: "identity.delivery.process",
			Subject:  authorization.Subject{ID: "reset-expiry-worker", Kind: authorization.SubjectServiceAccount},
			Resource: authorization.Resource{Type: "identity.delivery-worker", ID: "reset-expiry-worker"},
		}}, ProviderConfigVersion: 1,
	}, signupVerificationSender(func(_ context.Context, attempt delivery.Attempt) (delivery.DeliveryResult, error) {
		calls[attempt.IntentID]++
		// A truncated provider response supplies no authoritative success or
		// failure. The actual Worker must normalize it to durable uncertainty.
		return delivery.DeliveryResult{}, io.ErrUnexpectedEOF
	}))
	if err != nil {
		t.Fatal("compose the native audited reset worker with a failing provider port", err)
	}
	for n := 0; n < 16 && (calls[delivery.IntentID(expired.effect)] == 0 || calls[delivery.IntentID(live.effect)] == 0); n++ {
		processed, err := worker.ProcessOne(ctx)
		if !errors.Is(err, delivery.ErrOutcomeUnknown) || !processed.Claimed ||
			processed.Completion.Commit != delivery.CommitCommitted || processed.Completion.State != delivery.StateOutcomeUnknown {
			t.Fatal("native reset provider ambiguity did not commit durable uncertainty", err)
		}
	}
	if calls[delivery.IntentID(expired.effect)] != 1 || calls[delivery.IntentID(live.effect)] != 1 {
		t.Fatal("native worker did not submit the exact short and live resets once each")
	}
	for _, reset := range []issuedReset{expired, live} {
		var uncertain bool
		if err := service.pool.Raw().QueryRow(ctx, `SELECT d.state='outcome-unknown' AND d.ciphertext IS NOT NULL
 AND d.envelope_key_id IS NOT NULL AND p.generation=1 AND p.next_attempt_at IS NULL
 AND h.outcome=$4 AND h.completed_at IS NOT NULL
 FROM identity.delivery_intents d JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id)
 JOIN identity.delivery_attempt_history h USING(deployment,tenant_id,effect_id)
 WHERE d.tenant_id=$1 AND d.command_id=$2 AND d.effect_id=$3 AND h.generation=1`, string(base.TenantID), reset.command, reset.effect, int16(delivery.StateOutcomeUnknown)).Scan(&uncertain); err != nil || !uncertain {
			t.Fatal("native worker did not retain original ciphertext and attributable uncertain attempt evidence", err)
		}
	}

	return func(t *testing.T, retained nativeResetRequestOutputFixture) {
		t.Helper()
		if string(retained.scope.UserID) != expired.subject || retained.scope.TenantID != base.TenantID {
			t.Fatal("expired reset cleanup received another account's admitted scope")
		}
		if wait := time.Until(expired.expires); wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				t.Fatal("native short reset did not reach its original expiry within the fixture deadline")
			}
		}
		cleaner, err := deliverypg.NewUserAnonymizePayloadCleaner(service.pool, service.request.delivery.owner, deliverypg.UserAnonymizePayloadConfig{
			MaximumDuration: 2 * time.Second, ConsumerContract: retained.pin.Contract, RetentionPolicyVersion: retained.pin.RetentionPolicyVersion,
			AuditActorID: "worker-service", AuditCorrelationID: "expired-reset-privacy-cleanup", AuditPolicyID: "privacy-policy", AuditPolicyVersion: 1,
		})
		if err != nil {
			t.Fatal("compose expired cleanup with original native delivery custody", err)
		}
		cursor := func(original identity.CommandID) identity.CommandID {
			t.Helper()
			var after string
			if err := service.pool.Raw().QueryRow(ctx, `SELECT COALESCE(max(origin_command_id),'')
 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND subject_id=$2
 AND purpose='identity.password.reset-complete' AND subject_id IS NOT NULL
 AND origin_command_id IS NOT NULL AND origin_command_id<$3`, string(base.TenantID), expired.subject, string(original)).Scan(&after); err != nil {
				t.Fatal("read the exact native origin-window predecessor", err)
			}
			return identity.CommandID(after)
		}
		afterOrigin := cursor(expired.result.CommandID)
		read := func() expiredResetDeliverySnapshot {
			t.Helper()
			return readExpiredResetDeliverySnapshot(t, ctx, service.pool, base.TenantID, expired.command, expired.effect)
		}
		before := read()
		changeHold := func(held bool) {
			t.Helper()
			// Match the native hold lineage: placement advances privacy; release
			// advances only the hold version.
			tag, err := service.pool.Raw().Exec(ctx, `UPDATE identity.users
 SET legal_hold=$3,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+CASE WHEN $3 THEN 1 ELSE 0 END
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold IS DISTINCT FROM $3`, string(base.TenantID), expired.subject, held)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatal("change the exact pending account fixture's legal hold", err)
			}
		}
		func() {
			changeHold(true)
			defer changeHold(false)
			held, err := cleaner.EraseExpiredUncertainEmailReset(ctx, retained.scope, afterOrigin, 1)
			if err != nil || held != (deliverypg.UserAnonymizeResetPayloadResult{Held: true}) || read() != before {
				t.Fatal("held native expired reset changed payload, original evidence or the origin cursor", err)
			}
		}()
		liveWindow, err := cleaner.EraseExpiredUncertainEmailReset(ctx, retained.scope, cursor(live.result.CommandID), 1)
		if err != nil || liveWindow.Held || liveWindow.Erased != 0 || liveWindow.NextAfter != live.result.CommandID || read() != before {
			t.Fatal("expired native reset cleanup changed an unexpired sibling or its retained evidence", err)
		}
		queued, err := cleaner.EraseQueuedEmailReset(ctx, retained.scope, afterOrigin, 1)
		if err != nil || queued.Held || queued.Erased != 0 || queued.NextAfter != expired.result.CommandID || read() != before {
			t.Fatal("queued reset cleanup cancelled an already submitted native reset", err)
		}
		got, err := cleaner.EraseExpiredUncertainEmailReset(ctx, retained.scope, afterOrigin, 1)
		if err != nil || got.Held || got.Erased != 1 || got.NextAfter != expired.result.CommandID {
			t.Fatal("expired reset cleanup did not erase exactly its retained native origin window", err)
		}
		after := read()
		if after.commands != before.commands || after.grants != before.grants || after.immutablePayload != before.immutablePayload ||
			after.unrelated != before.unrelated || after.attempts != before.attempts || after.processing != before.processing ||
			after.audits != before.audits+1 || after.payload == before.payload || after.state != "outcome-unknown" || after.version != before.version+1 {
			t.Fatal("expired reset cleanup changed original results, bindings, provider uncertainty, attempts or sibling custody")
		}
		var erased bool
		if err := service.pool.Raw().QueryRow(ctx, `SELECT ciphertext IS NULL AND envelope_key_id IS NULL AND payload_erased_at IS NOT NULL
 AND state='outcome-unknown' AND expires_at<=statement_timestamp()
 FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$2 AND effect_id=$3`, string(base.TenantID), expired.command, expired.effect).Scan(&erased); err != nil || !erased {
			t.Fatal("native expired reset did not atomically erase ciphertext and envelope-key custody without settlement", err)
		}
		retry, err := cleaner.EraseExpiredUncertainEmailReset(ctx, retained.scope, afterOrigin, 1)
		if err != nil || retry.Held || retry.Erased != 0 || retry.NextAfter != got.NextAfter || retry.More != got.More || read() != after {
			t.Fatal("expired native origin-window retry changed custody or duplicated protected audit", err)
		}
		for _, reset := range []issuedReset{expired, live} {
			query := identity.RecoveryQuery{
				TenantID: reset.request.TenantID, CommandID: reset.result.CommandID, AnonymousFlowID: string(reset.request.CommandID),
				ActorID: identity.ActorID(reset.request.Caller.Request.Subject.ID), ActorKind: reset.request.Caller.Request.Subject.Kind,
				OperationID: resetRequestOperation().OperationID,
			}
			if recovered, err := reset.service.RecoverResetRequest(ctx, query, reset.request.Caller); err != nil || recovered != reset.result {
				t.Fatal("expired reset cleanup changed original proof-free request recovery", err)
			}
			if replayed, err := reset.service.ResetRequest(ctx, reset.request); err != nil || replayed != reset.result {
				t.Fatal("expired reset cleanup changed original keyed request acknowledgement", err)
			}
		}
		if read() != after || calls[delivery.IntentID(expired.effect)] != 1 || calls[delivery.IntentID(live.effect)] != 1 {
			t.Fatal("native expired reset replay or recovery changed retained evidence or resubmitted a provider")
		}
	}
}

type expiredResetDeliverySnapshot struct {
	resetDeliveryErasureSnapshot
	attempts, processing, state string
	version                     uint64
}

func readExpiredResetDeliverySnapshot(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, command []byte, effect string) expiredResetDeliverySnapshot {
	t.Helper()
	out := expiredResetDeliverySnapshot{resetDeliveryErasureSnapshot: readResetDeliveryErasureSnapshot(t, ctx, pool, tenant, command, effect)}
	if err := pool.Raw().QueryRow(ctx, `SELECT
 COALESCE((SELECT md5(jsonb_agg(to_jsonb(h) ORDER BY deployment,tenant_id,effect_id,generation)::text) FROM identity.delivery_attempt_history h),''),
 COALESCE((SELECT md5(jsonb_agg(to_jsonb(p) ORDER BY deployment,tenant_id,effect_id)::text) FROM identity.delivery_processing p),''),
 state,status_version FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$2 AND effect_id=$3`, string(tenant), command, effect).Scan(&out.attempts, &out.processing, &out.state, &out.version); err != nil {
		t.Fatal("read opaque native reset provider attempt, processing fence and uncertain state", err)
	}
	return out
}
