//go:build integration

package magiclinkpostgres

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/magiclink"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// The queued fixture supplies its separate verified account, real browser flow
// and Capability origin index. Its original privacy admission is reused only
// after its queued message and acknowledgement checks finish unchanged.
func prepareUserAnonymizeExpiredMagicLinkDelivery(t *testing.T, ctx context.Context, service *RequestService, keys *keyring.Provider, base magiclink.RequestRequest) func(*testing.T, kernel.UserAnonymizeCascadeScope, kernel.StatusConsumerContract) {
	t.Helper()
	pool := service.pool
	config := service.config()
	shortConfig := config
	shortConfig.Lifetime = 5 * time.Second
	short, err := NewRequestService(pool, shortConfig, keys)
	if err != nil {
		t.Fatal("compose native existing-account magic link with an original short lifetime", err)
	}
	var historyInstalled bool
	if err := pool.Raw().QueryRow(ctx, `SELECT to_regclass('identity.delivery_processing') IS NOT NULL`).Scan(&historyInstalled); err != nil {
		t.Fatal("read the native delivery worker history selection", err)
	}
	queue := newMagicLinkDeliveryWorkerService(t, ctx, pool, config, service.crypto, historyInstalled)
	source, err := sessionpg.ReadPreAuth(ctx, pool.Raw(), config.Session, base.TenantID, base.PreAuthID)
	if err != nil {
		t.Fatal("read the fixture's genuine browser-flow owner", err)
	}
	sourceSpec, err := source.Bindings()
	if err != nil {
		t.Fatal("read the fixture's original browser-flow binding", err)
	}
	cookie, err := session.ParseToken(base.Cookie.Token())
	if err != nil {
		t.Fatal("read the fixture's actual browser credential", err)
	}
	fresh := func(suffix string) magiclink.RequestRequest {
		t.Helper()
		r := base
		r.CommandID, err = identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		r.PreAuthID, err = identity.NewPreAuthTransactionID()
		if err != nil {
			t.Fatal(err)
		}
		r.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("native-expired-magic-link-" + suffix))
		if err != nil {
			t.Fatal(err)
		}
		r.Caller = base.Caller.Clone()
		r.Caller.CorrelationID = string(r.CommandID)
		flow := sourceSpec
		flow.Binding.ID = r.PreAuthID
		flow.Binding.IssuedAt = time.Now().UTC().Truncate(time.Microsecond)
		flow.Binding.ExpiresAt = flow.Binding.IssuedAt.Add(5 * time.Minute)
		flow.Cookie, err = cookie.PreAuthDigest(config.CookieKeys[sourceSpec.Cookie.KeyVersion], flow.Binding)
		if err != nil {
			t.Fatal("bind a separate fixture flow to the actual browser credential", err)
		}
		prepared, err := session.NewPreAuthTransaction(flow)
		if err != nil {
			t.Fatal("construct a separate native browser flow without superseding another request", err)
		}
		if err := sessionpg.InsertPreAuth(ctx, requestTestTx{pool}, config.Session, prepared); err != nil {
			t.Fatal("retain the separate native browser flow", err)
		}
		return r
	}
	type issuedLink struct {
		owner   *RequestService
		request magiclink.RequestRequest
		result  magiclink.RequestResult
		command []byte
		user    identity.UserID
		effect  string
		expires time.Time
	}
	issue := func(owner *RequestService, suffix string) issuedLink {
		t.Helper()
		request := fresh(suffix)
		result, err := owner.Request(ctx, request)
		if err != nil || result.Validate() != nil || !result.Accepted || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("native existing-account magic link did not commit original issuance and delivery", err)
		}
		out := issuedLink{owner: owner, request: request, result: result, command: mustCommandBytes(t, result.CommandID)}
		var user string
		var aad []byte
		if err := pool.Raw().QueryRow(ctx, `SELECT c.subject_id,d.effect_id,d.expires_at,d.binding_aad
 FROM public.capability_identity_one_use c
 JOIN identity.delivery_intents d ON d.tenant_id=c.tenant_id AND d.command_id=$2
 AND d.command_purpose='identity.magic-link.request' AND d.effect_index=0
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(d.tenant_id,d.command_purpose,d.command_id)
 WHERE c.tenant_id=$1 AND c.origin_command_id=$3 AND c.purpose='identity.magic-link.consume'
 AND c.subject_id IS NOT NULL AND c.expires_at=d.expires_at AND j.state='committed'
 AND d.state='planned' AND NOT d.no_op AND d.ciphertext IS NOT NULL AND d.envelope_key_id IS NOT NULL`, string(request.TenantID), out.command, string(result.CommandID)).Scan(&user, &out.effect, &out.expires, &aad); err != nil {
			t.Fatal("native magic-link issuer did not retain the actual account, command and original expiry", err)
		}
		out.user = identity.UserID(user)
		assertPersistedMagicLinkRecipientClass(t, ctx, pool, request.TenantID, result.CommandID, kernel.MagicLinkRecipientClassExisting)
		bound := expiredMagicLinkDeliveryAAD(t, aad)
		if bound["profile"] != "identity-delivery-payload-anonymous-v1" || bound["user"] != "" ||
			bound["anonymous_flow"] != string(request.PreAuthID) || bound["subject"] != string(request.PreAuthID) ||
			bound["command"] != string(result.CommandID) || bound["tenant"] != string(request.TenantID) ||
			bound["operation"] != "identity.magic-link.request" || bound["purpose"] != "identity.magic-link.request" ||
			bound["effect"] != out.effect || bound["effect_index"] != "0" || bound["no_op"] != "false" {
			t.Fatal("native magic link changed its original anonymous-flow authenticated binding")
		}
		return out
	}
	expired, live := issue(short, "short"), issue(service, "live")
	if expired.user != live.user || !expired.expires.Before(live.expires) {
		t.Fatal("native magic-link controls did not retain the same existing account and different genuine expiries")
	}
	calls := map[delivery.IntentID]int{}
	worker, err := queue.NewWorker(deliverypg.WorkerConfig{
		Scope: authorization.DecisionContext{PolicyRevision: 3, CorrelationID: "magic-expiry-worker", Request: authorization.Request{
			Tenant: authorization.TenantID(base.TenantID), Action: "identity.delivery.process",
			Subject:  authorization.Subject{ID: "magic-expiry-worker", Kind: authorization.SubjectServiceAccount},
			Resource: authorization.Resource{Type: "identity.delivery-worker", ID: "magic-expiry-worker"},
		}}, ProviderConfigVersion: config.Delivery.ProviderVersion,
	}, requestTestSender(func(_ context.Context, attempt delivery.Attempt) (delivery.DeliveryResult, error) {
		calls[attempt.IntentID]++
		for _, original := range []issuedLink{expired, live} {
			if string(attempt.IntentID) == original.effect && (attempt.Generation != 1 || attempt.IdempotencyKey != original.effect ||
				attempt.TenantID != delivery.TenantID(base.TenantID) || attempt.Recipient != string(base.Email) ||
				!attempt.ValidUntil.Equal(original.expires) || !strings.HasPrefix(attempt.Body, "Sign in: "+config.Delivery.Endpoint+"#token=")) {
				t.Error("native worker did not authenticate and open the exact existing-account magic-link message")
			}
		}
		return delivery.DeliveryResult{}, io.ErrUnexpectedEOF
	}))
	if err != nil {
		t.Fatal("compose the native audited magic-link worker with a failing provider transport", err)
	}
	for n := 0; n < 16 && (calls[delivery.IntentID(expired.effect)] == 0 || calls[delivery.IntentID(live.effect)] == 0); n++ {
		processed, err := worker.ProcessOne(ctx)
		if !errors.Is(err, delivery.ErrOutcomeUnknown) || !processed.Claimed || processed.Completion.Commit != delivery.CommitCommitted || processed.Completion.State != delivery.StateOutcomeUnknown {
			t.Fatal("native magic-link transport ambiguity did not commit durable uncertainty", err)
		}
	}
	if calls[delivery.IntentID(expired.effect)] != 1 || calls[delivery.IntentID(live.effect)] != 1 {
		t.Fatal("native worker did not submit the exact short and live magic links once each")
	}

	return func(t *testing.T, scope kernel.UserAnonymizeCascadeScope, contract kernel.StatusConsumerContract) {
		t.Helper()
		if scope.TenantID != base.TenantID || scope.UserID != expired.user {
			t.Fatal("expired magic-link cleanup received another account's privacy admission")
		}
		if wait := time.Until(expired.expires); wait > 0 {
			timer := time.NewTimer(wait)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				t.Fatal("native magic link did not reach its original stored expiry within the fixture deadline")
			}
		}
		cleaner, err := deliverypg.NewUserAnonymizePayloadCleaner(pool, config.Delivery.Owner, deliverypg.UserAnonymizePayloadConfig{
			MaximumDuration: 2 * time.Second, ConsumerContract: contract, RetentionPolicyVersion: 1,
			AuditActorID: "worker-service", AuditCorrelationID: "magic-link-expired-privacy", AuditPolicyID: "privacy-policy", AuditPolicyVersion: 1,
		})
		if err != nil {
			t.Fatal("compose expired cleanup with the genuine retained magic-link custody owner", err)
		}
		cursor := func(original identity.CommandID) identity.CommandID {
			t.Helper()
			var after string
			if err := pool.Raw().QueryRow(ctx, `SELECT COALESCE(max(origin_command_id),'')
 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND subject_id=$2
 AND purpose='identity.magic-link.consume' AND subject_id IS NOT NULL
 AND origin_command_id IS NOT NULL AND origin_command_id<$3`, string(base.TenantID), string(expired.user), string(original)).Scan(&after); err != nil {
				t.Fatal("read the exact native magic-link origin-window predecessor", err)
			}
			return identity.CommandID(after)
		}
		afterOrigin := cursor(expired.result.CommandID)
		read := func() expiredMagicLinkErasureSnapshot {
			t.Helper()
			return readExpiredMagicLinkErasureSnapshot(t, ctx, pool, base.TenantID, expired.command, expired.effect)
		}
		before := read()
		if before.attempts != 1 || before.scheduled != 1 || before.audits != 2 {
			t.Fatal("native magic link did not retain its original completed uncertain attempt and protected audits")
		}
		changeHold := func(held bool) {
			t.Helper()
			// Match the native hold lineage: placement advances privacy; release
			// advances only the hold version.
			tag, err := pool.Raw().Exec(ctx, `UPDATE identity.users
 SET legal_hold=$3,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+CASE WHEN $3 THEN 1 ELSE 0 END
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold IS DISTINCT FROM $3`, string(scope.TenantID), string(scope.UserID), held)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatal("change the exact pending account fixture's legal hold", err)
			}
		}
		func() {
			changeHold(true)
			defer changeHold(false)
			held, err := cleaner.EraseExpiredUncertainMagicLink(ctx, scope, afterOrigin, 1)
			if err != nil || held != (deliverypg.UserAnonymizeExpiredMagicLinkPayloadResult{Held: true}) || read() != before {
				t.Fatal("live hold changed genuine expired magic-link custody or advanced the origin cursor", err)
			}
		}()
		liveWindow, err := cleaner.EraseExpiredUncertainMagicLink(ctx, scope, cursor(live.result.CommandID), 1)
		if err != nil || liveWindow.Held || liveWindow.Erased != 0 || liveWindow.Unclassified != 0 || liveWindow.NextAfter != live.result.CommandID || read() != before {
			t.Fatal("expired magic-link cleanup changed an unexpired existing-account sibling", err)
		}
		queued, err := cleaner.EraseQueuedMagicLink(ctx, scope, afterOrigin, 1)
		if err != nil || queued.Held || queued.Erased != 0 || queued.Unclassified != 0 || queued.NextAfter != expired.result.CommandID || read() != before {
			t.Fatal("queued magic-link cleanup cancelled an already submitted original message", err)
		}
		if _, err := pool.Raw().Exec(ctx, `ALTER TABLE audit.records ADD CONSTRAINT magic_expired_payload_audit_failure
 CHECK(correlation_id<>'magic-link-expired-privacy') NOT VALID`); err != nil {
			t.Fatal("arrange unavailable protected erasure audit on the native transaction", err)
		}
		failed, failure := cleaner.EraseExpiredUncertainMagicLink(ctx, scope, afterOrigin, 1)
		unchanged := read() == before
		if _, err := pool.Raw().Exec(ctx, `ALTER TABLE audit.records DROP CONSTRAINT magic_expired_payload_audit_failure`); err != nil {
			t.Fatal("restore the native protected audit boundary", err)
		}
		if !errors.Is(failure, delivery.ErrUnavailable) || failed != (deliverypg.UserAnonymizeExpiredMagicLinkPayloadResult{}) || !unchanged {
			t.Fatal("native audit failure did not roll back payload, key, status and origin-window changes", failure)
		}
		got, err := cleaner.EraseExpiredUncertainMagicLink(ctx, scope, afterOrigin, 1)
		if err != nil || got.Held || got.Erased != 1 || got.Unclassified != 0 || got.NextAfter != expired.result.CommandID {
			t.Fatal("native origin expiry cleanup did not erase exactly its existing-account magic-link payload", err)
		}
		after := read()
		if after.journal != before.journal || after.grants != before.grants || after.immutablePayload != before.immutablePayload ||
			after.unrelated != before.unrelated || after.attemptHistory != before.attemptHistory || after.processing != before.processing ||
			after.attempts != before.attempts || after.scheduled != before.scheduled || after.audits != before.audits+1 || after.payload == before.payload {
			t.Fatal("expired magic-link cleanup changed original results, bindings, provider evidence or unrelated custody")
		}
		var preserved bool
		if err := pool.Raw().QueryRow(ctx, `SELECT d.state='outcome-unknown' AND d.status_version=4
 AND d.ciphertext IS NULL AND d.envelope_key_id IS NULL AND d.payload_erased_at>=d.expires_at
 AND p.generation=1 AND p.attempt_number=1 AND p.next_attempt_at IS NULL AND NOT p.cancel_requested
 AND p.lease_owner IS NULL AND p.lease_until IS NULL AND h.outcome=$3 AND h.completed_at IS NOT NULL
 AND h.completion_digest IS NOT NULL
 FROM identity.delivery_intents d JOIN identity.delivery_processing p USING(deployment,tenant_id,effect_id)
 JOIN identity.delivery_attempt_history h USING(deployment,tenant_id,effect_id,generation)
 WHERE d.tenant_id=$1 AND d.effect_id=$2`, string(base.TenantID), expired.effect, int16(delivery.StateOutcomeUnknown)).Scan(&preserved); err != nil || !preserved {
			t.Fatal("native expiry changed provider uncertainty or lost atomic payload/key erasure", err)
		}
		retry, err := cleaner.EraseExpiredUncertainMagicLink(ctx, scope, afterOrigin, 1)
		if err != nil || retry.Held || retry.Erased != 0 || retry.Unclassified != 0 || retry.NextAfter != got.NextAfter || retry.More != got.More || read() != after {
			t.Fatal("native expired origin-window retry changed custody or duplicated protected audit", err)
		}
		for _, original := range []issuedLink{expired, live} {
			query := identity.RecoveryQuery{
				TenantID: original.request.TenantID, CommandID: original.result.CommandID, AnonymousFlowID: string(original.request.PreAuthID),
				ActorID: identity.ActorID(original.request.Caller.Request.Subject.ID), ActorKind: original.request.Caller.Request.Subject.Kind,
				OperationID: requestOperation().OperationID,
			}
			if recovered, err := original.owner.RecoverRequest(ctx, query, original.request.Caller); err != nil || recovered != original.result {
				t.Fatal("expired magic-link cleanup changed genuine proof-free original request recovery", err)
			}
			if replayed, err := original.owner.Request(ctx, original.request); err != nil || replayed != original.result {
				t.Fatal("expired magic-link cleanup changed genuine keyed original acknowledgement", err)
			}
		}
		if read() != after || calls[delivery.IntentID(expired.effect)] != 1 || calls[delivery.IntentID(live.effect)] != 1 {
			t.Fatal("native request replay or recovery restored erased payload, changed provider custody or resubmitted a message")
		}
	}
}

type expiredMagicLinkErasureSnapshot struct {
	queuedMagicLinkErasureSnapshot
	attemptHistory, processing string
}

func readExpiredMagicLinkErasureSnapshot(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, command []byte, effect string) expiredMagicLinkErasureSnapshot {
	t.Helper()
	out := expiredMagicLinkErasureSnapshot{queuedMagicLinkErasureSnapshot: readQueuedMagicLinkErasureSnapshot(t, ctx, pool, tenant, command, effect)}
	if err := pool.Raw().QueryRow(ctx, `SELECT
 COALESCE((SELECT md5(jsonb_agg(to_jsonb(h) ORDER BY deployment,tenant_id,effect_id,generation)::text) FROM identity.delivery_attempt_history h),''),
 COALESCE((SELECT md5(jsonb_agg(to_jsonb(p) ORDER BY deployment,tenant_id,effect_id)::text) FROM identity.delivery_processing p),'')`).Scan(&out.attemptHistory, &out.processing); err != nil {
		t.Fatal("read opaque native magic-link provider outcomes, references and processing fences", err)
	}
	return out
}

func expiredMagicLinkDeliveryAAD(t *testing.T, wire []byte) map[string]string {
	t.Helper()
	fields := make(map[string]string, 29)
	read := func() string {
		t.Helper()
		if len(wire) < 4 {
			t.Fatal("native magic-link delivery binding has incomplete framing")
		}
		size := binary.BigEndian.Uint32(wire[:4])
		wire = wire[4:]
		if uint64(size) > uint64(len(wire)) {
			t.Fatal("native magic-link delivery binding has an incomplete field")
		}
		value := string(wire[:int(size)])
		wire = wire[int(size):]
		return value
	}
	for len(wire) != 0 {
		key := read()
		fields[key] = read()
	}
	return fields
}
