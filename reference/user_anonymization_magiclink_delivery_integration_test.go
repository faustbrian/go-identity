//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	magichttp "github.com/faustbrian/go-identity/http/magiclink"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationMagicLinkDelivery(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizeQueuedMagicLinkDelivery: true,
	}, true, true)
}

func installReferenceMagicLinkDeliveryAnonymizationIndex(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected magic-link erasure started without its concurrent origin index")
	}
	source, err := stores.UserAnonymizationMagicLinkDeliveryMigrationSource()
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	namespace, err := backend.ForNamespace(reference.UserAnonymizationMagicLinkDeliveryIndexNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("apply the selected native magic-link origin index", err)
	}
	reference.ProveMagicLinkDeliveryStorageReadiness(t, ctx, f.pool.Raw())
	if _, err := f.pool.Raw().Exec(ctx, `ALTER INDEX public.capability_magic_link_delivery_origins RENAME TO displaced_magic_delivery_fixture`); err != nil {
		t.Fatal("displace the native index in the disposable fixture", err)
	}
	defer func() {
		if _, err := f.pool.Raw().Exec(ctx, `ALTER INDEX public.displaced_magic_delivery_fixture RENAME TO capability_magic_link_delivery_origins`); err != nil {
			t.Error("restore the disposable native index", err)
		}
	}()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("the native migration record cannot substitute for the physical index")
	}
}

func proveReferenceUserAnonymizationMagicLinkDelivery(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, policy *referenceUserAnonymizationPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	actorCookies, actorWire := referenceImpersonationAdminPrepared(t, ctx, &transport, base, origin, features, workers, messages, "magic-erasure-admin", nil)
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorWire)
	csrf, err := session.ParseCSRFToken(actorWire)
	if err != nil || len(actorCookies) != 1 {
		t.Fatal("original authenticated administrator session unavailable", err)
	}
	admin := reference.AdminUserAnonymizeSession{Cookie: auth.NewBearerCredential(actorCookies[0].Value), CSRF: csrf}
	const profile = "magic-erasure-target"
	target := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, profile)
	if target.user == "" || target.user == actor.user {
		t.Fatal("magic-link cleanup needs a distinct genuinely registered target")
	}
	post := func(path string, body any, cookies []*http.Cookie, key string, out any) []*http.Cookie {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		res, err := transport.Do(req)
		if err != nil {
			t.Fatal("send native HTTPS request", err)
		}
		defer res.Body.Close()
		payload, err := io.ReadAll(io.LimitReader(res.Body, 16385))
		if err != nil || res.StatusCode != http.StatusOK || len(payload) > 16384 || json.Unmarshal(payload, out) != nil {
			t.Fatal("native HTTPS request did not return its ordinary result", path, res.StatusCode, err)
		}
		return res.Cookies()
	}
	var flow sessionhttp.PreAuthResponse
	browser := post("/v1/session/preauth-issue", map[string]string{"method": "magic-link"}, nil, "", &flow)
	command, err := identity.NewCommandID()
	if err != nil || !flow.Issued || flow.FlowID == "" || len(browser) == 0 {
		t.Fatal("original magic-link browser flow unavailable", err)
	}
	request := map[string]string{"commandID": string(command), "preAuthID": string(flow.FlowID), "email": profile + "@example.invalid",
		"intent": "signin-only", "callbackURL": origin + "/magic/complete"}
	var accepted magichttp.RequestResponse
	if cookies := post("/v1/magic-link/request", request, browser, "magic-erasure-original", &accepted); len(cookies) != 0 || !accepted.Accepted || accepted.CommitOutcome != "committed" {
		t.Fatal("original magic-link request did not commit its neutral acknowledgement")
	}
	original, err := identity.ParseCommandID(string(accepted.CommandID))
	if err != nil {
		t.Fatal("original acknowledgement did not identify its native command", err)
	}
	nativeID, err := base64.RawURLEncoding.Strict().DecodeString(string(original))
	if err != nil {
		t.Fatal(err)
	}
	read := func(wantState string, wantEnvelope bool) (string, string, string) {
		t.Helper()
		var effect, journal, grant string
		var shape, attempts bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT d.effect_id,md5(to_jsonb(j)::text),md5(to_jsonb(g)::text),
 d.state=$5 AND (d.ciphertext IS NOT NULL AND d.envelope_key_id IS NOT NULL)=$6
 AND (d.payload_erased_at IS NULL)=$6,
 NOT EXISTS(SELECT 1 FROM identity.delivery_processing p WHERE (p.deployment,p.tenant_id,p.effect_id)=(d.deployment,d.tenant_id,d.effect_id))
 FROM identity.delivery_intents d JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(d.tenant_id,d.command_purpose,d.command_id)
 JOIN public.capability_identity_one_use g ON g.tenant_id=d.tenant_id AND g.origin_command_id=$4 AND g.purpose='identity.magic-link.consume' AND g.subject_id=$3
 WHERE d.tenant_id=$1 AND d.command_id=$2 AND d.effect_index=0 AND d.command_purpose='identity.magic-link.request' AND j.state='committed'`,
			otpTenant, nativeID, string(target.user), string(original), wantState, wantEnvelope).Scan(&effect, &journal, &grant, &shape, &attempts); err != nil || !shape || !attempts {
			t.Fatal("native magic-link custody did not match the selected original effect", err)
		}
		return effect, journal, grant
	}
	effect, journal, grant := read("planned", true)
	policy.admin, policy.target = actor.user, target.user
	owner, err := features.UserAnonymization()
	if err != nil {
		t.Fatal(err)
	}
	password, err := primitive.NewSecret([]byte("synthetic-registration-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer password.Destroy()
	key, err := identity.NewIdempotencyKey([]byte("reference-magic-privacy-admission"))
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := owner.RequestKeyed(ctx, reference.AdminUserAnonymizeKeyRequest{
		IdempotencyKey: key, TenantID: otpTenant, TargetID: target.user, Reason: "retention-expired",
		Password: password, Network: "127.0.0.1", Device: "reference-magic-privacy",
	}, admin)
	if err != nil || admitted.Outcome != identity.CommitOutcomeCommitted || admitted.Binding.ActorID != identity.ActorID(actor.user) ||
		admitted.Binding.UserID != target.user || admitted.UserAnonymize == nil || admitted.UserAnonymize.LegalHold || admitted.UserAnonymize.Status != identity.RevocationPending {
		t.Fatal("trusted keyed privacy admission did not fence the magic-link target", err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: admitted.UserAnonymize.CascadeID, Generation: admitted.UserAnonymize.Generation}
	worker, err := features.UserAnonymizationQueuedDelivery()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := worker.EraseQueuedMagicLink(ctx, scope, "", 1); err != nil || got != (deliverypg.UserAnonymizeMagicLinkPayloadResult{Erased: 1, NextAfter: original}) {
		t.Fatal("Reference did not retire the exact original queued magic-link message", err)
	}
	if retry, err := worker.EraseQueuedMagicLink(ctx, scope, "", 1); err != nil || retry != (deliverypg.UserAnonymizeMagicLinkPayloadResult{NextAfter: original}) {
		t.Fatal("Reference cleanup retry changed an already-retired effect", err)
	}
	if e, j, g := read("cancelled", false); e != effect || j != journal || g != grant {
		t.Fatal("cleanup changed the original native effect identity, receipt or grant")
	}
	var pending bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.users u JOIN identity.user_anonymize_cascades c USING(tenant_id,user_id)
 WHERE u.tenant_id=$1 AND u.user_id=$2 AND u.privacy_disposition='anonymization-pending' AND c.cascade_id=$3 AND c.generation=$4 AND c.state='pending')`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), int64(scope.Generation)).Scan(&pending); err != nil || !pending {
		t.Fatal("delivery cleanup must not acknowledge or finalize the account", err)
	}
	select {
	case <-messages:
		t.Fatal("queued magic-link erasure must not dispatch the original message")
	default:
	}
}
