//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

const selfDeletionAudience = "reference-self-deletion"

func TestReferencePostgresSelfDeletionHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, selfDeletionHTTP: true,
	}, true)
}

// Both deletion profiles share the identity_user_deletion history: the
// admission, the admin receipt and the self-service proof consumption.
func TestReferencePostgresSelfAndAdminDeletionHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, adminAuthorizationHTTP: true, adminUserDeleteHTTP: true, selfDeletionHTTP: true,
	}, true)
}

// configureReferenceSelfDeletion selects self-service deletion and its
// routes with a synthetic identity_delete manifest and a native one-use
// confirmation issuer.
func configureReferenceSelfDeletion(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	contracts := make(map[string]kernel.StatusConsumerContract)
	for _, owner := range identity.DeletionConsumers() {
		contracts[owner] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("reference-self-delete:" + owner))}
	}
	const issuer = "https://identity.example.test"
	material := bytes.Repeat([]byte{191}, 32)
	signer, err := capability.NewHMACSHA256Signer("reference-self-deletion-v1", material)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := capability.NewHMACSHA256Verifier(material)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := capability.NewKeySet([]capability.Key{{Issuer: issuer, ID: "reference-self-deletion-v1", Verifier: verifier}})
	if err != nil {
		t.Fatal(err)
	}
	c.SelfDeletion = &reference.SelfDeletionConfiguration{PolicyID: "reference-self-deletion", RetentionPolicyVersion: 7, ConsumerContracts: contracts,
		ProofAudience: selfDeletionAudience, ProofMaximumAge: 5 * time.Minute, KeyAuthority: [32]byte{192},
		Capability: capabilitypg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: issuer, Signer: signer, Resolver: trust, Clock: time.Now, Limits: capability.DefaultLimits()},
			Audience: selfDeletionAudience, CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: {193}}, PreparationTimeout: time.Second},
		HTTP: &reference.SelfDeletionHTTPConfiguration{Origin: identityhttp.Origin(origin)}}
	c.PasswordVerification.Native.Targets = append(c.PasswordVerification.Native.Targets, passwordpg.ReauthenticationTarget{
		Purpose: "identity.password.verify", Action: identity.DeletionRequestOperation, Audience: selfDeletionAudience,
	})
}

// A genuine signed-in password user verifies their password, requests
// deletion with that proof, replays the request without a new
// confirmation, and confirms: the identity is suspended as deletion-pending,
// every consumer is pending and the session cookie is cleared, also on the
// 401 a repeated confirmation gets.
func proveReferenceSelfDeletionHTTP(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	human := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "self-deletion")
	var device []*http.Cookie
	call := func(path string, body any, key, csrf string) (*http.Response, map[string]any) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		for _, c := range append(append([]*http.Cookie{}, human.cookies...), device...) {
			r.AddCookie(c)
		}
		response, err := transport.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if closeErr := response.Body.Close(); err != nil || closeErr != nil || len(payload) > 16384 || path != "/v1/session/preauth-issue" && response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("self-deletion response unbounded or cacheable", path)
		}
		var out map[string]any
		if err := json.Unmarshal(payload, &out); err != nil {
			t.Fatal("self-deletion response is not JSON", path, response.StatusCode, string(payload))
		}
		return response, out
	}
	cleared := func(r *http.Response) bool {
		cookies := r.Header.Values("Set-Cookie")
		return len(cookies) == 1 && strings.Contains(cookies[0], "Max-Age=0")
	}
	// Cookie password verification runs on a signed browser device.
	r, _ := call("/v1/session/preauth-issue", map[string]string{"method": "password"}, "", "")
	if r.StatusCode != http.StatusOK || len(r.Cookies()) == 0 {
		t.Fatal("browser device", r.StatusCode)
	}
	device = r.Cookies()
	r, verified := call("/v1/password/verify", map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify",
		"action": identity.DeletionRequestOperation, "audience": selfDeletionAudience}, "", human.csrf)
	if r.StatusCode != http.StatusOK || verified["verified"] != true || verified["proof"] == nil {
		t.Fatal("password verification for deletion", r.StatusCode, verified["error"])
	}
	proof := map[string]any{"proof": verified["proof"]}
	if r, _ := call("/v1/deletion/request", proof, "self-deletion-1", ""); r.StatusCode != http.StatusForbidden {
		t.Fatal("deletion request bypassed CSRF", r.StatusCode)
	}
	r, requested := call("/v1/deletion/request", proof, "self-deletion-1", human.csrf)
	token, _ := requested["confirmationToken"].(string)
	if r.StatusCode != http.StatusOK || requested["commitOutcome"] != "committed" || token == "" || len(r.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("deletion request", r.StatusCode, requested)
	}
	status := func() (string, string) {
		t.Helper()
		var status, disposition string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT status,privacy_disposition FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(human.user)).Scan(&status, &disposition); err != nil {
			t.Fatal(err)
		}
		return status, disposition
	}
	if s, d := status(); s != "active" || d != "idle" {
		t.Fatal("request changed the identity before confirmation", s, d)
	}
	// The same key replays the original receipt without a new confirmation.
	r, replay := call("/v1/deletion/request", proof, "self-deletion-1", human.csrf)
	if r.StatusCode != http.StatusOK || replay["commandID"] != requested["commandID"] || replay["confirmationToken"] != nil {
		t.Fatal("keyed replay released a confirmation or changed its command", r.StatusCode, replay)
	}
	// A new key cannot spend the consumed proof again.
	if r, again := call("/v1/deletion/request", proof, "self-deletion-2", human.csrf); r.StatusCode == http.StatusOK || again["confirmationToken"] != nil {
		t.Fatal("consumed password proof issued a second confirmation", r.StatusCode)
	}
	confirmation := map[string]string{"confirmationToken": token}
	if r, _ := call("/v1/deletion/confirm", confirmation, "", ""); r.StatusCode != http.StatusForbidden || cleared(r) {
		t.Fatal("confirmation bypassed CSRF", r.StatusCode)
	}
	// A version that moved after the request makes the rebuilt intent
	// differ from the grant: 403, and the confirmation is not spent.
	finalized := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose=$2 AND state='finalized'`, otpTenant, identity.DeletionConfirmOperation).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	move := func(delta string) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold_version=legal_hold_version`+delta+` WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(human.user)); err != nil {
			t.Fatal(err)
		}
	}
	move("+1")
	if r, moved := call("/v1/deletion/confirm", confirmation, "", human.csrf); r.StatusCode != http.StatusForbidden || moved["error"] != "forbidden" || cleared(r) || finalized() != 0 {
		t.Fatal("confirmation admitted a moved version or spent the capability", r.StatusCode, moved)
	}
	if s, d := status(); s != "active" || d != "idle" {
		t.Fatal("refused confirmation changed the identity", s, d)
	}
	move("-1")
	// A refusal only the confirmation's Work can reach: the legal-hold version
	// moves while the confirmation waits at its one-use reservation, after
	// every earlier read. It answers 403 and spends that confirmation.
	holder, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec(ctx, `SELECT 1 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND purpose=$2 FOR UPDATE`, otpTenant, identity.DeletionConfirmOperation); err != nil {
		t.Fatal(err)
	}
	type raced struct {
		status int
		body   map[string]any
	}
	done := make(chan raced, 1)
	go func() {
		r, body := call("/v1/deletion/confirm", confirmation, "", human.csrf)
		done <- raced{r.StatusCode, body}
	}()
	for waiting := false; !waiting; {
		if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%capability_identity_one_use%' AND pid<>pg_backend_pid())`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if !waiting {
			time.Sleep(10 * time.Millisecond)
		}
	}
	move("+1")
	if _, err := holder.Exec(ctx, `SELECT 1`); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-done; got.status != http.StatusForbidden || got.body["error"] != "forbidden" || finalized() != 0 {
		t.Fatal("Work-only refusal of the confirmation", got.status, got.body)
	}
	move("-1")
	if s, d := status(); s != "active" || d != "idle" {
		t.Fatal("refused confirmation changed the identity", s, d)
	}
	// The same confirmation is the same command: its journaled refusal
	// replays as 403, never a 202 that cannot resolve.
	if r, again := call("/v1/deletion/confirm", confirmation, "", human.csrf); r.StatusCode != http.StatusForbidden || again["error"] != "forbidden" {
		t.Fatal("a spent confirmation did not replay its refusal", r.StatusCode, again)
	}
	// The user requests again with a fresh proof and confirms the new one.
	r, verified = call("/v1/password/verify", map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify",
		"action": identity.DeletionRequestOperation, "audience": selfDeletionAudience}, "", human.csrf)
	if r.StatusCode != http.StatusOK || verified["proof"] == nil {
		t.Fatal("second password verification", r.StatusCode)
	}
	r, requested = call("/v1/deletion/request", map[string]any{"proof": verified["proof"]}, "self-deletion-3", human.csrf)
	if token, _ = requested["confirmationToken"].(string); r.StatusCode != http.StatusOK || token == "" {
		t.Fatal("second deletion request", r.StatusCode, requested)
	}
	confirmation = map[string]string{"confirmationToken": token}
	r, confirmed := call("/v1/deletion/confirm", confirmation, "", human.csrf)
	if r.StatusCode != http.StatusOK || confirmed["status"] != "deletion-pending" || confirmed["generation"] != float64(1) || !cleared(r) {
		t.Fatal("deletion confirmation", r.StatusCode, confirmed)
	}
	if s, d := status(); s != "suspended" || d != "deletion-pending" {
		t.Fatal("confirmed identity remains eligible", s, d)
	}
	var consumers int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.deletion_consumers WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1 AND acknowledgement_digest IS NULL`, otpTenant, confirmed["cascadeID"]).Scan(&consumers); err != nil || consumers != len(identity.DeletionConsumers()) {
		t.Fatal("deletion consumers not all pending", consumers, err)
	}
	if n := finalized(); n != 1 {
		t.Fatal("confirmation not consumed once", n)
	}
	// The session is dead: a repeated confirmation gets 401 and the cookie
	// is cleared again, with no receipt disclosed.
	r, repeated := call("/v1/deletion/confirm", confirmation, "", human.csrf)
	if r.StatusCode != http.StatusUnauthorized || !cleared(r) || repeated["cascadeID"] != nil {
		t.Fatal("repeated confirmation on the dead session", r.StatusCode, repeated)
	}
}
