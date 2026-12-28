//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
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
		HTTP: &reference.SelfDeletionHTTPConfiguration{Origin: identityhttp.Origin(origin)}, Organizations: reference.OrganizationsShared}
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
	// try sends one request without failing the test, so a goroutine can
	// report its error over a channel; call fails the test on error.
	try := func(path string, body any, key, csrf string) (*http.Response, map[string]any, error) {
		wire, err := json.Marshal(body)
		if err != nil {
			return nil, nil, err
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			return nil, nil, err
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
			return nil, nil, err
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		if closeErr := response.Body.Close(); err != nil || closeErr != nil || len(payload) > 16384 || path != "/v1/session/preauth-issue" && response.Header.Get("Cache-Control") != "no-store" {
			return nil, nil, fmt.Errorf("self-deletion response unbounded or cacheable: %s", path)
		}
		var out map[string]any
		if err := json.Unmarshal(payload, &out); err != nil {
			return nil, nil, fmt.Errorf("self-deletion response is not JSON: %s %d %s", path, response.StatusCode, payload)
		}
		return response, out, nil
	}
	call := func(path string, body any, key, csrf string) (*http.Response, map[string]any) {
		t.Helper()
		r, out, err := try(path, body, key, csrf)
		if err != nil {
			t.Fatal(err)
		}
		return r, out
	}
	// awaitLockWait polls, up to a deadline, until another backend waits on
	// a lock in a statement matching pattern, failing if done reports first.
	awaitLockWait := func(pattern string, done <-chan struct{}) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			var waiting bool
			if err := f.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE $1 AND pid<>pg_backend_pid())`, pattern).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("no request waited on the held lock", pattern)
			}
			select {
			case <-done:
				t.Fatal("the request finished instead of waiting on the held lock", pattern)
			case <-time.After(10 * time.Millisecond):
			}
		}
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
	// The sole owner of an archived organization cannot delete itself:
	// nobody would remain able to delete that organization. The refusal
	// writes nothing, leaves the password proof unspent, and the same key
	// replays it.
	coOwner := identity.UserID("self-deletion-co-owner")
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, otpTenant, string(coOwner)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count) VALUES($1,'self-archived','self-archived','self-archived','archived',1,1,1)`, otpTenant); err != nil {
		t.Fatal(err)
	}
	membership := func(user identity.UserID, state string) {
		t.Helper()
		if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) VALUES($1,'self-archived',$2,'owner',$3,1,1)
 ON CONFLICT (tenant_id,organization_id,user_id) DO UPDATE SET state=excluded.state,version=organization.memberships.version+1`, otpTenant, string(user), state); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(ctx, `UPDATE organization.organizations o SET owner_count=(SELECT count(*) FROM organization.memberships m WHERE m.tenant_id=o.tenant_id AND m.organization_id=o.organization_id AND m.role='owner' AND m.state='active'),
 member_count=(SELECT count(*) FROM organization.memberships m WHERE m.tenant_id=o.tenant_id AND m.organization_id=o.organization_id AND m.state='active'),version=version+1 WHERE tenant_id=$1 AND organization_id='self-archived'`, otpTenant); err != nil {
			t.Fatal(err)
		}
	}
	membership(human.user, "active")
	// The human also solely owned an organization whose deletion closed: a
	// tombstone with its memberships removed and its counts frozen. It never
	// makes the human a sole owner; the requests below are decided by
	// self-archived alone. This graph installs only the organization owner's
	// base history, without the closure's guard, so the fixture writes the
	// closure's end state directly; go-organization proves the closure writes
	// exactly this state.
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.organizations(tenant_id,organization_id,slug,name,state,version,member_count,owner_count) VALUES($1,'self-deleted','self-deleted','deleted','deleted',3,1,1)`, otpTenant); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) VALUES($1,'self-deleted',$2,'owner','removed',2,1)`, otpTenant, string(human.user)); err != nil {
		t.Fatal(err)
	}
	untouched := func(why string) {
		t.Helper()
		var status, disposition string
		var requests int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT u.status,u.privacy_disposition,(SELECT count(*) FROM identity.deletion_requests d WHERE d.tenant_id=u.tenant_id AND d.user_id=u.user_id) FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$2`, otpTenant, string(human.user)).Scan(&status, &disposition, &requests); err != nil {
			t.Fatal(err)
		}
		if status != "active" || disposition != "idle" || requests != 0 {
			t.Fatal(why, "wrote deletion state", status, disposition, requests)
		}
	}
	for _, attempt := range []string{"first", "same-key replay"} {
		if r, refused := call("/v1/deletion/request", proof, "self-deletion-sole-owner", human.csrf); r.StatusCode != http.StatusConflict || refused["error"] != "sole_owner" || refused["confirmationToken"] != nil {
			t.Fatal("sole owner of an archived organization requested deletion", attempt, r.StatusCode, refused)
		}
		untouched("a sole-owner refusal")
	}
	// An organization writer locks the organization before its memberships.
	// The ownership check takes its locks in that order too, so a request
	// that arrives while the writer holds the organization waits behind it
	// instead of deadlocking when the writer then updates the membership.
	writer, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Exec(ctx, `SET LOCAL lock_timeout='10s'`); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Exec(ctx, `SELECT 1 FROM organization.organizations WHERE tenant_id=$1 AND organization_id='self-archived' FOR UPDATE`, otpTenant); err != nil {
		t.Fatal(err)
	}
	type lockedRequest struct {
		status int
		body   map[string]any
		err    error
	}
	waited, finished := make(chan lockedRequest, 1), make(chan struct{})
	go func() {
		defer close(finished)
		r, body, err := try("/v1/deletion/request", proof, "self-deletion-locked", human.csrf)
		if err != nil {
			waited <- lockedRequest{err: err}
			return
		}
		waited <- lockedRequest{status: r.StatusCode, body: body}
	}()
	awaitLockWait("%organization.%", finished)
	if _, err := writer.Exec(ctx, `UPDATE organization.memberships SET version=version+1 WHERE tenant_id=$1 AND organization_id='self-archived' AND user_id=$2`, otpTenant, string(human.user)); err != nil {
		t.Fatal("the organization writer deadlocked with the ownership check", err)
	}
	if _, err := writer.Exec(ctx, `UPDATE organization.organizations SET version=version+1 WHERE tenant_id=$1 AND organization_id='self-archived'`, otpTenant); err != nil {
		t.Fatal("the organization writer deadlocked with the ownership check", err)
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-waited:
		if got.err != nil || got.status != http.StatusConflict || got.body["error"] != "sole_owner" {
			t.Fatal("request behind an organization writer", got.err, got.status, got.body)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("request behind an organization writer never answered")
	}
	untouched("a request behind an organization writer")
	// With a co-owner the same unspent proof requests deletion.
	membership(coOwner, "active")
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
		err    error
	}
	done, racedDone := make(chan raced, 1), make(chan struct{})
	go func() {
		defer close(racedDone)
		r, body, err := try("/v1/deletion/confirm", confirmation, "", human.csrf)
		if err != nil {
			done <- raced{err: err}
			return
		}
		done <- raced{status: r.StatusCode, body: body}
	}()
	awaitLockWait("%capability_identity_one_use%", racedDone)
	move("+1")
	if _, err := holder.Exec(ctx, `SELECT 1`); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var got raced
	select {
	case got = <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("raced confirmation never answered")
	}
	if got.err != nil || got.status != http.StatusForbidden || got.body["error"] != "forbidden" || finalized() != 0 {
		t.Fatal("Work-only refusal of the confirmation", got.err, got.status, got.body)
	}
	move("-1")
	if s, d := status(); s != "active" || d != "idle" {
		t.Fatal("refused confirmation changed the identity", s, d)
	}
	// The same confirmation is the same command: its journaled refusal
	// replays as 403, never an unknown outcome that cannot resolve.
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
	// Ownership is checked again where the deletion would be admitted: the
	// co-owner left after the request, so the confirmation is refused and
	// spent, and nothing changes.
	membership(coOwner, "removed")
	if r, refused := call("/v1/deletion/confirm", confirmation, "", human.csrf); r.StatusCode != http.StatusConflict || refused["error"] != "sole_owner" || cleared(r) {
		t.Fatal("confirmation admitted a sole owner", r.StatusCode, refused)
	}
	if r, refused := call("/v1/deletion/confirm", confirmation, "", human.csrf); r.StatusCode != http.StatusConflict || refused["error"] != "sole_owner" {
		t.Fatal("refused confirmation did not replay sole_owner", r.StatusCode, refused)
	}
	if s, d := status(); s != "active" || d != "idle" || finalized() != 0 {
		t.Fatal("sole-owner confirmation changed the identity or spent the capability use", s, d)
	}
	membership(coOwner, "active")
	r, verified = call("/v1/password/verify", map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify",
		"action": identity.DeletionRequestOperation, "audience": selfDeletionAudience}, "", human.csrf)
	if r.StatusCode != http.StatusOK || verified["proof"] == nil {
		t.Fatal("third password verification", r.StatusCode)
	}
	r, requested = call("/v1/deletion/request", map[string]any{"proof": verified["proof"]}, "self-deletion-4", human.csrf)
	if token, _ = requested["confirmationToken"].(string); r.StatusCode != http.StatusOK || token == "" {
		t.Fatal("deletion request with a co-owner", r.StatusCode, requested)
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
