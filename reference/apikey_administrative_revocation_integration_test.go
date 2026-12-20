//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresAPIKeyAdministrativeRevocationHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{apiKey: true, apiKeyAdministrativeRevocation: true, postgresBaseline: true})
}

type referenceAPIKeyAdministrativeRevocationPolicy struct {
	mu            sync.RWMutex
	actor, target identity.UserID
	deny          bool
}

func (p *referenceAPIKeyAdministrativeRevocationPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	r := c.Request
	if r.Action == "identity.apikey.delete" && (r.Resource.Type == "api-key-user" || r.Resource.Type == "identity.user" && string(r.Subject.ID) != string(r.Resource.ID)) {
		p.mu.RLock()
		actor, target, deny := p.actor, p.target, p.deny
		p.mu.RUnlock()
		outcome := authorization.Deny
		if !deny && string(r.Tenant) == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectUser && actor != "" && target != "" && string(r.Subject.ID) == string(actor) && string(r.Resource.ID) == string(target) {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: 9}, ctx.Err()
	}
	return (referenceAPIKeyPolicy{}).Decide(ctx, c)
}

func proveReferenceAPIKeyAdministrativeRevocation(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, original reference.FeatureSet, workers reference.WorkerSet, client *http.Client, origin string, target identity.UserID, messages <-chan string, policy *referenceAPIKeyAdministrativeRevocationPolicy) {
	t.Helper()
	if policy == nil {
		t.Fatal("administrator revocation policy was not selected before composition")
	}
	transport := *client
	transport.Jar = nil
	admin := registerReferenceOrganizationHuman(t, ctx, &transport, origin, origin, original, workers, messages, "apikey-revocation-administrator")
	if admin.user == target {
		t.Fatal("administrator fixture did not create an independent human")
	}
	policy.mu.Lock()
	policy.actor, policy.target = admin.user, target
	policy.mu.Unlock()
	secretConfig := *c.HTTPAPIKey
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	_, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	owner, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	targetBearer := referenceAPIKeyBearer(t, ctx, features, c, origin, target)
	adminBearer := referenceAPIKeyBearer(t, ctx, features, c, origin, admin.user, "apikey-revocation-administrator@example.invalid")
	key, _ := identity.NewIdempotencyKey([]byte("api-key-administrative-revoke-target"))
	issued, err := owner.Create(ctx, apikey.CreateRequest{Authentication: targetBearer, IdempotencyKey: key, Name: "administrative revoke target", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("genuine target key issuance", err)
	}
	record, ok := issued.Record()
	if !ok || record.Owner.Spec().UserID != target {
		t.Fatal("target key has no committed owner")
	}
	newHTTPS := func(selected reference.FeatureSet) *httptest.Server {
		t.Helper()
		server, err := reference.NewServer(serverConfig, deps, selected)
		if err != nil {
			t.Fatal(err)
		}
		api := httptest.NewTLSServer(server.Handler())
		t.Cleanup(api.Close)
		api.Client().Timeout = 5 * time.Second
		return api
	}
	body := map[string]any{"userID": target, "keyID": record.ID, "expectedVersion": record.Version}
	call := func(api *httptest.Server, requestKey string, body map[string]any, auth apikey.Authentication, foreign bool) (int, referenceUpdateReply) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, api.URL+"/v1/apikey/delete", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", requestKey)
		r.Header.Set("Authorization", "Bearer "+auth.Bearer.Token())
		if foreign {
			r.Host = "foreign.example.invalid"
		}
		response, err := api.Client().Do(r)
		if err != nil {
			t.Fatal("actual administrative revocation HTTPS", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 131073))
		closeErr := response.Body.Close()
		var out referenceUpdateReply
		if readErr != nil || closeErr != nil || len(payload) > 131072 || json.Unmarshal(payload, &out) != nil || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(payload, []byte(`"secret"`)) || bytes.Contains(payload, []byte(`"digest"`)) || bytes.Contains(payload, []byte(auth.Bearer.Token())) {
			t.Fatal("administrative revocation response custody")
		}
		return response.StatusCode, out
	}
	if status, _ := call(newHTTPS(features), "admin-revoke-unselected", body, adminBearer, false); status != 404 {
		t.Fatal("unselected administrator mutation exposed", status)
	}
	c.HTTPAPIKey = &reference.HTTPAPIKeyConfiguration{Revoke: true, AdministrativeRevocation: true, SecretNamespace: secretConfig.SecretNamespace, SecretKey: secretConfig.SecretKey}
	for _, bad := range []reference.HTTPAPIKeyConfiguration{{Revoke: true, AdministrativeRevocation: true, Create: true}, {Revoke: true, AdministrativeRevocation: true, OrganizationOwned: true}, {Revoke: true, AdministrativeRevocation: true, Get: true}, {AdministrativeRevocation: true}} {
		invalid := c
		invalid.HTTPAPIKey = &bad
		if graph, err := reference.ComposeStores(invalid, deps); err == nil {
			_ = graph.Close(ctx)
			t.Fatal("administrator revocation mixed with another selection")
		}
	}
	_, selected := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := selected.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	api := newHTTPS(selected)
	if status, out := call(api, "admin-revoke-wrong-admin", body, targetBearer, false); status != 403 || out.Committed {
		t.Fatal("ordinary owner became administrator", status)
	}
	wrongTarget := map[string]any{"userID": admin.user, "keyID": record.ID, "expectedVersion": record.Version}
	if status, out := call(api, "admin-revoke-wrong-target", wrongTarget, adminBearer, false); status != 403 || out.Committed {
		t.Fatal("administrator authority widened target", status)
	}
	if status, out := call(api, "admin-revoke-wrong-tenant", body, adminBearer, true); status != 421 || out.Committed {
		t.Fatal("foreign realm admitted administrator mutation", status)
	}
	stale := map[string]any{"userID": target, "keyID": record.ID, "expectedVersion": record.Version + 1}
	if status, out := call(api, "admin-revoke-stale", stale, adminBearer, false); status != 409 || out.Committed {
		t.Fatal("stale administrator version admitted", status)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target)); err != nil {
		t.Fatal(err)
	}
	status, out := call(api, "admin-revoke-original", body, adminBearer, false)
	if status != 200 || !out.Committed || out.Key.ID != "" || out.Recovery.UserID != target || out.Recovery.ActorID != identity.ActorID(admin.user) {
		t.Fatal("administrator could not revoke suspended owner's exact key", status, out.Error)
	}
	if status, again := call(api, "admin-revoke-original", body, adminBearer, false); status != 200 || !again.Committed || again.CommandID != out.CommandID {
		t.Fatal("HTTP retry lost original revocation", status)
	}
	if status, changed := call(api, "admin-revoke-original", stale, adminBearer, false); status != 409 || changed.Committed {
		t.Fatal("same keyed intent changed original CAS", status)
	}
	policy.mu.Lock()
	policy.deny = true
	policy.mu.Unlock()
	if status, denied := call(api, "admin-revoke-original", body, adminBearer, false); status != 403 || denied.CommandID != "" {
		t.Fatal("withdrawn administrator disclosed original receipt", status)
	}
	policy.mu.Lock()
	policy.deny = false
	policy.mu.Unlock()
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(admin.user)); err != nil {
		t.Fatal(err)
	}
	if status, denied := call(api, "admin-revoke-original", body, adminBearer, false); status != 403 || denied.CommandID != "" {
		t.Fatal("suspended administrator recovered authority", status)
	}
}
