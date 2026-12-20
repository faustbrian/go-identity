//go:build integration

package reference_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

func TestReferencePostgresAPIKeyAdministratorMetadataHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{apiKey: true, apiKeyAdministratorMetadata: true, postgresBaseline: true})
}

type referenceAPIKeyAdministratorPolicy struct {
	mu            sync.RWMutex
	actor, target identity.UserID
}

func (p *referenceAPIKeyAdministratorPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	r := c.Request
	if r.Resource.Type == "api-key-user" && (r.Action == "identity.apikey.get" || r.Action == "identity.apikey.list") {
		p.mu.RLock()
		actor, target := p.actor, p.target
		p.mu.RUnlock()
		outcome := authorization.Deny
		if string(r.Tenant) == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectUser && actor != "" && target != "" && string(r.Subject.ID) == string(actor) && string(r.Resource.ID) == string(target) {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: 9}, ctx.Err()
	}
	return (referenceAPIKeyPolicy{}).Decide(ctx, c)
}

func proveReferenceAPIKeyAdministratorMetadata(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, original reference.FeatureSet, workers reference.WorkerSet, client *http.Client, origin string, target identity.UserID, messages <-chan string, policy *referenceAPIKeyAdministratorPolicy) {
	t.Helper()
	if policy == nil {
		t.Fatal("administrator scenario policy was not selected before composition")
	}
	transport := *client
	transport.Jar = nil
	admin := registerReferenceOrganizationHuman(t, ctx, &transport, origin, origin, original, workers, messages, "apikey-metadata-administrator")
	if admin.user == target {
		t.Fatal("administrator fixture did not create an independent human")
	}
	policy.mu.Lock()
	policy.actor, policy.target = admin.user, target
	policy.mu.Unlock()
	signin := *c.PasswordSignin
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin, c.HTTPAPIKey = &signin, nil, nil
	selected := *c.APIKey
	selected.MetadataPaging = true
	c.APIKey = &selected
	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	request := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/apikey/postgres"})
	request.CommandID = "migration_apikey_administrator_0001"
	request.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("api-key-administrator-paging"))
	if out, err := stores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("administrator paging migration", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	owner, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	targetBearer := referenceAPIKeyBearer(t, ctx, features, c, origin, target)
	adminBearer := referenceAPIKeyBearer(t, ctx, features, c, origin, admin.user, "apikey-metadata-administrator@example.invalid")
	key, _ := identity.NewIdempotencyKey([]byte("api-key-administrator-target"))
	issued, err := owner.Create(ctx, apikey.CreateRequest{Authentication: targetBearer, IdempotencyKey: key, Name: "administrator metadata target", Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("genuine target key issuance", err)
	}
	record, ok := issued.Record()
	if !ok || record.Owner.Spec().UserID != target {
		t.Fatal("target key has no committed owner")
	}
	// The native graph exposes no HTTP key route until explicit read selection.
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
	path := "/v1/apikey/get?userID=" + url.QueryEscape(string(target)) + "&keyID=" + url.QueryEscape(string(record.ID))
	if status, _ := referenceMetadataHTTPS(t, ctx, newHTTPS(features), path, adminBearer.Bearer.Token()); status != 404 {
		t.Fatal("unselected administrator metadata route exposed", status)
	}
	c.HTTPAPIKey = &reference.HTTPAPIKeyConfiguration{Get: true, List: true, AdministrativeMetadata: true}
	for _, bad := range []reference.HTTPAPIKeyConfiguration{{Get: true, AdministrativeMetadata: true, OrganizationOwned: true}, {Get: true, Create: true, AdministrativeMetadata: true}} {
		invalid := c
		invalid.HTTPAPIKey = &bad
		if graph, err := reference.ComposeStores(invalid, deps); err == nil {
			_ = graph.Close(ctx)
			t.Fatal("administrator selection mixed with another ownership/mutation profile")
		}
	}
	_, selectedFeatures := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := selectedFeatures.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	api := newHTTPS(selectedFeatures)
	if status, out := referenceMetadataHTTPS(t, ctx, api, path, adminBearer.Bearer.Token()); status != 200 || out.Key.ID != record.ID || out.Key.Owner.UserID != target {
		t.Fatal("real administrator HTTPS get lost target", status, out.Error)
	}
	if status, out := referenceMetadataHTTPS(t, ctx, api, "/v1/apikey/list?userID="+url.QueryEscape(string(target))+"&limit=1", adminBearer.Bearer.Token()); status != 200 || len(out.Keys) != 1 || out.Keys[0].ID != record.ID {
		t.Fatal("real administrator HTTPS list lost target", status, out.Error)
	}
	if status, out := referenceMetadataHTTPS(t, ctx, api, path, targetBearer.Bearer.Token()); status != 403 || out.Key.ID != "" {
		t.Fatal("ordinary owner bearer became an administrator", status)
	}
	wrongTarget := strings.Replace(path, "userID="+url.QueryEscape(string(target)), "userID="+url.QueryEscape(string(admin.user)), 1)
	if status, out := referenceMetadataHTTPS(t, ctx, api, wrongTarget, adminBearer.Bearer.Token()); status != 403 || out.Key.ID != "" {
		t.Fatal("administrator permission widened to another target", status)
	}
	foreign, err := http.NewRequestWithContext(ctx, http.MethodGet, api.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	foreign.Host = "foreign.example.invalid"
	foreign.Header.Set("Authorization", "Bearer "+adminBearer.Bearer.Token())
	response, err := api.Client().Do(foreign)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 4096))
	closeErr := response.Body.Close()
	if response.StatusCode != 421 || readErr != nil || closeErr != nil || strings.Contains(string(body), string(record.ID)) {
		t.Fatal("wrong tenant realm disclosed administrator target", response.StatusCode)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET status='suspended',version=version+1,authority_version=authority_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target)); err != nil {
		t.Fatal(err)
	}
	if status, out := referenceMetadataHTTPS(t, ctx, api, path, adminBearer.Bearer.Token()); status != 403 || out.Key.ID != "" {
		t.Fatal("inactive owner retained administrative management", status)
	}
}
