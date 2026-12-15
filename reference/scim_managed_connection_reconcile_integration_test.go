//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
)

func TestReferencePostgresSCIMManagedConnectionReconcileHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedRead: true,
		scimManagedCreate: true, scimManagedUsersCreate: true, scimManagedUsersList: true, scimManagedUsersGet: true,
		scimManagedConnectionReconcile: true,
	})
}

type referenceManagedConnectionReconcilePolicy struct {
	base *referenceManagedReadPolicy
	deny atomic.Bool
}

func (p *referenceManagedConnectionReconcilePolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if ctx.Err() != nil || d.Validate() != nil {
		return authorization.Decision{}, authorization.ErrDecisionUnavailable
	}
	switch d.Request.Action {
	case "org:scim-reconcile", "identity.scim.connection-reconcile", "identity.scim.connection-reconcile.recover":
		p.base.mu.RLock()
		actor := p.base.actor
		p.base.mu.RUnlock()
		allowed := !p.deny.Load() && d.PolicyRevision == 9 && d.Request.Tenant == otpTenant &&
			d.Request.Subject.Kind == authorization.SubjectUser && d.Request.Subject.ID == authorization.SubjectID(actor)
		if d.Request.Action == "org:scim-reconcile" {
			allowed = allowed && d.Request.Resource.Type == "organization" && d.Request.Resource.ID == authorization.ResourceID(p.base.organization)
		} else {
			actorResource := d.Request.Resource.Type == "identity.user" && d.Request.Resource.ID == authorization.ResourceID(actor)
			admissionResource := d.Request.Action == "identity.scim.connection-reconcile" &&
				d.Request.Resource.Type == "identity.request-admission" && d.Request.Resource.ID == "identity.scim.connection-reconcile"
			allowed = allowed && (actorResource || admissionResource)
		}
		outcome := authorization.Deny
		if allowed {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
	default:
		return p.base.Decide(ctx, d)
	}
}

func configureReferenceSCIMManagedConnectionReconcile(t *testing.T, c *reference.StoreConfiguration, source referenceDirectorySCIMSource, origin string) {
	t.Helper()
	create := c.HTTPManagedSCIMCreate
	if create == nil || c.HTTPManagedSCIMRead == nil {
		t.Fatal("reconciliation acceptance requires the real managed Create and read owners")
	}
	policy := &referenceManagedConnectionReconcilePolicy{base: &referenceManagedReadPolicy{organization: source.config.Scope.OrganizationID}}
	create.Authorization = policy
	c.HTTPManagedSCIMRead.Authorization = policy
	c.HTTPManagedSCIMConnectionReconcile = &reference.HTTPManagedSCIMConnectionReconcileConfiguration{
		Native: reference.ManagedSCIMConnectionConfiguration{
			Authorization: policy, PolicyVersion: create.PolicyVersion, MaximumDuration: create.MaximumDuration,
			CursorKey: create.CursorKey, Provisioning: create.Provisioning,
			CredentialKey: create.CredentialKey, CredentialLifetime: create.CredentialLifetime,
		},
		TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
	}
}

func proveReferenceSCIMManagedConnectionReconcileHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource, document []byte, toolkit *referenceSCIMManagedConnectionReconcileToolkit) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	human := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	selection := c.HTTPManagedSCIMConnectionReconcile
	configuredLimits := selection.Native.Provisioning.Limits
	if configuredLimits.PageMax <= 128 || configuredLimits.SnapshotResources < 128 {
		t.Fatal("advertised-bound acceptance requires an actual configured portable page maximum above the native 128-item bound")
	}
	policy := selection.Native.Authorization.(*referenceManagedConnectionReconcilePolicy)
	policy.base.mu.Lock()
	policy.base.actor = human.user
	policy.base.mu.Unlock()
	provisioning := selection.Native.Provisioning
	if _, err := authoritypg.InitializeAuthority(ctx, f.pool.Raw(), authoritypg.AuthorityScope{
		TenantID: otpTenant, PolicyNamespace: provisioning.AuthorityNamespace, SubjectID: authorization.SubjectID(provisioning.ActorID),
	}, time.Second); err != nil {
		t.Fatal("initialize actual managed provisioning authority", err)
	}
	cookie, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil || len(cookies) == 0 || cookies[0].Name != cookie.Name || csrf == "" {
		t.Fatal("reconciliation requires the original ordinary session and synchronizer")
	}
	secrets := []string{cookies[0].Value, csrf, human.auth.Bearer.Token()}
	const rejectedOrigin = "https://untrusted.example.test"
	call := func(method, path, bearer, key string, body []byte, want int, browser bool, changes ...func(*http.Request)) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if len(body) != 0 {
			media := "application/json"
			if path == "/scim/v2/Users" {
				media = "application/scim+json"
			}
			request.Header.Set("Content-Type", media)
		}
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		if browser {
			request.AddCookie(cookies[0])
			request.Header.Set("Origin", string(selection.TrustedOrigins[0]))
			request.Header.Set("X-CSRF-Token", csrf)
		}
		for _, change := range changes {
			change(request)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("managed reconciliation HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if response.StatusCode != want || readErr != nil || closeErr != nil || len(wire) > 1<<20 {
			t.Fatalf("managed reconciliation HTTPS %s: got %d want %d; cleanup %v/%v", path, response.StatusCode, want, readErr, closeErr)
		}
		if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Set-Cookie") != "" ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("managed reconciliation changed response or session custody")
		}
		for _, secret := range secrets {
			if bytes.Contains(wire, []byte(secret)) || bytes.Contains(document, []byte(secret)) {
				t.Fatal("managed reconciliation disclosed retained credentials")
			}
		}
		if path == "/v1/scim/connection-reconcile" && want != http.StatusOK {
			// The published router's outer CORS owner rejects this exact
			// cross-origin case before the SCIM leaf's JSON taxonomy runs.
			if request.Header.Get("Origin") == rejectedOrigin {
				if want != http.StatusForbidden || response.Header.Get("Content-Type") != "text/plain; charset=utf-8" || !bytes.Equal(wire, []byte("identity.http.origin_denied\n")) {
					t.Fatal("outer Reference CORS rejection changed its exact published contract")
				}
				return wire
			}
			codes := map[int]string{http.StatusBadRequest: "invalid_request", http.StatusUnauthorized: "unauthenticated", http.StatusForbidden: "forbidden", http.StatusConflict: "conflict"}
			var failure map[string]string
			if json.Unmarshal(wire, &failure) != nil || len(failure) != 1 || failure["error"] != codes[want] {
				t.Fatal("reconciliation rejection disclosed a result or changed the public error taxonomy")
			}
		}
		return wire
	}
	marshal := func(value any) []byte {
		t.Helper()
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	var created struct {
		Connection scimhttp.ManagedConnectionView `json:"connection"`
		Bearer     string                         `json:"bearer"`
	}
	create := marshal(map[string]any{
		"organizationID": source.config.Scope.OrganizationID, "providerID": "reference-reconcile-provider",
		"mappings": []scimhttp.ManagedMappingView{{Source: "userName", Target: provisioning.UserNameField, Writable: true}},
	})
	if err := json.Unmarshal(call(http.MethodPost, "/v1/scim/connection-create", human.auth.Bearer.Token(), "reference-reconcile-create", create, http.StatusOK, false), &created); err != nil ||
		created.Bearer == "" || created.Connection.ConnectionID == "" || created.Connection.Version != 1 || created.Connection.OrganizationID != source.config.Scope.OrganizationID {
		t.Fatal("real managed Create did not retain the selected native scope", err)
	}
	secrets = append(secrets, created.Bearer)
	provision := func(name string) string {
		t.Helper()
		body := marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": name})
		var user struct {
			ID       string `json:"id"`
			UserName string `json:"userName"`
		}
		if err := json.Unmarshal(call(http.MethodPost, "/scim/v2/Users", created.Bearer, "", body, http.StatusCreated, false), &user); err != nil || user.ID == "" || user.UserName != name {
			t.Fatal("managed bearer did not create an actual native User", err)
		}
		return user.ID
	}
	user := provision("reference-reconcile-first")
	const route = "/v1/scim/connection-reconcile"
	const originalKey = "reference-reconcile-original"
	selector := map[string]any{"connectionID": created.Connection.ConnectionID, "expectedVersion": 1, "mode": "dry-run", "limit": 128}
	input := marshal(selector)
	snapshot := func() string {
		t.Helper()
		var wire string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'connection',(SELECT to_jsonb(c) FROM scim.connections c WHERE tenant_id=$1 AND connection_id=$2),
 'users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY resource_id) FROM scim.users u WHERE tenant_id=$1 AND connection_id=$2),
 'identity_users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u WHERE tenant_id=$1),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY user_id) FROM organization.memberships m WHERE tenant_id=$1),
 'directory_grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM organization.directory_membership_grants g WHERE tenant_id=$1)
 )::text`, string(otpTenant), string(created.Connection.ConnectionID)).Scan(&wire); err != nil {
			t.Fatal("snapshot actual reconciliation effects", err)
		}
		return wire
	}
	before := snapshot()
	withOrigin := func(r *http.Request) { r.Header.Set("Origin", string(selection.TrustedOrigins[0])) }
	call(http.MethodPost, route, "", originalKey, input, http.StatusUnauthorized, false, withOrigin)
	call(http.MethodPost, route, human.auth.Bearer.Token(), originalKey, input, http.StatusBadRequest, false, withOrigin)
	call(http.MethodPost, route, "", originalKey, input, http.StatusForbidden, true, func(r *http.Request) { r.Header.Del("X-CSRF-Token") })
	call(http.MethodPost, route, "", originalKey, input, http.StatusForbidden, true, func(r *http.Request) { r.Header.Set("Origin", rejectedOrigin) })
	call(http.MethodPost, route, "", "", input, http.StatusBadRequest, true)
	selector["limit"] = 129
	call(http.MethodPost, route, "", originalKey, marshal(selector), http.StatusBadRequest, true)
	selector["limit"] = 128
	if snapshot() != before {
		t.Fatal("rejected browser admission changed native resources or memberships")
	}
	var admitted int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-reconcile'`).Scan(&admitted); err != nil || admitted != 0 {
		t.Fatal("rejected browser admission acquired native command custody", err)
	}
	proveReferenceSCIMManagedConnectionReconcileToolkit(t, ctx, client, base, string(selection.TrustedOrigins[0]), human, created.Connection, originalKey, nil, toolkit)
	originalWire := call(http.MethodPost, route, "", originalKey, input, http.StatusOK, true)
	var original struct {
		Result struct {
			TenantID             identity.TenantID              `json:"tenantID"`
			OrganizationID       string                         `json:"organizationID"`
			ProviderID           scim.ProviderID                `json:"providerID"`
			ConnectionID         scim.ConnectionID              `json:"connectionID"`
			ConnectionVersion    uint64                         `json:"connectionVersion"`
			Mode                 string                         `json:"mode"`
			Examined             uint32                         `json:"examined"`
			Counts               scim.ConnectionReconcileCounts `json:"counts"`
			NextCursor           string                         `json:"nextCursor"`
			ReconciliationCursor string                         `json:"reconciliationCursor"`
		} `json:"result"`
	}
	if err := json.Unmarshal(originalWire, &original); err != nil || original.Result.TenantID != otpTenant ||
		original.Result.OrganizationID != string(source.config.Scope.OrganizationID) || original.Result.ProviderID != created.Connection.ProviderID ||
		original.Result.ConnectionID != created.Connection.ConnectionID || original.Result.ConnectionVersion != 1 || original.Result.Mode != "dry-run" ||
		original.Result.Examined != 1 || original.Result.Counts != (scim.ConnectionReconcileCounts{Conflict: 1}) ||
		original.Result.NextCursor == "" || original.Result.ReconciliationCursor != "" {
		t.Fatal("native dry-run did not return its exact attributed original classification", err)
	}
	retained := func() string {
		t.Helper()
		var commands, audits, events, results int
		var row string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-reconcile' AND state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-reconcile' AND c.state='committed'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-reconcile'),
 (SELECT count(*) FROM scim.connection_reconcile_results),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY command_id)::text FROM scim.connection_reconcile_results r)`).
			Scan(&commands, &audits, &events, &results, &row); err != nil || commands != 1 || audits != 1 || events != 0 || results != 1 {
			t.Fatal("dry-run changed native command, result, audit or lifecycle custody", err)
		}
		return row
	}
	originalResult := retained()
	if snapshot() != before {
		t.Fatal("dry-run applied proposed changes to actual native records")
	}
	// A fresh classification now sees two actual native Users. Exact replay
	// must keep the original one-User observation and immutable result bytes.
	provision("reference-reconcile-later")
	afterProvision := snapshot()
	proveReferenceSCIMManagedConnectionReconcileToolkit(t, ctx, client, base, string(selection.TrustedOrigins[0]), human, created.Connection, originalKey, originalWire, toolkit)
	if retained() != originalResult || snapshot() != afterProvision {
		t.Fatal("external exact retry changed retained custody or applied repairs")
	}
	for range 2 {
		if replay := call(http.MethodPost, route, "", originalKey, input, http.StatusOK, true); !bytes.Equal(replay, originalWire) || retained() != originalResult || snapshot() != afterProvision {
			t.Fatal("exact retry reclassified live resources, renewed result custody or applied effects")
		}
	}
	selector["limit"] = 127
	call(http.MethodPost, route, "", originalKey, marshal(selector), http.StatusConflict, true)
	selector["limit"], selector["mode"] = 128, "apply"
	call(http.MethodPost, route, "", originalKey, marshal(selector), http.StatusBadRequest, true)
	policy.deny.Store(true)
	call(http.MethodPost, route, "", originalKey, input, http.StatusForbidden, true)
	policy.deny.Store(false)
	if retained() != originalResult || snapshot() != afterProvision {
		t.Fatal("altered selector or removed authority changed retained native custody")
	}
	call(http.MethodGet, "/scim/v2/Users/"+user, created.Bearer, "", nil, http.StatusOK, false)
	call(http.MethodGet, "/v1/scim/connection-get?connectionID="+string(created.Connection.ConnectionID), human.auth.Bearer.Token(), "", nil, http.StatusOK, false)
	var metadata struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
			RequestBody struct {
				Content map[string]struct {
					Schema struct {
						Properties map[string]struct {
							Maximum json.Number `json:"maximum"`
						} `json:"properties"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
		} `json:"paths"`
	}
	if json.Unmarshal(document, &metadata) != nil || metadata.Paths[route]["post"].OperationID != "identity.scim.connection-reconcile" ||
		metadata.Paths["/v1/scim/connection-create"]["post"].OperationID != "identity.scim.connection-create" ||
		metadata.Paths["/scim/v2/Users"]["post"].OperationID == "" {
		t.Fatal("reconciliation replaced the independently selected SCIM feature group")
	}
	if metadata.Paths[route]["post"].RequestBody.Content["application/json"].Schema.Properties["limit"].Maximum.String() != "128" || selection.Native.Provisioning.Limits != configuredLimits {
		t.Fatal("Reference did not advertise its actual native page bound while preserving original managed profile limits")
	}
}
