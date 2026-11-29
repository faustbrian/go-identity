//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
)

func TestReferencePostgresSCIMManagedTokenRevokeHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedRead: true,
		scimManagedCreate: true, scimManagedTokenRevoke: true,
		scimManagedUsersList: true, scimManagedUsersGet: true, scimManagedUsersCreate: true,
	})
}

type referenceManagedTokenRevokePolicy struct {
	base            *referenceManagedReadPolicy
	denyCredentials atomic.Bool
}

func (p *referenceManagedTokenRevokePolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if ctx.Err() != nil || d.Validate() != nil {
		return authorization.Decision{}, authorization.ErrDecisionUnavailable
	}
	switch d.Request.Action {
	case "org:scim-credentials", "identity.scim.connection-token-revoke", "identity.scim.connection-token-revoke.recover":
		p.base.mu.RLock()
		actor := p.base.actor
		p.base.mu.RUnlock()
		allowed := d.PolicyRevision == 9 && d.Request.Tenant == otpTenant &&
			d.Request.Subject.Kind == authorization.SubjectUser && d.Request.Subject.ID == authorization.SubjectID(actor)
		if d.Request.Action == "org:scim-credentials" {
			allowed = allowed && !p.denyCredentials.Load() && d.Request.Resource.Type == "organization" &&
				d.Request.Resource.ID == authorization.ResourceID(p.base.organization)
		} else {
			allowed = allowed && (d.Request.Resource.Type == "identity.user" && d.Request.Resource.ID == authorization.ResourceID(actor) ||
				d.Request.Resource.Type == "identity.request-admission" && d.Request.Resource.ID == "identity.scim.connection-token-revoke")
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

func configureReferenceSCIMManagedTokenRevoke(t *testing.T, c *reference.StoreConfiguration, source referenceDirectorySCIMSource) {
	t.Helper()
	if c.HTTPManagedSCIMCreate == nil || c.HTTPManagedSCIMRead == nil {
		t.Fatal("token revocation acceptance requires independent managed Create and read owners")
	}
	policy := &referenceManagedTokenRevokePolicy{base: &referenceManagedReadPolicy{organization: source.config.Scope.OrganizationID}}
	c.HTTPManagedSCIMCreate.EnableTokenRevoke = true
	c.HTTPManagedSCIMCreate.Authorization = policy
	c.HTTPManagedSCIMRead.Authorization = policy
}

func proveReferenceSCIMManagedTokenRevokeHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource, document []byte) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	human := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	policy := c.HTTPManagedSCIMCreate.Authorization.(*referenceManagedTokenRevokePolicy)
	policy.base.mu.Lock()
	policy.base.actor = human.user
	policy.base.mu.Unlock()
	provisioning := c.HTTPManagedSCIMCreate.Provisioning
	if _, err := authoritypg.InitializeAuthority(ctx, f.pool.Raw(), authoritypg.AuthorityScope{
		TenantID: otpTenant, PolicyNamespace: provisioning.AuthorityNamespace, SubjectID: authorization.SubjectID(provisioning.ActorID),
	}, time.Second); err != nil {
		t.Fatal("initialize actual managed provisioning authority", err)
	}
	secrets := []string{human.auth.Bearer.Token()}
	call := func(method, path, bearer string, body []byte, status int, changes ...func(*http.Request)) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		provisioning := strings.HasPrefix(path, "/scim/v2/")
		if len(body) != 0 {
			media := "application/json"
			if provisioning {
				media = "application/scim+json"
			}
			request.Header.Set("Content-Type", media)
		}
		for _, change := range changes {
			change(request)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("managed token revocation TLS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if response.StatusCode != status || readErr != nil || closeErr != nil || len(wire) > 1<<20 {
			t.Fatalf("managed token revocation TLS: status %d, want %d; read/close %v/%v", response.StatusCode, status, readErr, closeErr)
		}
		if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" ||
			response.Header.Get("Set-Cookie") != "" || (response.Header.Get("Location") != "") != (status == http.StatusCreated) ||
			(response.Header.Get("Content-Type") == "application/scim+json") != provisioning {
			t.Fatal("response changed cache, browser-session, Location or media custody")
		}
		for _, secret := range secrets {
			if bytes.Contains(wire, []byte(secret)) || bytes.Contains(document, []byte(secret)) {
				t.Fatal("management response or OpenAPI disclosed a retained credential")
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
	type createdConnection struct {
		Connection scimhttp.ManagedConnectionView `json:"connection"`
		Bearer     string                         `json:"bearer"`
		TokenID    scim.TokenID                   `json:"tokenID"`
	}
	var created [2]createdConnection
	var users [2]string
	for index, provider := range []string{"reference-revoke-target", "reference-revoke-sibling"} {
		input := marshal(map[string]any{
			"organizationID": source.config.Scope.OrganizationID, "providerID": provider,
			"mappings": []map[string]any{{"source": "userName", "target": provisioning.UserNameField, "writable": true}},
		})
		key := "reference-managed-token-revoke-" + provider
		withKey := func(r *http.Request) { r.Header.Set("Idempotency-Key", key) }
		wire := call(http.MethodPost, "/v1/scim/connection-create", human.auth.Bearer.Token(), input, http.StatusOK, withKey)
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &created[index]) != nil || json.Unmarshal(wire, &fields) != nil || len(fields) != 3 ||
			created[index].Bearer == "" || created[index].TokenID == "" || created[index].Connection.ConnectionID == "" ||
			created[index].Connection.TenantID != otpTenant || created[index].Connection.OrganizationID != source.config.Scope.OrganizationID ||
			created[index].Connection.ProviderID != scim.ProviderID(provider) || created[index].Connection.Version != 1 {
			t.Fatal("original TLS Create must disclose one bearer and its exact nonsecret token identity")
		}
		if _, err := scim.ParseTokenID(string(created[index].TokenID)); err != nil {
			t.Fatal("Create token identity is not a native token ID", err)
		}
		secrets = append(secrets, created[index].Bearer)
		replay := call(http.MethodPost, "/v1/scim/connection-create", human.auth.Bearer.Token(), input, http.StatusOK, withKey)
		var recovered createdConnection
		fields = nil
		if json.Unmarshal(replay, &recovered) != nil || json.Unmarshal(replay, &fields) != nil || len(fields) != 1 ||
			recovered.Connection.ConnectionID != created[index].Connection.ConnectionID || recovered.Bearer != "" || recovered.TokenID != "" {
			t.Fatal("Create replay disclosed credential custody instead of only original metadata")
		}
		userInput := marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": provider})
		userWire := call(http.MethodPost, "/scim/v2/Users", created[index].Bearer, userInput, http.StatusCreated)
		var user struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(userWire, &user) != nil || user.ID == "" {
			t.Fatal("each TLS-issued bearer must perform genuine HTTPS provisioning")
		}
		users[index] = user.ID
	}
	if created[0].TokenID == created[1].TokenID || created[0].Bearer == created[1].Bearer || created[0].Connection.ConnectionID == created[1].Connection.ConnectionID {
		t.Fatal("managed connections share credential or connection identity")
	}
	matches := func(view, issued scimhttp.ManagedConnectionView, version uint64) bool {
		return view.ConnectionID == issued.ConnectionID && view.TenantID == issued.TenantID &&
			view.OrganizationID == issued.OrganizationID && view.ProviderID == issued.ProviderID &&
			view.DeprovisionPolicy == issued.DeprovisionPolicy && view.Version == version &&
			slices.Equal(view.Mappings, issued.Mappings)
	}
	read := func(wantVersion uint64) {
		t.Helper()
		for index := range created {
			wire := call(http.MethodGet, "/v1/scim/connection-get?connectionID="+string(created[index].Connection.ConnectionID), human.auth.Bearer.Token(), nil, http.StatusOK)
			var view scimhttp.ManagedConnectionView
			version := uint64(1)
			if index == 0 {
				version = wantVersion
			}
			if json.Unmarshal(wire, &view) != nil || !matches(view, created[index].Connection, version) || bytes.Contains(wire, []byte(`"tokenID"`)) {
				t.Fatal("independent administrator Get lost managed metadata or disclosed token identity")
			}
		}
		wire := call(http.MethodGet, "/v1/scim/connection-list?organizationID="+string(source.config.Scope.OrganizationID)+"&limit=2", human.auth.Bearer.Token(), nil, http.StatusOK)
		var page scimhttp.ManagedConnectionListResponse
		if json.Unmarshal(wire, &page) != nil || len(page.Connections) != 2 || page.NextCursor != "" || bytes.Contains(wire, []byte(`"tokenID"`)) {
			t.Fatal("independent administrator List lost either connection or disclosed token identity")
		}
		records := map[scim.ConnectionID]scimhttp.ManagedConnectionView{}
		for _, connection := range page.Connections {
			records[connection.ConnectionID] = connection
		}
		target, sibling := created[0].Connection, created[1].Connection
		if !matches(records[target.ConnectionID], target, wantVersion) || !matches(records[sibling.ConnectionID], sibling, 1) {
			t.Fatal("administrator List changed sibling metadata or lost the revoked connection")
		}
	}
	read(1)
	const route = "/v1/scim/connection-token-revoke"
	input := marshal(map[string]any{"connectionID": created[0].Connection.ConnectionID, "expectedVersion": uint64(1), "tokenID": created[0].TokenID})
	call(http.MethodPost, route, "", input, http.StatusUnauthorized, func(r *http.Request) { r.AddCookie(cookies[0]) })
	call(http.MethodPost, route, created[0].Bearer, input, http.StatusForbidden)
	call(http.MethodPost, route, human.auth.Bearer.Token(), input, http.StatusBadRequest, func(r *http.Request) { r.Header.Set("Idempotency-Key", "not-accepted") })
	call(http.MethodPost, route+"?bearer=not-authority", human.auth.Bearer.Token(), input, http.StatusBadRequest)
	call(http.MethodPost, route, human.auth.Bearer.Token(), input, http.StatusMisdirectedRequest, func(r *http.Request) { r.Host = "unselected-scim.example" })
	call(http.MethodPost, route, human.auth.Bearer.Token(), input, http.StatusBadRequest, func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+human.auth.Bearer.Token()) })
	invalid := marshal(map[string]any{"connectionID": created[0].Connection.ConnectionID, "expectedVersion": uint64(1), "tokenID": "invalid"})
	call(http.MethodPost, route, human.auth.Bearer.Token(), invalid, http.StatusBadRequest)
	unknownField := marshal(map[string]any{"connectionID": created[0].Connection.ConnectionID, "expectedVersion": uint64(1), "tokenID": created[0].TokenID, "organizationID": source.config.Scope.OrganizationID})
	call(http.MethodPost, route, human.auth.Bearer.Token(), unknownField, http.StatusBadRequest)
	policy.denyCredentials.Store(true)
	call(http.MethodPost, route, human.auth.Bearer.Token(), input, http.StatusForbidden)
	policy.denyCredentials.Store(false)
	wrongToken := marshal(map[string]any{"connectionID": created[0].Connection.ConnectionID, "expectedVersion": uint64(1), "tokenID": created[1].TokenID})
	call(http.MethodPost, route, human.auth.Bearer.Token(), wrongToken, http.StatusConflict)
	wrongVersion := marshal(map[string]any{"connectionID": created[0].Connection.ConnectionID, "expectedVersion": uint64(2), "tokenID": created[0].TokenID})
	call(http.MethodPost, route, human.auth.Bearer.Token(), wrongVersion, http.StatusForbidden)
	read(1)
	assertProvisioning := func(index, status int) {
		t.Helper()
		wire := call(http.MethodGet, "/scim/v2/Users/"+url.PathEscape(users[index]), created[index].Bearer, nil, status)
		if status == http.StatusOK {
			var user struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(wire, &user) != nil || user.ID != users[index] {
				t.Fatal("the working provisioning bearer lost its original User")
			}
		}
	}
	assertProvisioning(0, http.StatusOK)
	assertProvisioning(1, http.StatusOK)
	for range 2 {
		wire := call(http.MethodPost, route, human.auth.Bearer.Token(), input, http.StatusOK)
		if !bytes.Equal(wire, []byte(`{"propagation":"revoked"}`)) {
			t.Fatal("original and exact repeat must return only committed revoked propagation")
		}
		assertProvisioning(0, http.StatusUnauthorized)
		assertProvisioning(1, http.StatusOK)
		read(2)
	}
}
