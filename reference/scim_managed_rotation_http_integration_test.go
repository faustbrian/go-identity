//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
)

func TestReferencePostgresSCIMManagedRotationHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedRead: true,
		scimManagedCreate: true, scimManagedRotation: true,
		scimManagedUsersList: true, scimManagedUsersGet: true, scimManagedUsersCreate: true,
	})
}

type referenceManagedRotationPolicy struct {
	base            *referenceManagedReadPolicy
	denyCredentials atomic.Bool
}

func (p *referenceManagedRotationPolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if ctx.Err() != nil || d.Validate() != nil {
		return authorization.Decision{}, authorization.ErrDecisionUnavailable
	}
	switch d.Request.Action {
	case "org:scim-credentials", "identity.scim.connection-rotate", "identity.scim.connection-rotate.recover",
		"identity.scim.connection-token-revoke", "identity.scim.connection-token-revoke.recover":
		p.base.mu.RLock()
		actor := p.base.actor
		p.base.mu.RUnlock()
		allowed := d.PolicyRevision == 9 && d.Request.Tenant == otpTenant &&
			d.Request.Subject.Kind == authorization.SubjectUser && d.Request.Subject.ID == authorization.SubjectID(actor)
		if d.Request.Action == "org:scim-credentials" {
			allowed = allowed && !p.denyCredentials.Load() && d.Request.Resource.Type == "organization" &&
				d.Request.Resource.ID == authorization.ResourceID(p.base.organization)
		} else {
			route := strings.TrimSuffix(string(d.Request.Action), ".recover")
			allowed = allowed && (d.Request.Resource.Type == "identity.user" && d.Request.Resource.ID == authorization.ResourceID(actor) ||
				d.Request.Resource.Type == "identity.request-admission" && d.Request.Resource.ID == authorization.ResourceID(route))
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

func configureReferenceSCIMManagedRotation(t *testing.T, c *reference.StoreConfiguration, source referenceDirectorySCIMSource, origin string) {
	t.Helper()
	if c.HTTPManagedSCIMCreate == nil || c.HTTPManagedSCIMRead == nil {
		t.Fatal("rotation acceptance requires independent managed Create and read owners")
	}
	policy := &referenceManagedRotationPolicy{base: &referenceManagedReadPolicy{organization: source.config.Scope.OrganizationID}}
	c.HTTPManagedSCIMCreate.Rotation = &reference.ManagedSCIMRotationConfiguration{
		TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
	}
	c.HTTPManagedSCIMCreate.EnableTokenRevoke = true
	c.HTTPManagedSCIMCreate.Authorization = policy
	c.HTTPManagedSCIMRead.Authorization = policy
}

func proveReferenceSCIMManagedRotationHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource, document []byte) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	human := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	policy := c.HTTPManagedSCIMCreate.Authorization.(*referenceManagedRotationPolicy)
	policy.base.mu.Lock()
	policy.base.actor = human.user
	policy.base.mu.Unlock()
	provisioning := c.HTTPManagedSCIMCreate.Provisioning
	if _, err := authoritypg.InitializeAuthority(ctx, f.pool.Raw(), authoritypg.AuthorityScope{
		TenantID: otpTenant, PolicyNamespace: provisioning.AuthorityNamespace, SubjectID: authorization.SubjectID(provisioning.ActorID),
	}, time.Second); err != nil {
		t.Fatal("initialize actual managed provisioning authority", err)
	}
	sessionCookie, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil || len(cookies) == 0 || cookies[0].Name != sessionCookie.Name || csrf == "" {
		t.Fatal("rotation acceptance requires the original browser SESSION and synchronizer")
	}
	origin := string(c.HTTPManagedSCIMCreate.Rotation.TrustedOrigins[0])
	secrets := []string{human.auth.Bearer.Token(), cookies[0].Value, csrf}
	call := func(method, path, bearer string, body []byte, status int, changes ...func(*http.Request)) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		provisioningRequest := strings.HasPrefix(path, "/scim/v2/")
		if len(body) != 0 {
			media := "application/json"
			if provisioningRequest {
				media = "application/scim+json"
			}
			request.Header.Set("Content-Type", media)
		}
		for _, change := range changes {
			change(request)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("managed rotation TLS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if response.StatusCode != status || readErr != nil || closeErr != nil || len(wire) > 1<<20 {
			t.Fatalf("managed rotation TLS %s: status %d, want %d; cleanup %v/%v", path, response.StatusCode, status, readErr, closeErr)
		}
		if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" ||
			response.Header.Get("Set-Cookie") != "" || (response.Header.Get("Location") != "") != (status == http.StatusCreated) ||
			(response.Header.Get("Content-Type") == "application/scim+json") != provisioningRequest {
			t.Fatal("rotation changed cache, browser-session, Location or media custody")
		}
		for _, secret := range secrets {
			if bytes.Contains(wire, []byte(secret)) || bytes.Contains(document, []byte(secret)) {
				t.Fatal("response or OpenAPI disclosed a retained credential")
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
	type issuedConnection struct {
		Connection scimhttp.ManagedConnectionView `json:"connection"`
		Bearer     string                         `json:"bearer"`
		TokenID    scim.TokenID                   `json:"tokenID"`
	}
	mappings := []scimhttp.ManagedMappingView{{Source: "userName", Target: provisioning.UserNameField, Writable: true}}
	create := marshal(map[string]any{"organizationID": source.config.Scope.OrganizationID, "providerID": "reference-rotation", "mappings": mappings})
	createdWire := call(http.MethodPost, "/v1/scim/connection-create", human.auth.Bearer.Token(), create, http.StatusOK, func(r *http.Request) {
		r.Header.Set("Idempotency-Key", "reference-managed-rotation-create")
	})
	var created issuedConnection
	var fields map[string]json.RawMessage
	if json.Unmarshal(createdWire, &created) != nil || json.Unmarshal(createdWire, &fields) != nil || len(fields) != 3 ||
		created.Bearer == "" || created.TokenID == "" || created.Connection.ConnectionID == "" || created.Connection.Version != 1 ||
		created.Connection.TenantID != otpTenant || created.Connection.OrganizationID != source.config.Scope.OrganizationID ||
		created.Connection.ProviderID != "reference-rotation" || created.Connection.DeprovisionPolicy != "remove-membership" || !reflect.DeepEqual(created.Connection.Mappings, mappings) {
		t.Fatal("TLS Create did not disclose the exact managed connection and original credential once")
	}
	secrets = append(secrets, created.Bearer)
	readConnection := func(version uint64) {
		t.Helper()
		want := created.Connection
		want.Version = version
		path := "/v1/scim/connection-get?connectionID=" + string(want.ConnectionID)
		wire := call(http.MethodGet, path, human.auth.Bearer.Token(), nil, http.StatusOK)
		var got scimhttp.ManagedConnectionView
		var redacted map[string]json.RawMessage
		if json.Unmarshal(wire, &got) != nil || !reflect.DeepEqual(got, want) || json.Unmarshal(wire, &redacted) != nil || len(redacted) != 7 {
			t.Fatal("independent administrator Get lost exact redacted connection metadata")
		}
		list := "/v1/scim/connection-list?organizationID=" + string(want.OrganizationID) + "&limit=2"
		wire = call(http.MethodGet, list, human.auth.Bearer.Token(), nil, http.StatusOK)
		var page scimhttp.ManagedConnectionListResponse
		if json.Unmarshal(wire, &page) != nil || len(page.Connections) != 1 || page.NextCursor != "" ||
			!reflect.DeepEqual(page.Connections[0], want) || bytes.Contains(wire, []byte(`"tokenID"`)) {
			t.Fatal("independent administrator List lost metadata or disclosed token identity")
		}
	}
	type userDocument struct {
		ID       string `json:"id"`
		UserName string `json:"userName"`
	}
	provision := func(bearer, name string) userDocument {
		t.Helper()
		input := marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": name})
		var user userDocument
		if json.Unmarshal(call(http.MethodPost, "/scim/v2/Users", bearer, input, http.StatusCreated), &user) != nil || user.ID == "" || user.UserName != name {
			t.Fatal("issued managed bearer did not create an actual HTTPS User")
		}
		return user
	}
	readUser := func(bearer string, want userDocument) {
		t.Helper()
		var got userDocument
		wire := call(http.MethodGet, "/scim/v2/Users/"+url.PathEscape(want.ID), bearer, nil, http.StatusOK)
		if json.Unmarshal(wire, &got) != nil || got != want {
			t.Fatal("credential handoff lost the original persisted SCIM User")
		}
	}
	priorUser := provision(created.Bearer, "before-rotation")
	readUser(created.Bearer, priorUser)
	readConnection(1)
	const rotate = "/v1/scim/connection-rotate"
	input := marshal(map[string]any{"connectionID": created.Connection.ConnectionID, "expectedVersion": uint64(1)})
	browser := func(r *http.Request) {
		r.AddCookie(cookies[0])
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
	}
	call(http.MethodPost, rotate, "", input, http.StatusUnauthorized, browser, func(r *http.Request) { r.Header.Del("Cookie") })
	call(http.MethodPost, rotate, "", input, http.StatusForbidden, browser, func(r *http.Request) { r.Header.Del("Origin") })
	call(http.MethodPost, rotate, "", input, http.StatusForbidden, browser, func(r *http.Request) { r.Header.Set("Origin", "https://untrusted.example") })
	call(http.MethodPost, rotate, "", input, http.StatusForbidden, browser, func(r *http.Request) { r.Header.Del("X-CSRF-Token") })
	call(http.MethodPost, rotate, "", input, http.StatusForbidden, browser, func(r *http.Request) { r.Header.Set("X-CSRF-Token", strings.Repeat("A", len(csrf))) })
	call(http.MethodPost, rotate, "", input, http.StatusBadRequest, browser, func(r *http.Request) { r.Header.Set("Idempotency-Key", "not-accepted") })
	call(http.MethodPost, rotate, human.auth.Bearer.Token(), input, http.StatusBadRequest, browser)
	call(http.MethodPost, rotate+"?bearer=not-authority", "", input, http.StatusBadRequest, browser)
	call(http.MethodPost, rotate, "", input, http.StatusBadRequest, browser, func(r *http.Request) {
		r.ContentLength = -1
		r.Trailer = http.Header{"X-Not-Accepted": []string{"trailer"}}
	})
	unknown := marshal(map[string]any{"connectionID": created.Connection.ConnectionID, "expectedVersion": uint64(1), "tokenID": created.TokenID})
	call(http.MethodPost, rotate, "", unknown, http.StatusBadRequest, browser)
	policy.base.denyWrite.Store(true)
	call(http.MethodPost, rotate, "", input, http.StatusForbidden, browser)
	policy.base.denyWrite.Store(false)
	readConnection(1)
	readUser(created.Bearer, priorUser)
	if proveReferenceSCIMManagedRotationToolkit(t, ctx, client, base, origin, human, created.Connection, created.TokenID, created.Bearer, priorUser.ID) {
		readConnection(2)
		return
	}
	rotatedWire := call(http.MethodPost, rotate, "", input, http.StatusOK, browser)
	var rotated struct {
		issuedConnection
		PreviousBearerDisposition string `json:"previousBearerDisposition"`
	}
	fields = nil
	wantConnection := created.Connection
	wantConnection.Version++
	if json.Unmarshal(rotatedWire, &rotated) != nil || json.Unmarshal(rotatedWire, &fields) != nil || len(fields) != 4 ||
		!reflect.DeepEqual(rotated.Connection, wantConnection) || rotated.PreviousBearerDisposition != "revoked" ||
		rotated.Bearer == "" || rotated.Bearer == created.Bearer || rotated.TokenID == "" || rotated.TokenID == created.TokenID {
		t.Fatal("original rotation did not disclose one successor and the exact committed zero-overlap handoff")
	}
	if _, err := scim.ParseTokenID(string(rotated.TokenID)); err != nil {
		t.Fatal("rotation successor identity is not a native token ID", err)
	}
	secrets = append(secrets, rotated.Bearer)
	assertRetry := func() {
		t.Helper()
		wire := call(http.MethodPost, rotate, "", input, http.StatusOK, browser)
		var recovered struct {
			issuedConnection
			PreviousBearerDisposition string `json:"previousBearerDisposition"`
		}
		var recoveredFields map[string]json.RawMessage
		if json.Unmarshal(wire, &recovered) != nil || json.Unmarshal(wire, &recoveredFields) != nil || len(recoveredFields) != 2 ||
			!reflect.DeepEqual(recovered.Connection, rotated.Connection) || recovered.PreviousBearerDisposition != "revoked" ||
			recovered.Bearer != "" || recovered.TokenID != "" {
			t.Fatal("exact browser retry must recover unchanged safe fields without another bearer or token identity")
		}
	}
	assertRetry()
	readConnection(2)
	call(http.MethodGet, "/scim/v2/Users/"+url.PathEscape(priorUser.ID), created.Bearer, nil, http.StatusUnauthorized)
	readUser(rotated.Bearer, priorUser)
	successorUser := provision(rotated.Bearer, "after-rotation")
	readUser(rotated.Bearer, successorUser)
	assertRetry()
	readConnection(2)
	readUser(rotated.Bearer, priorUser)
	const revoke = "/v1/scim/connection-token-revoke"
	revokeInput := marshal(map[string]any{"connectionID": rotated.Connection.ConnectionID, "expectedVersion": rotated.Connection.Version, "tokenID": rotated.TokenID})
	policy.denyCredentials.Store(true)
	call(http.MethodPost, revoke, human.auth.Bearer.Token(), revokeInput, http.StatusForbidden)
	policy.denyCredentials.Store(false)
	readUser(rotated.Bearer, successorUser)
	for range 2 {
		wire := call(http.MethodPost, revoke, human.auth.Bearer.Token(), revokeInput, http.StatusOK)
		if !bytes.Equal(wire, []byte(`{"propagation":"revoked"}`)) {
			t.Fatal("successor revocation and its exact repeat must return only committed propagation")
		}
		call(http.MethodGet, "/scim/v2/Users/"+url.PathEscape(successorUser.ID), rotated.Bearer, nil, http.StatusUnauthorized)
		call(http.MethodGet, "/scim/v2/Users/"+url.PathEscape(priorUser.ID), created.Bearer, nil, http.StatusUnauthorized)
		readConnection(3)
	}
}
