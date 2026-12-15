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
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresSCIMManagedMappingUpdateHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedRead: true,
		scimManagedCreate: true, scimManagedMappingUpdate: true,
		scimManagedUsersList: true, scimManagedUsersCreate: true, scimManagedUsersGet: true,
	})
}

type referenceManagedMappingUpdatePolicy struct {
	base *referenceManagedReadPolicy
}

func (p *referenceManagedMappingUpdatePolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if ctx.Err() != nil || d.Validate() != nil {
		return authorization.Decision{}, authorization.ErrDecisionUnavailable
	}
	switch d.Request.Action {
	case "identity.scim.connection-update", "identity.scim.connection-update.recover":
		p.base.mu.RLock()
		actor := p.base.actor
		p.base.mu.RUnlock()
		allowed := d.PolicyRevision == 9 && d.Request.Tenant == otpTenant &&
			d.Request.Subject.Kind == authorization.SubjectUser && d.Request.Subject.ID == authorization.SubjectID(actor) &&
			(d.Request.Resource.Type == "identity.user" && d.Request.Resource.ID == authorization.ResourceID(actor) ||
				d.Request.Resource.Type == "identity.request-admission" && d.Request.Resource.ID == "identity.scim.connection-update")
		outcome := authorization.Deny
		if allowed {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
	default:
		return p.base.Decide(ctx, d)
	}
}

func configureReferenceSCIMManagedMappingUpdate(t *testing.T, c *reference.StoreConfiguration, source referenceDirectorySCIMSource, origin string) {
	t.Helper()
	if c.HTTPManagedSCIMCreate == nil || c.HTTPManagedSCIMRead == nil {
		t.Fatal("mapping update acceptance requires independent managed Create and read owners")
	}
	policy := &referenceManagedMappingUpdatePolicy{base: &referenceManagedReadPolicy{organization: source.config.Scope.OrganizationID}}
	c.HTTPManagedSCIMCreate.MappingUpdate = &reference.ManagedSCIMMappingUpdateConfiguration{
		TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
	}
	c.HTTPManagedSCIMCreate.Authorization = policy
	c.HTTPManagedSCIMRead.Authorization = policy
}

func proveReferenceSCIMManagedMappingUpdateHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource, document []byte) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	human := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	policy := c.HTTPManagedSCIMCreate.Authorization.(*referenceManagedMappingUpdatePolicy)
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
		t.Fatal("acceptance requires the original browser SESSION and synchronizer")
	}
	origin := string(c.HTTPManagedSCIMCreate.MappingUpdate.TrustedOrigins[0])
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
			t.Fatal("managed mapping update TLS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if response.StatusCode != status || readErr != nil || closeErr != nil || len(wire) > 1<<20 {
			t.Fatalf("managed mapping update TLS %s: status %d, want %d; cleanup %v/%v", path, response.StatusCode, status, readErr, closeErr)
		}
		if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Set-Cookie") != "" ||
			(response.Header.Get("Location") != "") != (status == http.StatusCreated) ||
			(response.Header.Get("Content-Type") == "application/scim+json") != provisioningRequest {
			t.Fatal("response changed cache, browser-session, Location or media custody")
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
	withKey := func(key string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Set("Idempotency-Key", key) }
	}
	var created struct {
		Connection scimhttp.ManagedConnectionView `json:"connection"`
		Bearer     string                         `json:"bearer"`
	}
	initialMappings := []scimhttp.ManagedMappingView{{Source: "userName", Target: provisioning.UserNameField, Writable: true}}
	create := marshal(map[string]any{"organizationID": source.config.Scope.OrganizationID, "providerID": "reference-mapping-update", "mappings": initialMappings})
	wire := call(http.MethodPost, "/v1/scim/connection-create", human.auth.Bearer.Token(), create, http.StatusOK, withKey("reference-mapping-update-create"))
	if json.Unmarshal(wire, &created) != nil || created.Bearer == "" || created.Connection.ConnectionID == "" || created.Connection.Version != 1 ||
		created.Connection.TenantID != otpTenant || created.Connection.OrganizationID != source.config.Scope.OrganizationID ||
		created.Connection.ProviderID != "reference-mapping-update" || !reflect.DeepEqual(created.Connection.Mappings, initialMappings) || created.Connection.DeprovisionPolicy != "remove-membership" {
		t.Fatal("TLS Create did not return the exact original connection and provisioning bearer")
	}
	secrets = append(secrets, created.Bearer)
	get := "/v1/scim/connection-get?connectionID=" + string(created.Connection.ConnectionID)
	readConnection := func(want scimhttp.ManagedConnectionView) {
		t.Helper()
		var got scimhttp.ManagedConnectionView
		wire := call(http.MethodGet, get, human.auth.Bearer.Token(), nil, http.StatusOK)
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &got) != nil || !reflect.DeepEqual(got, want) || json.Unmarshal(wire, &fields) != nil || len(fields) != 7 {
			t.Fatal("independent HTTPS Get lost exact redacted connection metadata")
		}
	}
	type userDocument struct {
		ID          string `json:"id"`
		UserName    string `json:"userName"`
		DisplayName string `json:"displayName"`
	}
	provision := func(name, display string) userDocument {
		t.Helper()
		body := marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": name, "displayName": display})
		var user userDocument
		if json.Unmarshal(call(http.MethodPost, "/scim/v2/Users", created.Bearer, body, http.StatusCreated), &user) != nil || user.ID == "" || user.UserName != name {
			t.Fatal("original managed bearer did not create an actual HTTPS User")
		}
		return user
	}
	reader, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: time.Second, AttributeSchemas: []identity.AttributeSchema{provisioning.FieldSchema}, ProfileSchema: kernel.ProfileSchemaRef{ID: provisioning.FieldSchema.ID, Version: provisioning.FieldSchema.Version}})
	if err != nil {
		t.Fatal(err)
	}
	assertNativeFields := func(user userDocument, name, display string) {
		t.Helper()
		var userID identity.UserID
		if err := f.pool.Raw().QueryRow(ctx, `SELECT user_id FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, string(otpTenant), string(created.Connection.OrganizationID), string(created.Connection.ProviderID), string(created.Connection.ConnectionID), user.ID).Scan(&userID); err != nil {
			t.Fatal("read the HTTPS-created resource's actual native identity", err)
		}
		profile, err := reader.GetProfile(ctx, identity.ProfileQuery{TenantID: otpTenant, UserID: userID})
		if err != nil {
			t.Fatal("read actual mapped native profile", err)
		}
		fields := map[string]string{}
		for _, field := range profile.Profile.AdditionalFields {
			if field.Value.Kind != identity.AttributeString || field.Value.Scalar.Kind != identity.AttributeString {
				t.Fatal("native mapping lost the configured string field type")
			}
			fields[field.Name] = field.Value.Scalar.String
		}
		if fields[provisioning.UserNameField] != name || fields[provisioning.DisplayNameField] != display {
			t.Fatal("mapping update did not control the actual native displayName write")
		}
	}
	originalUser := provision("before-mapping-update", "Not mapped")
	assertNativeFields(originalUser, originalUser.UserName, "")
	preserved := func() string {
		t.Helper()
		var state string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'credential',(SELECT jsonb_build_array(credential_id,encode(credential_digest,'hex'),expires_at,state,authority_version,organization_credential_version) FROM scim.connections WHERE tenant_id=$1 AND connection_id=$2),
 'identity',(SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY resource_id) FROM scim.users u))::text`, string(otpTenant), string(created.Connection.ConnectionID)).Scan(&state); err != nil {
			t.Fatal("observe actual credential and original provisioned records", err)
		}
		return state
	}
	before := preserved()
	const route = "/v1/scim/connection-update"
	const key = "reference-mapping-update-original"
	mappings := append([]scimhttp.ManagedMappingView{{Source: "displayName", Target: provisioning.DisplayNameField, Writable: true}}, initialMappings...)
	input := map[string]any{"organizationID": created.Connection.OrganizationID, "providerID": created.Connection.ProviderID, "connectionID": created.Connection.ConnectionID, "expectedVersion": uint64(1), "mappings": mappings, "deprovisionPolicy": "remove-membership"}
	encoded := marshal(input)
	browser := func(r *http.Request) {
		r.AddCookie(cookies[0])
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Idempotency-Key", key)
	}
	call(http.MethodPost, route, "", encoded, http.StatusUnauthorized, browser, func(r *http.Request) { r.Header.Del("Cookie") })
	call(http.MethodPost, route, human.auth.Bearer.Token(), encoded, http.StatusBadRequest, browser, func(r *http.Request) { r.Header.Del("Cookie") })
	call(http.MethodPost, route, human.auth.Bearer.Token(), encoded, http.StatusBadRequest, browser)
	call(http.MethodPost, route, "", encoded, http.StatusForbidden, browser, func(r *http.Request) { r.Header.Del("Origin") })
	call(http.MethodPost, route, "", encoded, http.StatusForbidden, browser, func(r *http.Request) { r.Header.Set("Origin", "https://untrusted.example") })
	call(http.MethodPost, route, "", encoded, http.StatusForbidden, browser, func(r *http.Request) { r.Header.Del("X-CSRF-Token") })
	call(http.MethodPost, route, "", encoded, http.StatusForbidden, browser, func(r *http.Request) { r.Header.Set("X-CSRF-Token", strings.Repeat("A", len(csrf))) })
	call(http.MethodPost, route, "", encoded, http.StatusUnauthorized, browser, func(r *http.Request) { r.AddCookie(cookies[0]) })
	call(http.MethodPost, route, "", encoded, http.StatusBadRequest, browser, func(r *http.Request) { r.Header.Del("Idempotency-Key") })
	call(http.MethodPost, route+"?bearer=not-authority", "", encoded, http.StatusBadRequest, browser)
	call(http.MethodPost, route, "", encoded, http.StatusBadRequest, browser, func(r *http.Request) {
		r.ContentLength = -1
		r.Trailer = http.Header{"X-Not-Accepted": []string{"trailer"}}
	})
	unknown := bytes.Replace(encoded, []byte(`"expectedVersion":1`), []byte(`"expectedVersion":1,"bearer":"not-authority"`), 1)
	call(http.MethodPost, route, "", unknown, http.StatusBadRequest, browser)
	policy.base.denyWrite.Store(true)
	call(http.MethodPost, route, "", encoded, http.StatusForbidden, browser)
	policy.base.denyWrite.Store(false)
	readConnection(created.Connection)
	if preserved() != before {
		t.Fatal("denied browser update changed the predecessor, original records or bearer")
	}
	proveReferenceSCIMManagedMappingUpdateToolkit(t, ctx, f, client, base, origin, human, created.Connection, mappings, key)
	updatedWire := call(http.MethodPost, route, "", encoded, http.StatusOK, browser)
	var updated struct {
		Connection scimhttp.ManagedConnectionView `json:"connection"`
	}
	var fields map[string]json.RawMessage
	var connectionFields map[string]json.RawMessage
	want := created.Connection
	want.Version = 2
	want.Mappings = mappings
	if json.Unmarshal(updatedWire, &updated) != nil || json.Unmarshal(updatedWire, &fields) != nil || len(fields) != 1 ||
		json.Unmarshal(fields["connection"], &connectionFields) != nil || len(connectionFields) != 7 || !reflect.DeepEqual(updated.Connection, want) {
		t.Fatal("successful browser update did not return only the exact redacted successor")
	}
	if preserved() != before {
		t.Fatal("successful mapping update changed original records or credential custody")
	}
	readConnection(want)
	policy.base.denyWrite.Store(true)
	call(http.MethodPost, route, "", encoded, http.StatusForbidden, browser)
	policy.base.denyWrite.Store(false)
	if retry := call(http.MethodPost, route, "", encoded, http.StatusOK, browser); !bytes.Equal(retry, updatedWire) {
		t.Fatal("exact browser retry did not return the original redacted successor")
	}
	input["mappings"] = initialMappings
	changed := marshal(input)
	call(http.MethodPost, route, "", changed, http.StatusConflict, browser)
	call(http.MethodPost, route, "", changed, http.StatusForbidden, browser, withKey("reference-mapping-update-stale"))
	readConnection(want)
	if preserved() != before {
		t.Fatal("changed retry or stale precondition changed credentials or original records")
	}
	var retainedUser userDocument
	if json.Unmarshal(call(http.MethodGet, "/scim/v2/Users/"+url.PathEscape(originalUser.ID), created.Bearer, nil, http.StatusOK), &retainedUser) != nil || retainedUser != originalUser {
		t.Fatal("the same bearer no longer reads the unchanged original User")
	}
	afterUser := provision("after-mapping-update", "Now mapped")
	assertNativeFields(afterUser, afterUser.UserName, "Now mapped")
	assertNativeFields(originalUser, originalUser.UserName, "")
	var metadata struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
		} `json:"paths"`
	}
	if json.Unmarshal(document, &metadata) != nil || metadata.Paths[route]["post"].OperationID != "identity.scim.connection-update" {
		t.Fatal("opted-in browser mapping update is missing from the composed OpenAPI contract")
	}
}
