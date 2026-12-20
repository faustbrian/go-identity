//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"testing"

	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
)

func TestReferencePostgresSCIMManagedDiscoveryHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedDiscovery: true,
		scimManagedUsersList: true, scimManagedGroupsRead: true,
	})
}

const referenceDiscoveryUserSchema = `{
 "schemas":["urn:ietf:params:scim:schemas:core:2.0:Schema"],
 "id":"urn:ietf:params:scim:schemas:core:2.0:User","name":"User","description":"Selected Users profile",
 "attributes":[
  {"name":"userName","type":"string","multiValued":false,"required":true,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"server"},
  {"name":"name","type":"complex","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none","subAttributes":[
   {"name":"formatted","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"familyName","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"givenName","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"middleName","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"honorificPrefix","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"honorificSuffix","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"}]},
  {"name":"displayName","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
  {"name":"active","type":"boolean","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
  {"name":"emails","type":"complex","multiValued":true,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none","subAttributes":[
   {"name":"value","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"type","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"primary","type":"boolean","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"display","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"}]},
  {"name":"phoneNumbers","type":"complex","multiValued":true,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none","subAttributes":[
    {"name":"value","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
    {"name":"type","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none","canonicalValues":["work","home","mobile","fax","pager","other"]},
    {"name":"primary","type":"boolean","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
    {"name":"display","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"}]},
  {"name":"password","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"writeOnly","returned":"never","uniqueness":"none"},
  {"name":"addresses","type":"complex","multiValued":true,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none","subAttributes":[
   {"name":"formatted","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"streetAddress","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"locality","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"region","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"postalCode","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"country","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
   {"name":"type","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none","canonicalValues":["work","home","other"]},
   {"name":"primary","type":"boolean","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"}]},
  {"name":"title","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
  {"name":"userType","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"}
 ]}`

const referenceDiscoveryGroupSchema = `{
 "schemas":["urn:ietf:params:scim:schemas:core:2.0:Schema"],
 "id":"urn:ietf:params:scim:schemas:core:2.0:Group","name":"Group","description":"Selected Groups profile",
 "attributes":[
  {"name":"displayName","type":"string","multiValued":false,"required":true,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"},
  {"name":"members","type":"complex","multiValued":true,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none","subAttributes":[
   {"name":"value","type":"string","multiValued":false,"required":true,"caseExact":false,"mutability":"immutable","returned":"default","uniqueness":"none"},
   {"name":"$ref","type":"reference","multiValued":false,"required":false,"caseExact":true,"mutability":"immutable","returned":"default","uniqueness":"none","referenceTypes":["User","Group"]},
   {"name":"type","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"immutable","returned":"default","uniqueness":"none","canonicalValues":["User","Group"]},
   {"name":"display","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"immutable","returned":"default","uniqueness":"none"}]}
 ]}`

const referenceDiscoveryUserType = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],"id":"User","name":"User","endpoint":"/Users","schema":"urn:ietf:params:scim:schemas:core:2.0:User","schemaExtensions":[]}`
const referenceDiscoveryGroupType = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],"id":"Group","name":"Group","endpoint":"/Groups","schema":"urn:ietf:params:scim:schemas:core:2.0:Group","schemaExtensions":[]}`

func proveReferenceSCIMManagedDiscoveryTLS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource) {
	t.Helper()
	if !c.HTTPManagedSCIMDiscovery || c.HTTPManagedSCIMUsersList == nil || c.HTTPManagedSCIMUsersList.Native == nil || c.HTTPManagedSCIMGroupsRead == nil || !c.HTTPManagedSCIMGroupsRead.EnableList {
		t.Fatal("managed discovery requires both mounted collection readers and their existing native owner")
	}
	if c.SCIMBulk != nil || c.HTTPManagedSCIMCreate != nil || c.HTTPManagedSCIMRootSearch != nil || c.HTTPManagedSCIMUsersSearch != nil || c.HTTPManagedSCIMGroupsSearch != nil {
		t.Fatal("catalog acceptance must select discovery independently of Bulk, management and Search")
	}
	profile := *c.HTTPManagedSCIMUsersList.Native
	native := referenceManagedUsersNative(t, c, source, profile)
	connection, other := referenceManagedGroupReadConnections(t, ctx, features, cookies, csrf, source, profile, native)
	created, err := native.ExecuteManagedProvisioning(ctx, otpTenant, scim.Request{
		Operation: scim.UserCreate, Credential: connection.Bearer, ContentType: "application/scim+json",
		Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"reference-discovery-preserved-user"}`),
	})
	var user scim.Resource
	if err != nil || created.Status != http.StatusCreated || json.Unmarshal(created.Body, &user) != nil || user.ID == "" {
		t.Fatal("seed actual managed User for discovery's mounted collection", err)
	}
	group := seedReferenceManagedGroupReadFixture(t, ctx, source, connection.Connection.Scope(), "Discovery preserved Group", nil)
	before := referenceManagedGroupReadState(t, ctx, source)

	call := func(method, path, bearer string, status int, protocol bool) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("managed discovery TLS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if response.StatusCode != status || response.TLS == nil || readErr != nil || closeErr != nil || len(wire) > 1<<20 || (response.Header.Get("Content-Type") == "application/scim+json") != protocol {
			t.Fatalf("managed discovery TLS %s %s: status %d want %d; media %q, cleanup %v/%v", method, path, response.StatusCode, status, response.Header.Get("Content-Type"), readErr, closeErr)
		}
		if response.Header.Get("Set-Cookie") != "" || response.Header.Get("Location") != "" || response.Header.Get("ETag") != "" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("managed discovery changed catalog cache or browser-session custody")
		}
		for _, secret := range []string{connection.Bearer.Token(), other.Bearer.Token(), source.bearer.Token(), cookies[0].Value} {
			if secret != "" && bytes.Contains(wire, []byte(secret)) {
				t.Fatal("managed discovery disclosed credential custody")
			}
		}
		if status >= http.StatusBadRequest && protocol {
			var denial struct {
				Schemas   []string        `json:"schemas"`
				Status    string          `json:"status"`
				Resources json.RawMessage `json:"Resources"`
				ID        json.RawMessage `json:"id"`
			}
			if json.Unmarshal(wire, &denial) != nil || len(denial.Schemas) != 1 || denial.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:Error" || denial.Status != strconv.Itoa(status) || denial.Resources != nil || denial.ID != nil {
				t.Fatal("managed discovery denial disclosed a catalog or lost its exact SCIM schema/status")
			}
			for _, catalogField := range []string{`"attributes"`, `"endpoint"`, `"schemaExtensions"`, "urn:ietf:params:scim:schemas:core:2.0:User", "urn:ietf:params:scim:schemas:core:2.0:Group"} {
				if bytes.Contains(wire, []byte(catalogField)) {
					t.Fatal("managed discovery denial disclosed catalog metadata")
				}
			}
		}
		if bytes.Contains(wire, []byte(user.ID)) || bytes.Contains(wire, []byte(group.ID)) || bytes.Contains(wire, []byte("reference-discovery-preserved-user")) || bytes.Contains(wire, []byte("Discovery preserved Group")) {
			if path != "/scim/v2/Users" && path != "/scim/v2/Groups" {
				t.Fatal("catalog response disclosed persisted User or Group resources")
			}
		}
		return wire
	}
	assertDocument := func(wire []byte, document string) {
		t.Helper()
		var actual, expected any
		if json.Unmarshal(wire, &actual) != nil || json.Unmarshal([]byte(document), &expected) != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatal("TLS catalog did not return the complete literal User/Group document")
		}
	}
	rateState := func(keysOnly bool) string {
		t.Helper()
		query := `SELECT COALESCE(jsonb_agg(jsonb_build_object('key',encode(state_key,'hex'),'state',state,'expires',expires_at) ORDER BY state_key)::text,'[]') FROM public.rate_limit_states WHERE state->>'policy_id' LIKE 'identity-http-scim-protocol-%'`
		if keysOnly {
			query = `SELECT COALESCE(jsonb_agg(encode(state_key,'hex') ORDER BY state_key)::text,'[]') FROM public.rate_limit_states WHERE state->>'policy_id' LIKE 'identity-http-scim-protocol-%'`
		}
		var state string
		if err := source.pool.Raw().QueryRow(ctx, query).Scan(&state); err != nil {
			t.Fatal("read actual discovery protocol admission state", err)
		}
		return state
	}
	for _, read := range []struct{ path, id string }{
		{"/scim/v2/Users", user.ID}, {"/scim/v2/Groups", group.ID},
	} {
		wire := call(http.MethodGet, read.path, connection.Bearer.Token(), http.StatusOK, true)
		var page struct {
			TotalResults, ItemsPerPage int
			Resources                  []struct{ ID string }
		}
		if json.Unmarshal(wire, &page) != nil || page.TotalResults != 1 || page.ItemsPerPage != 1 || len(page.Resources) != 1 || page.Resources[0].ID != read.id {
			t.Fatal("discovery advertised a collection without its actual scoped resource reader")
		}
	}
	keys := rateState(true)
	var dimensions []string
	if json.Unmarshal([]byte(keys), &dimensions) != nil || len(dimensions) != 3 {
		t.Fatal("co-selected collection reads did not establish one client/IP/tenant protocol quota")
	}
	for _, catalog := range []struct{ path, document string }{
		{"/scim/v2/Schemas", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":2,"Resources":[` + referenceDiscoveryUserSchema + `,` + referenceDiscoveryGroupSchema + `],"startIndex":1,"itemsPerPage":2}`},
		{"/scim/v2/ResourceTypes", `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":2,"Resources":[` + referenceDiscoveryUserType + `,` + referenceDiscoveryGroupType + `],"startIndex":1,"itemsPerPage":2}`},
		{"/scim/v2/Schemas/urn:ietf:params:scim:schemas:core:2.0:User", referenceDiscoveryUserSchema},
		{"/scim/v2/Schemas/urn:ietf:params:scim:schemas:core:2.0:Group", referenceDiscoveryGroupSchema},
		{"/scim/v2/ResourceTypes/User", referenceDiscoveryUserType},
		{"/scim/v2/ResourceTypes/Group", referenceDiscoveryGroupType},
	} {
		beforeAdmission := rateState(false)
		assertDocument(call(http.MethodGet, catalog.path, connection.Bearer.Token(), http.StatusOK, true), catalog.document)
		if rateState(true) != keys || rateState(false) == beforeAdmission {
			t.Fatal("discovery did not consume its mounted User/Group readers' actual shared protocol quota")
		}
	}
	for _, path := range []string{"/scim/v2/Schemas/urn:ietf:params:scim:schemas:core:2.0:Unknown", "/scim/v2/ResourceTypes/Unknown"} {
		beforeAdmission := rateState(false)
		call(http.MethodGet, path, connection.Bearer.Token(), http.StatusNotFound, true)
		if rateState(true) != keys || rateState(false) == beforeAdmission {
			t.Fatal("authorized unknown catalog did not use the existing shared quota before exact not-found")
		}
	}
	beforeDenied := rateState(false)
	for _, path := range []string{"/scim/v2/Schemas", "/scim/v2/ResourceTypes/User", "/scim/v2/ResourceTypes/Unknown"} {
		for _, bearer := range []string{"", "not-an-issued-managed-bearer", source.bearer.Token()} {
			call(http.MethodGet, path, bearer, http.StatusUnauthorized, true)
		}
	}
	for _, unselected := range []struct{ method, path string }{
		{http.MethodGet, "/scim/v2/ServiceProviderConfig"}, {http.MethodPost, "/scim/v2/Bulk"},
		{http.MethodPost, "/scim/v2/.search"}, {http.MethodPost, "/scim/v2/Users/.search"},
		{http.MethodPost, "/scim/v2/Groups/.search"}, {http.MethodPost, "/v1/scim/connection-create"},
	} {
		call(unselected.method, unselected.path, connection.Bearer.Token(), http.StatusNotFound, false)
	}
	for _, path := range []string{"/scim/v2/Users", "/scim/v2/Groups"} {
		call(http.MethodPost, path, connection.Bearer.Token(), http.StatusMethodNotAllowed, false)
	}
	if rateState(false) != beforeDenied || referenceManagedGroupReadState(t, ctx, source) != before {
		t.Fatal("invalid credentials or unselected operations consumed protocol admission or changed protected native state")
	}

	assertDocument(call(http.MethodGet, "/scim/v2/ResourceTypes", other.Bearer.Token(), http.StatusOK, true), `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":2,"Resources":[`+referenceDiscoveryUserType+`,`+referenceDiscoveryGroupType+`],"startIndex":1,"itemsPerPage":2}`)
	scope := other.Connection.Scope()
	updated, err := source.pool.Raw().Exec(ctx, `UPDATE scim.connections SET expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4`, string(scope.TenantID), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID))
	if err != nil || updated.RowsAffected() != 1 {
		t.Fatal("expire exactly the fixture's second issued managed credential", err)
	}
	beforeDenied = rateState(false)
	for _, path := range []string{"/scim/v2/Schemas", "/scim/v2/ResourceTypes/Group", "/scim/v2/ResourceTypes/Unknown"} {
		call(http.MethodGet, path, other.Bearer.Token(), http.StatusUnauthorized, true)
	}
	if rateState(false) != beforeDenied || referenceManagedGroupReadState(t, ctx, source) != before {
		t.Fatal("expired managed discovery consumed quota or changed protected resources, identities, commands, audit or outbox")
	}
	assertDocument(call(http.MethodGet, "/scim/v2/ResourceTypes/User", connection.Bearer.Token(), http.StatusOK, true), referenceDiscoveryUserType)
	if referenceManagedGroupReadState(t, ctx, source) != before {
		t.Fatal("catalog reads changed persisted User/Group resources or their transactional owners")
	}
}
