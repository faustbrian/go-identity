//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"

	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
)

func TestReferencePostgresSCIMManagedRootSearchHTTPS(t *testing.T) {
	t.Run("standalone-mixed-search", func(t *testing.T) {
		proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
			postgresBaseline: true, organization: true, scimManagedRootSearch: true,
		})
	})
	t.Run("with-user-and-group-get-and-list", func(t *testing.T) {
		proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
			postgresBaseline: true, organization: true, scimManagedRootSearch: true,
			scimManagedUsersGet: true, scimManagedUsersList: true, scimManagedGroupsRead: true,
		})
	})
}

func configureReferenceSCIMManagedRootSearch(c *reference.StoreConfiguration) {
	n := &reference.HTTPManagedSCIMRootSearchConfiguration{MaximumMembers: 1}
	if c.HTTPManagedSCIMGroupsRead != nil {
		c.HTTPManagedSCIMGroupsRead.MaximumMembers = n.MaximumMembers
	}
	if c.HTTPManagedSCIMUsersList == nil && c.HTTPManagedSCIMUsersGet == nil && c.HTTPManagedSCIMGroupsRead == nil {
		profile := referenceManagedSCIMNativeConfiguration(c.HTTPManagedSCIMCreate)
		n.Native = &profile
		c.HTTPManagedSCIMCreate = nil
		n.RateNamespace, n.RateKey = "reference-scim-root-search", [32]byte{0xbb}
	}
	c.HTTPManagedSCIMRootSearch = n
}

func proveReferenceSCIMManagedRootSearchTLS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource) {
	t.Helper()
	profile := c.HTTPManagedSCIMRootSearch.Native
	if profile == nil && c.HTTPManagedSCIMUsersList != nil {
		profile = c.HTTPManagedSCIMUsersList.Native
	}
	if profile == nil && c.HTTPManagedSCIMUsersGet != nil {
		profile = c.HTTPManagedSCIMUsersGet.Native
	}
	if profile == nil && c.HTTPManagedSCIMGroupsRead != nil {
		profile = c.HTTPManagedSCIMGroupsRead.Native
	}
	if profile == nil || c.HTTPManagedSCIMRootSearch.MaximumMembers != 1 {
		t.Fatal("mixed Search requires its selected native owner and explicit one-member ceiling")
	}
	native := referenceManagedUsersNative(t, c, source, *profile)
	connection, other := referenceManagedGroupReadConnections(t, ctx, features, cookies, csrf, source, *profile, native)
	createUser := func(foreign bool, name, display string) scim.Resource {
		t.Helper()
		credential := connection.Bearer
		if foreign {
			credential = other.Bearer
		}
		body, err := json.Marshal(map[string]any{
			"schemas":  []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
			"userName": name, "displayName": display, "externalId": "root-search-not-projected",
		})
		if err != nil {
			t.Fatal(err)
		}
		created, err := native.ExecuteManagedProvisioning(ctx, otpTenant, scim.Request{
			Operation: scim.UserCreate, Credential: credential, ContentType: "application/scim+json", Body: body,
		})
		var resource scim.Resource
		if err != nil || created.Status != http.StatusCreated || json.Unmarshal(created.Body, &resource) != nil || resource.ID == "" {
			t.Fatal("seed actual managed User for mixed Search", err)
		}
		return resource
	}
	alpha := createUser(false, "reference-root-alpha", "Root Alpha")
	charlie := createUser(false, "reference-root-charlie", "Root Charlie")
	foreignUser := createUser(true, "reference-root-foreign", "Root Before")
	bravo := seedReferenceManagedGroupReadFixture(t, ctx, source, connection.Connection.Scope(), "Root Bravo", []any{
		map[string]any{"value": alpha.ID, "type": "User"},
	})
	delta := seedReferenceManagedGroupReadFixture(t, ctx, source, connection.Connection.Scope(), "Root Delta", nil)
	foreignGroup := seedReferenceManagedGroupReadFixture(t, ctx, source, other.Connection.Scope(), "Root Between", nil)
	before := referenceManagedGroupReadState(t, ctx, source)
	resources := []scim.Resource{alpha, bravo, charlie, delta, foreignUser, foreignGroup}
	const searchPath = "/scim/v2/.search"
	call := func(method, path, bearer string, body []byte, status int, protocol bool, changes ...func(*http.Request)) ([]byte, http.Header) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != nil {
			request.Header.Set("Content-Type", "application/scim+json")
		}
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		for _, change := range changes {
			change(request)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("managed mixed Search TLS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if response.StatusCode != status || response.TLS == nil || readErr != nil || closeErr != nil || len(wire) > 1<<20 || (response.Header.Get("Content-Type") == "application/scim+json") != protocol {
			t.Fatalf("managed mixed Search TLS %s %s: status %d want %d; media %q, cleanup %v/%v", method, path, response.StatusCode, status, response.Header.Get("Content-Type"), readErr, closeErr)
		}
		if response.Header.Get("Set-Cookie") != "" || response.Header.Get("Location") != "" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("mixed Search changed read-only cache or browser session custody")
		}
		if path == searchPath && response.Header.Get("ETag") != "" {
			t.Fatal("mixed Search returned a single-resource ETag")
		}
		for _, secret := range []string{connection.Bearer.Token(), other.Bearer.Token(), source.bearer.Token(), cookies[0].Value} {
			if secret != "" && bytes.Contains(wire, []byte(secret)) {
				t.Fatal("mixed Search disclosed credential custody")
			}
		}
		if status >= http.StatusBadRequest {
			if response.Header.Get("ETag") != "" {
				t.Fatal("mixed Search denial disclosed a resource version")
			}
			for _, resource := range resources {
				if bytes.Contains(wire, []byte(resource.ID)) {
					t.Fatal("mixed Search denial disclosed a native resource")
				}
			}
			for _, name := range []string{"Root Alpha", "Root Bravo", "Root Charlie", "Root Delta", "Root Before", "Root Between", "Outside selected filter", "reference-root-alpha", "reference-root-charlie", "reference-root-foreign"} {
				if bytes.Contains(wire, []byte(name)) {
					t.Fatal("mixed Search denial disclosed a native resource attribute")
				}
			}
			if protocol {
				var denial struct {
					Schemas   []string        `json:"schemas"`
					Status    string          `json:"status"`
					Resources json.RawMessage `json:"Resources"`
				}
				if json.Unmarshal(wire, &denial) != nil || len(denial.Schemas) != 1 || denial.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:Error" || denial.Status != strconv.Itoa(status) || denial.Resources != nil {
					t.Fatal("mixed Search denial returned a partial page or changed exact SCIM error schema/status")
				}
			}
		}
		return wire, response.Header.Clone()
	}
	type rootPage struct {
		Schemas      []string         `json:"schemas"`
		TotalResults int              `json:"totalResults"`
		StartIndex   int              `json:"startIndex"`
		ItemsPerPage int              `json:"itemsPerPage"`
		Resources    []map[string]any `json:"Resources"`
	}
	const searchPrefix = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"displayName sw \"Root\""`
	for _, selection := range []struct {
		fields string
		start  int
		ids    []string
		names  []string
		types  []string
	}{
		{`,"sortBy":"displayName","startIndex":2,"count":2,"attributes":["displayName","meta.resourceType"]}`, 2,
			[]string{bravo.ID, charlie.ID}, []string{"Root Bravo", "Root Charlie"}, []string{"Group", "User"}},
		{`,"sortBy":"displayName","count":10}`, 1,
			[]string{alpha.ID, bravo.ID, charlie.ID, delta.ID}, []string{"Root Alpha", "Root Bravo", "Root Charlie", "Root Delta"}, []string{"User", "Group", "User", "Group"}},
		{`,"count":0}`, 1, nil, nil, nil},
	} {
		body := []byte(searchPrefix + selection.fields)
		admissions := 0
		expected, err := native.ExecuteManagedAdmittedRootSearch(ctx, otpTenant, scim.Request{
			Operation: scim.Search, Credential: connection.Bearer, ContentType: "application/scim+json", Body: body,
		}, c.HTTPManagedSCIMRootSearch.MaximumMembers, func(admissionCtx context.Context, principal scim.ProtocolClient) *scim.Error {
			admissions++
			if admissionCtx.Err() != nil || principal.ID != profile.Provisioning.ActorID || principal.TenantID != otpTenant {
				t.Fatal("mixed Search admission changed its managed client or tenant")
			}
			return nil
		})
		if err != nil || expected.Status != http.StatusOK || admissions != 1 {
			t.Fatal("read exact admitted native mixed Search oracle", err)
		}
		wire, _ := call(http.MethodPost, searchPath, connection.Bearer.Token(), body, http.StatusOK, true)
		var page rootPage
		if !bytes.Equal(wire, expected.Body) || json.Unmarshal(wire, &page) != nil || len(page.Schemas) != 1 || page.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:ListResponse" || page.TotalResults != 4 || page.StartIndex != selection.start || page.ItemsPerPage != len(selection.ids) || len(page.Resources) != len(selection.ids) {
			t.Fatal("mixed Search lost exact native mixed scope, counts, pagination or projection")
		}
		if bytes.Contains(wire, []byte(foreignUser.ID)) || bytes.Contains(wire, []byte(foreignGroup.ID)) {
			t.Fatal("mixed Search included another managed connection")
		}
		for i, resource := range page.Resources {
			meta, ok := resource["meta"].(map[string]any)
			if resource["id"] != selection.ids[i] || resource["displayName"] != selection.names[i] || !ok || meta["resourceType"] != selection.types[i] {
				t.Fatal("mixed Search did not return the literal interleaved User/Group order and types")
			}
			if selection.start == 2 && (resource["externalId"] != nil || resource["members"] != nil || resource["userName"] != nil) {
				t.Fatal("mixed Search ignored the selected projection for one resource type")
			}
		}
		if len(selection.ids) == 4 {
			members, ok := page.Resources[1]["members"].([]any)
			if !ok || len(members) != 1 {
				t.Fatal("mixed Search lost the Group at the selected member ceiling")
			}
			member, ok := members[0].(map[string]any)
			if !ok || member["value"] != alpha.ID || member["type"] != "User" {
				t.Fatal("mixed Search changed the actual scoped User membership")
			}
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
			t.Fatal("read actual mixed Search protocol admission state", err)
		}
		return state
	}
	keys := rateState(true)
	var dimensions []string
	if json.Unmarshal([]byte(keys), &dimensions) != nil || len(dimensions) != 3 {
		t.Fatal("mixed Search did not use exactly one client/IP/tenant protocol quota")
	}
	for _, read := range []struct {
		selected bool
		path     string
		id       string
	}{
		{c.HTTPManagedSCIMUsersGet != nil, "/scim/v2/Users/" + alpha.ID, alpha.ID},
		{c.HTTPManagedSCIMUsersList != nil, "/scim/v2/Users", alpha.ID},
		{c.HTTPManagedSCIMGroupsRead != nil, "/scim/v2/Groups/" + bravo.ID, bravo.ID},
		{c.HTTPManagedSCIMGroupsRead != nil, "/scim/v2/Groups", bravo.ID},
	} {
		if read.selected {
			wire, _ := call(http.MethodGet, read.path, connection.Bearer.Token(), nil, http.StatusOK, true)
			if !bytes.Contains(wire, []byte(read.id)) || rateState(true) != keys {
				t.Fatal("co-selected User/Group reads lost the mixed Search managed scope or shared quota owner")
			}
		} else {
			call(http.MethodGet, read.path, connection.Bearer.Token(), nil, http.StatusNotFound, false)
		}
	}
	body := []byte(searchPrefix + `,"count":0}`)
	beforeDenied := rateState(false)
	call(http.MethodPost, searchPath, "not-an-issued-managed-bearer", body, http.StatusUnauthorized, true)
	call(http.MethodPost, searchPath, source.bearer.Token(), body, http.StatusUnauthorized, true)
	call(http.MethodPost, searchPath, connection.Bearer.Token(), body, http.StatusForbidden, true, func(r *http.Request) { r.Host = "localhost" })
	for _, malformed := range []string{
		`{`, `{"schemas":[]}`, searchPrefix + `,"count":1,"COUNT":2}`,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"password pr"}`,
	} {
		call(http.MethodPost, searchPath, connection.Bearer.Token(), []byte(malformed), http.StatusBadRequest, true)
	}
	call(http.MethodGet, searchPath, connection.Bearer.Token(), nil, http.StatusMethodNotAllowed, false)
	for _, absent := range []string{"/scim/v2/Users/.search", "/scim/v2/Groups/.search", "/v1/scim/connection-create"} {
		call(http.MethodPost, absent, connection.Bearer.Token(), body, http.StatusNotFound, false)
	}
	for _, collection := range []struct {
		path, id string
		selected bool
	}{
		{"/scim/v2/Users", alpha.ID, c.HTTPManagedSCIMUsersList != nil},
		{"/scim/v2/Groups", bravo.ID, c.HTTPManagedSCIMGroupsRead != nil},
	} {
		status := http.StatusNotFound
		if collection.selected {
			status = http.StatusMethodNotAllowed
		}
		for _, write := range []struct{ method, path string }{
			{http.MethodPost, collection.path},
			{http.MethodPut, collection.path + "/" + collection.id},
			{http.MethodPatch, collection.path + "/" + collection.id},
			{http.MethodDelete, collection.path + "/" + collection.id},
		} {
			call(write.method, write.path, connection.Bearer.Token(), body, status, false)
		}
	}
	if rateState(false) != beforeDenied {
		t.Fatal("invalid or forbidden mixed Search input consumed protocol admission")
	}
	foreignBody, err := json.Marshal(map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"},
		"filter":  `id eq "` + alpha.ID + `" or id eq "` + bravo.ID + `"`,
	})
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := call(http.MethodPost, searchPath, other.Bearer.Token(), foreignBody, http.StatusOK, true)
	var isolated rootPage
	if json.Unmarshal(wire, &isolated) != nil || isolated.TotalResults != 0 || isolated.ItemsPerPage != 0 || len(isolated.Resources) != 0 || bytes.Contains(wire, []byte(alpha.ID)) || bytes.Contains(wire, []byte(bravo.ID)) {
		t.Fatal("another genuine managed connection searched this connection's Users or Groups")
	}
	if referenceManagedGroupReadState(t, ctx, source) != before {
		t.Fatal("mixed Search or denials changed native resources, identities, commands, request custody, audit or outbox")
	}

	oversized := seedReferenceManagedGroupReadFixture(t, ctx, source, connection.Connection.Scope(), "Outside selected filter", []any{
		map[string]any{"value": alpha.ID, "type": "User"},
		map[string]any{"value": charlie.ID, "type": "User"},
	})
	resources = append(resources, oversized)
	before = referenceManagedGroupReadState(t, ctx, source)
	for _, count := range []string{"0", "1"} {
		call(http.MethodPost, searchPath, connection.Bearer.Token(), []byte(searchPrefix+`,"count":`+count+`}`), http.StatusServiceUnavailable, true)
	}
	if referenceManagedGroupReadState(t, ctx, source) != before {
		t.Fatal("over-ceiling Group rejection mutated native state or returned a partial User page")
	}
}
