//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"testing"

	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
)

func TestReferencePostgresSCIMManagedGroupsSearchHTTPS(t *testing.T) {
	t.Run("standalone-group-search", func(t *testing.T) {
		proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
			postgresBaseline: true, organization: true, scimManagedGroupsSearch: true,
		})
	})
	t.Run("with-group-get-and-list", func(t *testing.T) {
		proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
			postgresBaseline: true, organization: true, scimManagedGroupsSearch: true,
			scimManagedGroupsRead: true,
		})
	})
}

func configureReferenceSCIMManagedGroupsSearch(c *reference.StoreConfiguration) {
	n := &reference.HTTPManagedSCIMGroupsSearchConfiguration{MaximumMembers: scim.DefaultGroupMembers}
	userRoutesSelected := c.HTTPManagedSCIMUsersList != nil || c.HTTPManagedSCIMUsersGet != nil ||
		c.HTTPManagedSCIMUsersCreate != nil || c.HTTPManagedSCIMUsersDelete != nil ||
		c.HTTPManagedSCIMUsersPatch != nil || c.HTTPManagedSCIMUsersReplace != nil || c.HTTPManagedSCIMUsersSearch != nil
	switch {
	case c.HTTPManagedSCIMGroupsRead != nil:
		n.MaximumMembers = c.HTTPManagedSCIMGroupsRead.MaximumMembers
	case c.HTTPManagedSCIMGroupsCreate != nil:
		n.MaximumMembers = c.HTTPManagedSCIMGroupsCreate.MaximumMembers
	case c.HTTPManagedSCIMGroupsReplace != nil:
		n.MaximumMembers = c.HTTPManagedSCIMGroupsReplace.MaximumMembers
	case c.HTTPManagedSCIMGroupsPatch != nil:
		n.MaximumMembers = c.HTTPManagedSCIMGroupsPatch.MaximumMembers
	case c.HTTPManagedSCIMGroupsDelete != nil:
		n.MaximumMembers = c.HTTPManagedSCIMGroupsDelete.MaximumMembers
	case !userRoutesSelected:
		profile := referenceManagedSCIMNativeConfiguration(c.HTTPManagedSCIMCreate)
		n.Native = &profile
		c.HTTPManagedSCIMCreate = nil
		if c.SCIMBulk == nil {
			n.RateNamespace, n.RateKey = "reference-scim-group-search", [32]byte{0xba}
		}
	}
	c.HTTPManagedSCIMGroupsSearch = n
}

func proveReferenceSCIMManagedGroupsSearchTLS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource) {
	t.Helper()
	profile := c.HTTPManagedSCIMGroupsSearch.Native
	if c.HTTPManagedSCIMGroupsRead != nil {
		profile = c.HTTPManagedSCIMGroupsRead.Native
	}
	if profile == nil {
		t.Fatal("selected managed Group Search has no native owner")
	}
	native := referenceManagedUsersNative(t, c, source, *profile)
	connection, other := referenceManagedGroupReadConnections(t, ctx, features, cookies, csrf, source, *profile, native)
	child := seedReferenceManagedGroupReadFixture(t, ctx, source, connection.Connection.Scope(), "Unselected search child", nil)
	alpha := seedReferenceManagedGroupReadFixture(t, ctx, source, connection.Connection.Scope(), "Search Alpha", nil)
	selected := seedReferenceManagedGroupReadFixture(t, ctx, source, connection.Connection.Scope(), "Search Zulu", []any{
		map[string]any{"value": child.ID, "type": "Group"},
	})
	foreign := seedReferenceManagedGroupReadFixture(t, ctx, source, other.Connection.Scope(), "Search Foreign", nil)
	before := referenceManagedGroupReadState(t, ctx, source)
	const collection = "/scim/v2/Groups"
	const searchPath = collection + "/.search"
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
			t.Fatal("managed Group Search TLS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if response.StatusCode != status || response.TLS == nil || readErr != nil || closeErr != nil || len(wire) > 1<<20 || (response.Header.Get("Content-Type") == "application/scim+json") != protocol {
			t.Fatalf("managed Group Search TLS %s %s: status %d want %d; media %q, cleanup %v/%v", method, path, response.StatusCode, status, response.Header.Get("Content-Type"), readErr, closeErr)
		}
		if response.Header.Get("Set-Cookie") != "" || response.Header.Get("Location") != "" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("Group Search changed cache or browser session custody")
		}
		for _, secret := range []string{connection.Bearer.Token(), other.Bearer.Token(), source.bearer.Token(), cookies[0].Value} {
			if secret != "" && bytes.Contains(wire, []byte(secret)) {
				t.Fatal("Group Search disclosed credential custody")
			}
		}
		if path == searchPath && response.Header.Get("ETag") != "" {
			t.Fatal("Group Search returned a single-resource ETag")
		}
		if status >= http.StatusBadRequest {
			if response.Header.Get("ETag") != "" {
				t.Fatal("Group Search denial disclosed a native version")
			}
			for _, resource := range []scim.Resource{child, alpha, selected, foreign} {
				if bytes.Contains(wire, []byte(resource.ID)) || bytes.Contains(wire, []byte(resource.Attributes["displayName"].(string))) {
					t.Fatal("Group Search denial disclosed a native resource")
				}
			}
			if protocol {
				var denial struct {
					Schemas []string `json:"schemas"`
					Status  string   `json:"status"`
				}
				if json.Unmarshal(wire, &denial) != nil || len(denial.Schemas) != 1 || denial.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:Error" || denial.Status != strconv.Itoa(status) {
					t.Fatal("Group Search denial changed exact SCIM schema/status envelope")
				}
			}
		}
		return wire, response.Header.Clone()
	}
	const searchPrefix = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"displayName sw \"Search\""`
	for _, selection := range []struct {
		suffix       string
		start, count int
		projectName  bool
		excludeName  bool
	}{
		{`,"sortBy":"displayName","sortOrder":"descending","startIndex":2,"count":1,"attributes":["displayName"]}`, 2, 1, true, false},
		{`,"count":0}`, 1, 0, false, false},
		{`,"sortBy":"displayName","excludedAttributes":["displayName"]}`, 1, 2, false, true},
		{`,"sortBy":"displayName"}`, 1, 2, false, false},
	} {
		body := []byte(searchPrefix + selection.suffix)
		calls := 0
		expected, err := native.ExecuteManagedAdmittedGroupSearch(ctx, otpTenant, scim.Request{
			Operation: scim.GroupSearch, Credential: connection.Bearer, ContentType: "application/scim+json", Body: body,
		}, c.HTTPManagedSCIMGroupsSearch.MaximumMembers, func(admissionCtx context.Context, client scim.ProtocolClient) *scim.Error {
			calls++
			if admissionCtx.Err() != nil || client.ID != profile.Provisioning.ActorID || client.TenantID != otpTenant {
				t.Fatal("Group Search admission changed its configured client or tenant")
			}
			return nil
		})
		if err != nil || expected.Status != http.StatusOK || calls != 1 {
			t.Fatal("read exact native scoped Group Search oracle", err)
		}
		wire, _ := call(http.MethodPost, searchPath, connection.Bearer.Token(), body, http.StatusOK, true)
		var page struct {
			Schemas      []string         `json:"schemas"`
			TotalResults int              `json:"totalResults"`
			StartIndex   int              `json:"startIndex"`
			ItemsPerPage int              `json:"itemsPerPage"`
			Resources    []map[string]any `json:"Resources"`
		}
		if !bytes.Equal(wire, expected.Body) || bytes.Contains(wire, []byte(foreign.ID)) || json.Unmarshal(wire, &page) != nil || len(page.Schemas) != 1 || page.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:ListResponse" || page.TotalResults != 2 || page.StartIndex != selection.start || page.ItemsPerPage != selection.count || len(page.Resources) != selection.count {
			t.Fatal("Group Search lost its exact native scoped filter, sort, page or projection")
		}
		if selection.projectName && (page.Resources[0]["id"] != alpha.ID || page.Resources[0]["displayName"] != "Search Alpha" || page.Resources[0]["members"] != nil) {
			t.Fatal("Group Search ignored selected sort, pagination or attributes")
		}
		if selection.excludeName {
			for _, resource := range page.Resources {
				if resource["displayName"] != nil {
					t.Fatal("Group Search ignored excludedAttributes")
				}
			}
		}
		if selection.count == 2 {
			members, ok := page.Resources[1]["members"].([]any)
			if page.Resources[1]["id"] != selected.ID || !ok || len(members) != 1 {
				t.Fatal("Group Search lost its sorted native member representation")
			}
			member, ok := members[0].(map[string]any)
			if !ok || member["value"] != child.ID || member["type"] != "Group" {
				t.Fatal("Group Search changed a scoped native Group member")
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
			t.Fatal("read actual shared Group protocol admission state", err)
		}
		return state
	}
	if rateState(false) == "[]" {
		t.Fatal("successful Group Search never consumed actual protocol admission")
	}
	if c.HTTPManagedSCIMGroupsRead != nil {
		keys := rateState(true)
		for _, read := range []struct {
			operation scim.Operation
			id, path  string
		}{
			{scim.GroupGet, selected.ID, collection + "/" + selected.ID},
			{scim.GroupList, "", collection},
		} {
			expected, err := native.ExecuteManagedAdmittedGroupRead(ctx, otpTenant, scim.Request{
				Operation: read.operation, Credential: connection.Bearer, ResourceID: read.id,
			}, c.HTTPManagedSCIMGroupsRead.MaximumMembers, func(context.Context, scim.ProtocolClient) *scim.Error { return nil })
			wire, _ := call(http.MethodGet, read.path, connection.Bearer.Token(), nil, http.StatusOK, true)
			if err != nil || expected.Status != http.StatusOK || !bytes.Equal(wire, expected.Body) || rateState(true) != keys {
				t.Fatal("Group Get/List did not reuse Search native scope, ceiling and quota owner", err)
			}
		}
	}
	body := []byte(searchPrefix + `,"count":0}`)
	beforeDenied := rateState(false)
	call(http.MethodPost, searchPath, "", body, http.StatusBadRequest, true, func(r *http.Request) { r.AddCookie(cookies[0]) })
	call(http.MethodPost, searchPath, "not-an-issued-managed-bearer", body, http.StatusUnauthorized, true)
	call(http.MethodPost, searchPath, source.bearer.Token(), body, http.StatusUnauthorized, true)
	call(http.MethodPost, searchPath, connection.Bearer.Token(), body, http.StatusForbidden, true, func(r *http.Request) { r.Host = "localhost" })
	call(http.MethodPost, searchPath, connection.Bearer.Token(), body, http.StatusUnsupportedMediaType, true, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") })
	for _, malformed := range []string{
		`{`, `{"schemas":[]}`, searchPrefix + `,"count":1,"COUNT":2}`,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"displayName eq"}`,
		searchPrefix + `,"attributes":["userName"]}`,
	} {
		call(http.MethodPost, searchPath, connection.Bearer.Token(), []byte(malformed), http.StatusBadRequest, true)
	}
	for _, absent := range []string{"/scim/v2/.search", "/scim/v2/Users/.search"} {
		call(http.MethodPost, absent, connection.Bearer.Token(), body, http.StatusNotFound, false)
	}
	if rateState(false) != beforeDenied {
		t.Fatal("invalid, unauthorized or unselected Group Search consumed protocol admission")
	}
	foreignBody, err := json.Marshal(map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:SearchRequest"}, "filter": `id eq "` + selected.ID + `"`,
	})
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := call(http.MethodPost, searchPath, other.Bearer.Token(), foreignBody, http.StatusOK, true)
	var isolated struct {
		TotalResults, ItemsPerPage int
		Resources                  []json.RawMessage
	}
	if json.Unmarshal(wire, &isolated) != nil || isolated.TotalResults != 0 || isolated.ItemsPerPage != 0 || len(isolated.Resources) != 0 || bytes.Contains(wire, []byte(selected.ID)) {
		t.Fatal("another genuine managed connection searched this connection's Groups")
	}
	if c.HTTPManagedSCIMGroupsRead == nil {
		call(http.MethodGet, collection+"?"+url.Values{"count": {"0"}}.Encode(), connection.Bearer.Token(), nil, http.StatusNotFound, false)
	}
	if referenceManagedGroupReadState(t, ctx, source) != before {
		t.Fatal("Group Search or denials changed native Groups, Users, commands, request custody, audit or outbox")
	}
}
