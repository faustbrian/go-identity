package scimhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	jsonschema "github.com/faustbrian/go-json-schema/v2"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
)

const managedRootSearchPath = "/scim/v2/.search"
const managedRootSearchInput = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"id pr","sortBy":"id","sortOrder":"descending","startIndex":1,"count":10,"attributes":["userName","displayName","members","meta","urn:example:directory:2.0:Resource:note"]}`
const managedRootSearchUserBody = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:example:directory:2.0:Resource"],"id":"source-user","userName":"projected-person","urn:example:directory:2.0:Resource":{"note":"selected User extension"},"meta":{"resourceType":"User","version":"\"opaque-version:7\""}}`
const managedRootSearchGroupBody = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group","urn:example:directory:2.0:Resource"],"id":"source-group","displayName":"Directory team","members":[{"value":"source-user","type":"User"}],"urn:example:directory:2.0:Resource":{"note":"selected Group extension"},"meta":{"resourceType":"Group","version":"\"opaque-group:7\""}}`
const managedRootSearchBody = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":2,"Resources":[` + managedRootSearchUserBody + `,` + managedRootSearchGroupBody + `],"startIndex":1,"itemsPerPage":2}`

// Only the native execution boundary is doubled. The same real transport,
// atomic rate owner and public wire schemas used by User/Group Search run here;
// native owner acceptance retains the two-policy, single-snapshot SQL proof.
type managedRootSearchExecutor struct{ *managedGroupsExecutor }

func (e *managedRootSearchExecutor) ExecuteManagedAdmittedRootSearch(ctx context.Context, tenant identity.TenantID, request scim.Request, maximum int, admit scim.ProtocolAdmission) (scim.Response, error) {
	request.Body = bytes.Clone(request.Body)
	return e.ExecuteManagedAdmittedGroupRead(ctx, tenant, request, maximum, admit)
}

var _ scimhttp.ManagedRootSearchExecutor = (*scimpostgres.ManagedConnectionService)(nil)

type managedRootSearchFixture struct {
	config   scimhttp.ManagedRootSearchConfig
	executor *managedRootSearchExecutor
	base     protocolFixture
}

func newManagedRootSearchFixture() managedRootSearchFixture {
	groups := newManagedGroupsFixture(false)
	executor := &managedRootSearchExecutor{groups.executor}
	executor.response.Body = []byte(managedRootSearchBody)
	return managedRootSearchFixture{base: groups.base, executor: executor, config: scimhttp.ManagedRootSearchConfig{
		Network: groups.config.Network, Executor: executor, Rate: groups.config.Rate,
		Limits: groups.config.Limits, MaximumDuration: time.Second, MaximumMembers: scim.DefaultGroupMembers,
	}}
}

func (f managedRootSearchFixture) router(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	feature, err := scimhttp.NewManagedRootSearchFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return protocolRouter(t, f.config.Network, operations)
}

func (f managedRootSearchFixture) request(body string) *http.Request {
	return protocolRequest(http.MethodPost, managedRootSearchPath, body)
}

func TestManagedRootSearchTLSRetainsMixedProjectionAndOneNativeScopedAdmission(t *testing.T) {
	f := newManagedRootSearchFixture()
	f.config.MaximumMembers = 7
	f.executor.client.ID = "native-mixed-client"
	handler, document := f.router(t)
	if f.executor.calls != 0 || f.base.backend.calls != 0 {
		t.Fatal("mixed Search construction performed native or quota IO")
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	client := server.Client()
	defer client.CloseIdleConnections()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+managedRootSearchPath, strings.NewReader(managedRootSearchInput))
	if err != nil {
		t.Fatal(err)
	}
	r.Host = "directory.example"
	r.Header.Set("Authorization", "Bearer "+syntheticBearer)
	r.Header.Set("Content-Type", "application/scim+json; charset=utf-8")
	response, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	closeErr := response.Body.Close()
	if response.StatusCode != 200 || readErr != nil || closeErr != nil || string(body) != managedRootSearchBody {
		t.Fatalf("native mixed projection did not survive real TLS unchanged: %d", response.StatusCode)
	}
	if response.Header.Get("Content-Type") != "application/scim+json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Set-Cookie") != "" || response.Header.Get("ETag") != "" || response.Header.Get("Location") != "" {
		t.Fatal("mixed Search changed media or emitted unrelated authority headers")
	}
	got := f.executor.request
	if got.Operation != scim.Search || got.Credential.Token() != syntheticBearer || got.ResourceID != "" || got.IdempotencyKey != "" || got.IfMatch != "" || got.Query != (scim.Query{}) || got.ContentType != "application/scim+json; charset=utf-8" || got.ContentEncoding != "" || string(got.Body) != managedRootSearchInput || f.executor.tenant != f.executor.client.TenantID || f.executor.maximum != 7 {
		t.Fatal("mixed Search changed raw native selectors, explicit member ceiling or trusted tenant")
	}
	if f.executor.calls != 1 || f.base.backend.calls != 1 || len(f.base.backend.last.Requests) != 3 {
		t.Fatal("mixed Search did not use one shared atomic protocol admission")
	}
	for i, limit := range []uint64{120, 240, 600} {
		bucket := f.base.backend.last.Requests[i]
		if bucket.Policy.Limit() != limit || bucket.Policy.Period() != time.Minute || bucket.Cost != 1 {
			t.Fatalf("mixed Search changed shared protocol bucket %d", i)
		}
	}
	operations := document.Operations()
	if len(operations) != 1 || operations[0].Record.OperationID != "identity.scim.search" || operations[0].Record.RatePolicy != "rate.protocol" || operations[0].Route.Method != http.MethodPost || operations[0].Route.Path != managedRootSearchPath {
		t.Fatal("mixed Search OpenAPI differs from the selected canonical operation")
	}
	validateManagedRootSearchWire(t, document, "", "application/scim+json", []byte(managedRootSearchInput), true)
	validateManagedRootSearchWire(t, document, "200", response.Header.Get("Content-Type"), body, true)
	if strings.Contains(string(document.JSON()), syntheticBearer) || strings.Contains(string(body), syntheticBearer) {
		t.Fatal("mixed Search exposed bearer custody")
	}
}

func TestManagedRootSearchWireDistinguishesCoreResourcesAndKeepsGroupMemberCeiling(t *testing.T) {
	f := newManagedRootSearchFixture()
	f.config.MaximumMembers = 0
	f.executor.response.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":2,"Resources":[],"startIndex":1,"itemsPerPage":0}`)
	handler, document := f.router(t)
	body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"count":0,"startIndex":-2,"excludedAttributes":["members"]}`
	w := managedServe(handler, f.request(body))
	if w.Code != 200 || f.executor.maximum != 0 || string(f.executor.request.Body) != body || w.Body.String() != string(f.executor.response.Body) || f.base.backend.calls != 1 {
		t.Fatal("mixed Search defaulted zero member ceiling or remapped native count-zero output")
	}
	validateManagedRootSearchWire(t, document, "", "application/scim+json", []byte(body), true)
	validateManagedRootSearchWire(t, document, "200", w.Header().Get("Content-Type"), w.Body.Bytes(), true)
	for _, tc := range []struct {
		name     string
		resource string
		valid    bool
	}{
		{"User with extension", managedRootSearchUserBody, true},
		{"empty Group with extension", strings.Replace(managedRootSearchGroupBody, `[{"value":"source-user","type":"User"}]`, `[]`, 1), true},
		{"Group exceeds explicit zero", managedRootSearchGroupBody, false},
		{"unknown core", strings.Replace(managedRootSearchUserBody, ":2.0:User", ":2.0:Device", 1), false},
		{"core substring is not core", strings.Replace(managedRootSearchUserBody, ":2.0:User", ":2.0:User:extension", 1), false},
		{"both core schemas", strings.Replace(managedRootSearchUserBody, `"urn:example:directory:2.0:Resource"]`, `"urn:ietf:params:scim:schemas:core:2.0:Group"]`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":1,"Resources":[` + tc.resource + `],"startIndex":1,"itemsPerPage":1}`
			validateManagedRootSearchWire(t, document, "200", "application/scim+json", []byte(page), tc.valid)
		})
	}
}

func TestManagedRootSearchNativePreAdmissionDenialsAndQuotaFailureNeverDiscloseEitherResource(t *testing.T) {
	for _, mode := range []string{"malformed", "duplicate", "wrong-schema", "auth", "User-policy", "Group-policy", "combined-budget", "foreign-tenant", "limited", "unavailable", "skip", "double", "ignore"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedRootSearchFixture()
			body, want, charges := managedRootSearchInput, 403, 0
			switch mode {
			case "malformed", "duplicate", "wrong-schema":
				body = `{"filter":`
				if mode == "duplicate" {
					body = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"id pr","Filter":"members pr"}`
				} else if mode == "wrong-schema" {
					body = managedRootSearchBody
				}
				f.executor.err, want = scim.NewError(400, "invalidValue"), 400
			case "auth":
				f.executor.err, want = scim.NewError(401, ""), 401
			case "User-policy", "Group-policy":
				f.executor.err = scim.NewError(403, "")
			case "combined-budget":
				f.executor.err, want = scim.NewError(400, "tooMany"), 400
			case "foreign-tenant":
				f.executor.client.TenantID = "other-tenant"
			case "limited":
				f.base.backend.limited, want, charges = true, 429, 1
			case "unavailable":
				f.base.backend.unavailable, want, charges = true, 503, 1
			case "skip":
				f.executor.mode, want = mode, 503
			case "double":
				f.executor.mode, want, charges = mode, 503, 1
			case "ignore":
				f.executor.mode, f.base.backend.limited, want, charges = mode, true, 503, 1
			}
			handler, document := f.router(t)
			w := managedServe(handler, f.request(body))
			assertProtocolError(t, w, want)
			if f.executor.calls != 1 || f.executor.request.Operation != scim.Search || string(f.executor.request.Body) != body || f.base.backend.calls != charges || strings.Contains(w.Body.String(), "source-user") || strings.Contains(w.Body.String(), "source-group") || w.Header().Get("ETag") != "" || w.Header().Get("Location") != "" {
				t.Fatal("mixed Search denial charged before admission or disclosed a partial resource scope")
			}
			if mode == "limited" && w.Header().Get("Retry-After") != "3" {
				t.Fatal("mixed Search lost shared Retry-After")
			}
			validateManagedRootSearchWire(t, document, strconv.Itoa(w.Code), w.Header().Get("Content-Type"), w.Body.Bytes(), true)
		})
	}
}

func TestManagedRootSearchFramingDenialsDoNotReachNativeOrQuota(t *testing.T) {
	for _, mode := range []string{"query", "empty-query", "cookie", "key", "encoding", "media", "cleartext", "late-trailer", "overflow"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedRootSearchFixture()
			handler, document := f.router(t)
			r, want := f.request(managedRootSearchInput), 400
			switch mode {
			case "query":
				r.URL.RawQuery = "tenantID=override&count=0"
				r.RequestURI = r.URL.RequestURI()
			case "empty-query":
				r.URL.ForceQuery = true
				r.RequestURI = r.URL.RequestURI()
			case "cookie":
				r.AddCookie(&http.Cookie{Name: "session", Value: syntheticBearer})
			case "key":
				r.Header.Set("Idempotency-Key", "forbidden")
			case "encoding":
				r.Header.Set("Content-Encoding", "gzip")
				want = 415
			case "media":
				r.Header.Set("Content-Type", "application/json")
				want = 415
			case "cleartext":
				r.TLS, r.URL.Scheme, want = nil, "http", 403
			case "late-trailer":
				r.ContentLength = -1
				r.TransferEncoding = []string{"chunked"}
				r.Body = io.NopCloser(managedSearchEOFTrailerReader{Reader: strings.NewReader(managedRootSearchInput), request: r})
			case "overflow":
				r = f.request(strings.Repeat("x", int(f.config.Network.Limits.MaximumBodyBytes)+1))
				r.ContentLength, want = -1, 413
			}
			w := managedServe(handler, r)
			if w.Code != want || f.executor.calls != 0 || f.base.backend.calls != 0 {
				t.Fatalf("mixed Search %s reached native authority or quota: %d want %d", mode, w.Code, want)
			}
			validateManagedRootSearchWire(t, document, strconv.Itoa(w.Code), w.Header().Get("Content-Type"), w.Body.Bytes(), true)
		})
	}
}

func TestManagedRootSearchIsOptInAndCoexistsWithIndependentUserAndGroupSearch(t *testing.T) {
	f := newManagedRootSearchFixture()
	handler, document := f.router(t)
	for _, path := range []string{managedRootSearchPath + "/", "/scim/v2/%2esearch", "/scim/v2/.Search", "/scim/v2", managedUsersSearchPath, managedGroupsSearchPath} {
		if w := managedServe(handler, protocolRequest(http.MethodPost, path, managedRootSearchInput)); w.Code != 404 || f.executor.calls != 0 || f.base.backend.calls != 0 {
			t.Fatalf("mixed Search selected an alias or sibling: %s %d", path, w.Code)
		}
	}
	if w := managedServe(handler, protocolRequest(http.MethodGet, managedRootSearchPath, "")); w.Code != 405 || f.executor.calls != 0 || f.base.backend.calls != 0 {
		t.Fatal("mixed Search selected GET")
	}
	var selected struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(document.JSON(), &selected); err != nil || len(selected.Paths) != 1 || len(selected.Paths[managedRootSearchPath]) == 0 {
		t.Fatal("standalone mixed Search documented unselected operations")
	}
	root, err := scimhttp.NewManagedRootSearchFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	users, groups := newManagedUsersSearchFixture(), newManagedGroupsSearchFixture()
	users.config.Rate, groups.config.Rate = f.config.Rate, f.config.Rate
	userFeature, err := scimhttp.NewManagedUsersSearchFeature(users.config)
	if err != nil {
		t.Fatal(err)
	}
	groupFeature, err := scimhttp.NewManagedGroupsSearchFeature(groups.config)
	if err != nil {
		t.Fatal(err)
	}
	operations := append(root.Operations(), userFeature.Operations()...)
	operations = append(operations, groupFeature.Operations()...)
	combined, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: operations})
	if err != nil {
		t.Fatal(err)
	}
	descriptors, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{combined}})
	if err != nil {
		t.Fatal(err)
	}
	handler, document = protocolRouter(t, f.config.Network, descriptors)
	if w := managedServe(handler, f.request(managedRootSearchInput)); w.Code != 200 || f.executor.calls != 1 || users.executor.calls != 0 || groups.executor.calls != 0 {
		t.Fatal("mixed Search dispatched a sibling native owner")
	}
	rootBuckets := f.base.backend.last.Requests
	for _, sibling := range []struct {
		request *http.Request
		body    string
	}{
		{users.request(managedUsersSearchInput), managedUsersListBody},
		{groups.request(managedGroupsSearchInput), managedGroupsBody},
	} {
		w := managedServe(handler, sibling.request)
		if w.Code != 200 || w.Body.String() != sibling.body || f.executor.calls != 1 || len(f.base.backend.last.Requests) != 3 {
			t.Fatal("mixed Search composition changed a sibling's native representation")
		}
		for i, bucket := range f.base.backend.last.Requests {
			if bucket.Key.String() != rootBuckets[i].Key.String() || bucket.Policy.ID() != rootBuckets[i].Policy.ID() {
				t.Fatal("mixed and single-resource Search did not share the same native-scoped quota")
			}
		}
	}
	if len(document.Operations()) != 3 || f.base.backend.calls != 3 || users.executor.calls != 1 || groups.executor.calls != 1 {
		t.Fatal("independent Search selection lost dispatch, metadata or atomic admission")
	}
	for _, tc := range []struct {
		client  scim.ProtocolClient
		host    string
		changed [3]bool
	}{
		{scim.ProtocolClient{ID: "different-native-client", TenantID: "synthetic-tenant"}, "directory.example", [3]bool{true, false, false}},
		{scim.ProtocolClient{ID: "synthetic-client", TenantID: "other-tenant"}, "other.example", [3]bool{true, false, true}},
	} {
		f.executor.client = tc.client
		r := f.request(managedRootSearchInput)
		r.Host = tc.host
		if w := managedServe(handler, r); w.Code != 200 || f.executor.tenant != tc.client.TenantID {
			t.Fatal("mixed Search ignored the exact native client or router tenant")
		}
		for i, bucket := range f.base.backend.last.Requests {
			if (bucket.Key.String() != rootBuckets[i].Key.String()) != tc.changed[i] {
				t.Fatalf("native client/tenant changed an unrelated quota dimension %d", i)
			}
		}
	}
	disabled, disabledDocument := protocolRouter(t, f.config.Network, nil)
	if w := managedServe(disabled, f.request(managedRootSearchInput)); w.Code != 404 || len(disabledDocument.Operations()) != 0 || f.executor.calls != 3 || f.base.backend.calls != 5 {
		t.Fatal("unselected mixed Search remained reachable or consumed quota")
	}
}

func TestManagedRootSearchRejectsMissingOwnerAndInvalidExplicitMemberCeiling(t *testing.T) {
	for _, mode := range []string{"nil-owner", "typed-nil", "negative-members", "oversized-members"} {
		f := newManagedRootSearchFixture()
		switch mode {
		case "nil-owner":
			f.config.Executor = nil
		case "typed-nil":
			f.config.Executor = (*managedRootSearchExecutor)(nil)
		case "negative-members":
			f.config.MaximumMembers = -1
		case "oversized-members":
			f.config.MaximumMembers = scim.DefaultGroupMembers + 1
		}
		if _, err := scimhttp.NewManagedRootSearchFeature(f.config); !errors.Is(err, identityhttp.ErrInvalidInput) || f.executor.calls != 0 || f.base.backend.calls != 0 {
			t.Fatalf("invalid mixed Search owner/ceiling accepted or caused IO: %s", mode)
		}
	}
}

func validateManagedRootSearchWire(t *testing.T, document identityhttp.OpenAPIDocument, status, media string, body []byte, valid bool) {
	t.Helper()
	var wire struct {
		Paths map[string]struct {
			Post struct {
				RequestBody struct {
					Content map[string]struct {
						Schema json.RawMessage `json:"schema"`
					} `json:"content"`
				} `json:"requestBody"`
				Responses map[string]struct {
					Content map[string]struct {
						Schema json.RawMessage `json:"schema"`
					} `json:"content"`
				} `json:"responses"`
			} `json:"post"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(document.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	operation := wire.Paths[managedRootSearchPath].Post
	definition := operation.RequestBody.Content[media].Schema
	if status != "" {
		definition = operation.Responses[status].Content[media].Schema
	}
	if len(definition) == 0 {
		t.Fatalf("mixed Search OpenAPI omitted %s %s envelope", status, media)
	}
	compiler, err := jsonschema.NewCompiler()
	if err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(t.Context(), definition)
	if err != nil {
		t.Fatal(err)
	}
	result, err := schema.Validate(t.Context(), body)
	if err != nil || result.Valid != valid {
		t.Fatalf("mixed Search OpenAPI validation %s %s = %v, want %v: %v", status, media, result.Valid, valid, err)
	}
}
