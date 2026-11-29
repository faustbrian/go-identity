package scimhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

const managedGroupsSearchPath = "/scim/v2/Groups/.search"
const managedGroupsSearchInput = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"displayName eq \"Directory team\"","sortBy":"displayName","sortOrder":"descending","startIndex":1,"count":10,"attributes":["displayName","members","meta"]}`

// Only native execution is doubled; the real HTTP boundary, quota and wire
// schemas run here. Native parsing and authorized snapshots have owner tests.
type managedGroupsSearchExecutor struct{ *managedGroupsExecutor }

func (e *managedGroupsSearchExecutor) ExecuteManagedAdmittedGroupSearch(ctx context.Context, tenant identity.TenantID, request scim.Request, maximum int, admit scim.ProtocolAdmission) (scim.Response, error) {
	request.Body = bytes.Clone(request.Body)
	return e.ExecuteManagedAdmittedGroupRead(ctx, tenant, request, maximum, admit)
}

var _ scimhttp.ManagedGroupsSearchExecutor = (*scimpostgres.ManagedConnectionService)(nil)

type managedGroupsSearchFixture struct {
	config   scimhttp.ManagedGroupsSearchConfig
	executor *managedGroupsSearchExecutor
	base     protocolFixture
}

func newManagedGroupsSearchFixture() managedGroupsSearchFixture {
	groups := newManagedGroupsFixture(false)
	executor := &managedGroupsSearchExecutor{groups.executor}
	return managedGroupsSearchFixture{base: groups.base, executor: executor, config: scimhttp.ManagedGroupsSearchConfig{Network: groups.config.Network, Executor: executor, Rate: groups.config.Rate, Limits: groups.config.Limits, MaximumDuration: time.Second, MaximumMembers: scim.DefaultGroupMembers}}
}

func (f managedGroupsSearchFixture) router(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	feature, err := scimhttp.NewManagedGroupsSearchFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return protocolRouter(t, f.config.Network, operations)
}

func (f managedGroupsSearchFixture) request(body string) *http.Request {
	return protocolRequest(http.MethodPost, managedGroupsSearchPath, body)
}

func TestManagedGroupsSearchTLSRetainsGroupBodyAndOneSharedAdmission(t *testing.T) {
	f := newManagedGroupsSearchFixture()
	f.config.MaximumMembers = 7
	handler, document := f.router(t)
	if f.executor.calls != 0 || f.base.backend.calls != 0 {
		t.Fatal("construction performed native or quota IO")
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	client := server.Client()
	defer client.CloseIdleConnections()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+managedGroupsSearchPath, strings.NewReader(managedGroupsSearchInput))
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
	if response.StatusCode != 200 || readErr != nil || closeErr != nil || string(body) != managedGroupsBody {
		t.Fatalf("native Group Search ListResponse changed over TLS: %d", response.StatusCode)
	}
	if response.Header.Get("Content-Type") != "application/scim+json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Set-Cookie") != "" || response.Header.Get("ETag") != "" || response.Header.Get("Location") != "" {
		t.Fatal("Group search changed media or emitted unrelated authority headers")
	}
	got := f.executor.request
	if got.Operation != scim.GroupSearch || got.Credential.Token() != syntheticBearer || got.ResourceID != "" || got.IdempotencyKey != "" || got.IfMatch != "" || got.Query != (scim.Query{}) || got.ContentType != "application/scim+json; charset=utf-8" || got.ContentEncoding != "" || string(got.Body) != managedGroupsSearchInput || f.executor.tenant != f.executor.client.TenantID || f.executor.maximum != 7 {
		t.Fatal("Group search rewrote native input, member ceiling or trusted scope")
	}
	if f.executor.calls != 1 || f.base.backend.calls != 1 || len(f.base.backend.last.Requests) != 3 {
		t.Fatal("Group search did not retain one shared atomic protocol admission")
	}
	for i, limit := range []uint64{120, 240, 600} {
		bucket := f.base.backend.last.Requests[i]
		if bucket.Policy.Limit() != limit || bucket.Policy.Period() != time.Minute || bucket.Cost != 1 {
			t.Fatalf("Group search changed shared protocol bucket %d", i)
		}
	}
	operations := document.Operations()
	if len(operations) != 1 || operations[0].Record.OperationID != "identity.scim.group-search" || operations[0].Record.RatePolicy != "rate.protocol" || operations[0].Route.Method != http.MethodPost || operations[0].Route.Path != managedGroupsSearchPath {
		t.Fatal("Group Search metadata differs from its executed route")
	}
	validateManagedGroupsSearchWire(t, document, "", "application/scim+json", []byte(managedGroupsSearchInput), true)
	validateManagedGroupsSearchWire(t, document, "", "application/scim+json", []byte(managedGroupBody), false)
	validateManagedGroupsSearchWire(t, document, "200", response.Header.Get("Content-Type"), body, true)
	if strings.Contains(string(document.JSON()), syntheticBearer) || strings.Contains(string(body), syntheticBearer) {
		t.Fatal("Group search disclosed bearer custody")
	}
}

func TestManagedGroupsSearchPreservesExplicitZeroMemberCeilingAndNativeCountZero(t *testing.T) {
	f := newManagedGroupsSearchFixture()
	f.config.MaximumMembers = 0
	f.executor.response.Body = []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":4,"Resources":[],"startIndex":1,"itemsPerPage":0}`)
	handler, document := f.router(t)
	body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"count":0,"startIndex":-2,"excludedAttributes":["members"]}`
	w := managedServe(handler, f.request(body))
	if w.Code != 200 || f.executor.maximum != 0 || string(f.executor.request.Body) != body || w.Body.String() != string(f.executor.response.Body) || f.base.backend.calls != 1 {
		t.Fatal("zero member ceiling or native count-zero page was defaulted or rewritten")
	}
	validateManagedGroupsSearchWire(t, document, "", "application/scim+json", []byte(body), true)
	validateManagedGroupsSearchWire(t, document, "200", w.Header().Get("Content-Type"), w.Body.Bytes(), true)
	validateManagedGroupsSearchWire(t, document, "200", "application/scim+json", []byte(managedGroupsBody), false)
}

func TestManagedGroupsSearchLeavesMalformedAndProjectedBodyPlanningBeforeQuota(t *testing.T) {
	for _, body := range []string{
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"]}`,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"count":-3,"attributes":["members.value"]}`,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"members[value eq \"source-user\"]"}`,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"displayName pr","Filter":"id pr"}`,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"]}`,
		`{"filter":`,
	} {
		t.Run(body, func(t *testing.T) {
			f := newManagedGroupsSearchFixture()
			f.executor.err = scim.NewError(400, "invalidValue")
			handler, document := f.router(t)
			w := managedServe(handler, f.request(body))
			assertProtocolError(t, w, 400)
			if f.executor.calls != 1 || string(f.executor.request.Body) != body || f.executor.request.Operation != scim.GroupSearch || f.executor.request.Query != (scim.Query{}) || f.base.backend.calls != 0 {
				t.Fatal("transport replaced native Group planning or charged its denial")
			}
			validateManagedGroupsSearchWire(t, document, "400", w.Header().Get("Content-Type"), w.Body.Bytes(), true)
		})
	}
}

func TestManagedGroupsSearchRejectsAmbiguousFramingAndLateTrailersBeforeNative(t *testing.T) {
	for _, mode := range []string{"query", "empty-query", "cookie", "cookie-only", "key", "conditional", "encoding", "media", "cleartext", "trailer", "late-trailer", "empty", "overflow"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedGroupsSearchFixture()
			handler, document := f.router(t)
			r := f.request(managedGroupsSearchInput)
			want := 400
			switch mode {
			case "query":
				r.URL.RawQuery = "tenantID=override&count=0"
				r.RequestURI = r.URL.RequestURI()
			case "empty-query":
				r.URL.ForceQuery = true
				r.RequestURI = r.URL.RequestURI()
			case "cookie", "cookie-only":
				r.AddCookie(&http.Cookie{Name: "session", Value: syntheticBearer})
				if mode == "cookie-only" {
					r.Header.Del("Authorization")
				}
			case "key":
				r.Header.Set("Idempotency-Key", "forbidden")
			case "conditional":
				r.Header.Set("If-None-Match", managedGroupETag)
			case "encoding":
				r.Header.Set("Content-Encoding", "gzip")
				want = 415
			case "media":
				r.Header.Set("Content-Type", "application/json")
				want = 415
			case "cleartext":
				r.TLS = nil
				r.URL.Scheme = "http"
				want = 403
			case "trailer":
				r.Trailer = http.Header{"Authorization": []string{"forbidden"}}
			case "late-trailer":
				r.ContentLength = -1
				r.TransferEncoding = []string{"chunked"}
				r.Body = io.NopCloser(managedSearchEOFTrailerReader{Reader: strings.NewReader(managedGroupsSearchInput), request: r})
			case "empty":
				r = f.request("")
			case "overflow":
				r = f.request(strings.Repeat("x", int(f.config.Network.Limits.MaximumBodyBytes)+1))
				r.ContentLength = -1
				want = 413
			}
			w := managedServe(handler, r)
			if w.Code != want || f.executor.calls != 0 || f.base.backend.calls != 0 {
				t.Fatalf("Group Search %s reached native authority or quota: %d want %d", mode, w.Code, want)
			}
			validateManagedGroupsSearchWire(t, document, strconv.Itoa(w.Code), w.Header().Get("Content-Type"), w.Body.Bytes(), true)
		})
	}
}

func TestManagedGroupsSearchNativeDenialAndInvalidOutputNeverDisclose(t *testing.T) {
	for _, mode := range []string{"auth", "policy", "wrong-tenant", "limited", "rate-unavailable", "skip", "double", "ignore", "late-error", "wrong-page", "bad-json", "wrong-schema", "empty", "status", "media", "etag", "location"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedGroupsSearchFixture()
			want, charges := 503, 1
			switch mode {
			case "auth":
				f.executor.err = scim.NewError(401, "")
				want, charges = 401, 0
			case "policy":
				f.executor.err = scim.NewError(403, "")
				want, charges = 403, 0
			case "wrong-tenant":
				f.executor.client.TenantID = "other-tenant"
				want, charges = 403, 0
			case "limited":
				f.base.backend.limited = true
				want = 429
			case "rate-unavailable":
				f.base.backend.unavailable = true
			case "skip":
				f.executor.mode = mode
				charges = 0
			case "double", "late-error":
				f.executor.mode = mode
			case "ignore":
				f.executor.mode = mode
				f.base.backend.limited = true
			case "wrong-page":
				f.executor.response.Body = []byte(strings.Replace(managedGroupsBody, `"itemsPerPage":1`, `"itemsPerPage":0`, 1))
			case "bad-json":
				f.executor.response.Body = []byte(`{"Resources":[`)
			case "wrong-schema":
				f.executor.response.Body = []byte(strings.Replace(managedGroupsBody, ":2.0:ListResponse", ":2.0:SearchRequest", 1))
			case "empty":
				f.executor.response.Body = nil
			case "status":
				f.executor.response.Status = 201
			case "media":
				f.executor.response.ContentType = "application/json"
			case "etag":
				f.executor.response.ETag = managedGroupETag
			case "location":
				f.executor.response.Location = "https://directory.example" + managedGroupGetPath
			}
			handler, document := f.router(t)
			w := managedServe(handler, f.request(managedGroupsSearchInput))
			assertProtocolError(t, w, want)
			if f.base.backend.calls != charges || strings.Contains(w.Body.String(), "source-group") || strings.Contains(w.Body.String(), "source-user") || strings.Contains(w.Body.String(), "private") || w.Header().Get("ETag") != "" || w.Header().Get("Location") != "" || w.Header().Get("Set-Cookie") != "" {
				t.Fatalf("Group Search %s disclosed native output or changed quota custody", mode)
			}
			if mode == "limited" && w.Header().Get("Retry-After") != "3" {
				t.Fatal("Group search lost protocol Retry-After")
			}
			validateManagedGroupsSearchWire(t, document, strconv.Itoa(w.Code), w.Header().Get("Content-Type"), w.Body.Bytes(), true)
		})
	}
}

func TestManagedGroupsSearchIsolatesUserAndRootSearchAndComposesWithGroupList(t *testing.T) {
	f := newManagedGroupsSearchFixture()
	handler, _ := f.router(t)
	for _, path := range []string{managedGroupsPath, managedGroupsSearchPath + "/", managedGroupsPath + "/source-group/.search", managedUsersSearchPath, "/scim/v2/.search", "/scim/v2/groups/.search", "/scim/v2/Groups/%2esearch"} {
		w := managedServe(handler, protocolRequest(http.MethodPost, path, managedGroupsSearchInput))
		if w.Code != 404 || f.executor.calls != 0 || f.base.backend.calls != 0 {
			t.Fatalf("unselected Group Search route reached native owner: %s %d", path, w.Code)
		}
	}
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead} {
		w := managedServe(handler, protocolRequest(method, managedGroupsSearchPath, managedGroupsSearchInput))
		if w.Code != 405 || f.executor.calls != 0 || f.base.backend.calls != 0 {
			t.Fatalf("Group Search selected another method: %s %d", method, w.Code)
		}
	}
	search, err := scimhttp.NewManagedGroupsSearchFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	listFixture := newManagedGroupsFixture(false)
	list, err := scimhttp.NewManagedGroupsReadFeature(listFixture.config)
	if err != nil {
		t.Fatal(err)
	}
	userFixture := newManagedUsersSearchFixture()
	user, err := scimhttp.NewManagedUsersSearchFeature(userFixture.config)
	if err != nil {
		t.Fatal(err)
	}
	combinedOperations := append(search.Operations(), list.Operations()...)
	combinedOperations = append(combinedOperations, user.Operations()...)
	combined, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: combinedOperations})
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{combined}})
	if err != nil {
		t.Fatal(err)
	}
	handler, document := protocolRouter(t, f.config.Network, operations)
	if w := managedServe(handler, f.request(managedGroupsSearchInput)); w.Code != 200 || f.executor.calls != 1 || listFixture.executor.calls != 0 || userFixture.executor.calls != 0 {
		t.Fatalf("Group Search composition dispatched another owner: %d", w.Code)
	}
	if w := managedServe(handler, listFixture.request("?count=0")); w.Code != 200 || listFixture.executor.calls != 1 || f.executor.calls != 1 || userFixture.executor.calls != 0 {
		t.Fatalf("Group Search composition changed Group List: %d", w.Code)
	}
	if w := managedServe(handler, userFixture.request(managedUsersSearchInput)); w.Code != 200 || userFixture.executor.calls != 1 || f.executor.calls != 1 || listFixture.executor.calls != 1 {
		t.Fatalf("Group Search composition changed User Search: %d", w.Code)
	}
	if len(document.Operations()) != 3 {
		t.Fatal("composed Group and User search lost operation metadata")
	}
}

func TestManagedGroupsSearchConstructionRejectsInvalidOwnersAndMemberBudgets(t *testing.T) {
	for _, mode := range []string{"nil-owner", "typed-nil", "limits", "network", "rate", "deadline", "long-deadline", "negative-members", "oversized-members"} {
		f := newManagedGroupsSearchFixture()
		switch mode {
		case "nil-owner":
			f.config.Executor = nil
		case "typed-nil":
			f.config.Executor = (*managedGroupsSearchExecutor)(nil)
		case "limits":
			f.config.Limits = scim.Limits{}
		case "network":
			f.config.Network = identityhttp.NetworkConfig{}
		case "rate":
			f.config.Rate = scimhttp.ProtocolRateConfig{}
		case "deadline":
			f.config.MaximumDuration = 0
		case "long-deadline":
			f.config.MaximumDuration = 31 * time.Second
		case "negative-members":
			f.config.MaximumMembers = -1
		case "oversized-members":
			f.config.MaximumMembers = scim.DefaultGroupMembers + 1
		}
		if _, err := scimhttp.NewManagedGroupsSearchFeature(f.config); !errors.Is(err, identityhttp.ErrInvalidInput) || f.executor.calls != 0 || f.base.backend.calls != 0 {
			t.Fatalf("invalid Group Search setup accepted or caused IO: %s", mode)
		}
	}
	f := newManagedGroupsSearchFixture()
	if _, err := json.Marshal(f.config); !errors.Is(err, identityhttp.ErrInvalidInput) || fmt.Sprintf("%+v", f.config) != "scimhttp.ManagedGroupsSearchConfig(redacted)" {
		t.Fatal("Group Search runtime custody was implicitly exportable")
	}
}

func validateManagedGroupsSearchWire(t *testing.T, document identityhttp.OpenAPIDocument, status, media string, body []byte, valid bool) {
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
	operation := wire.Paths[managedGroupsSearchPath].Post
	definition := operation.RequestBody.Content[media].Schema
	if status != "" {
		definition = operation.Responses[status].Content[media].Schema
	}
	if len(definition) == 0 {
		t.Fatalf("Group Search OpenAPI omitted %s %s envelope", status, media)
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
		t.Fatalf("Group Search OpenAPI validation %s %s = %v, want %v: %v", status, media, result.Valid, valid, err)
	}
}
