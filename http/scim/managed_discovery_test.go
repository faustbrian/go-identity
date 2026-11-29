package scimhttp_test

import (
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
)

const managedDiscoveryUserURN = "urn:ietf:params:scim:schemas:core:2.0:User"
const managedDiscoverySchemaBody = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Schema"],"id":"` + managedDiscoveryUserURN + `","name":"User","description":"A person's directory profile, including a display name.","attributes":[{"name":"displayName","type":"string","multiValued":false,"required":false,"caseExact":false,"mutability":"readWrite","returned":"default","uniqueness":"none"}]}`
const managedDiscoveryTypeBody = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],"id":"User","name":"User","description":"A person's managed directory profile.","endpoint":"/Users","schema":"` + managedDiscoveryUserURN + `","schemaExtensions":[{"schema":"urn:example:directory:2.0:User","required":false}]}`
const managedDiscoverySchemasBody = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":1,"Resources":[` + managedDiscoverySchemaBody + `],"startIndex":1,"itemsPerPage":1}`
const managedDiscoveryTypesBody = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"totalResults":1,"Resources":[` + managedDiscoveryTypeBody + `],"startIndex":1,"itemsPerPage":1}`

type managedDiscoveryRoute struct {
	operation                     scim.Operation
	id, template, path, parameter string
	target, body                  string
}

func managedDiscoveryRoutes() []managedDiscoveryRoute {
	return []managedDiscoveryRoute{
		{scim.SchemasList, "identity.scim.schemas-list", "/scim/v2/Schemas", "/scim/v2/Schemas", "", "", managedDiscoverySchemasBody},
		{scim.SchemaGet, "identity.scim.schema-get", "/scim/v2/Schemas/{schema_uri}", "/scim/v2/Schemas/" + managedDiscoveryUserURN, "schema_uri", managedDiscoveryUserURN, managedDiscoverySchemaBody},
		{scim.ResourceTypesList, "identity.scim.resource-types-list", "/scim/v2/ResourceTypes", "/scim/v2/ResourceTypes", "", "", managedDiscoveryTypesBody},
		{scim.ResourceTypeGet, "identity.scim.resource-type-get", "/scim/v2/ResourceTypes/{resource_type_id}", "/scim/v2/ResourceTypes/User", "resource_type_id", "User", managedDiscoveryTypeBody},
	}
}

// Only native execution is doubled; transport, TLS, routing, wire schemas and
// atomic protocol admission are real. Native acceptance owns current bearer,
// both resource policies, catalog rendering and the final disclosure fence.
type managedDiscoveryExecutor struct {
	*managedUsersExecutor
	maximum     int
	admittedErr error
}

func (e *managedDiscoveryExecutor) ExecuteManagedAdmittedDiscovery(ctx context.Context, tenant identity.TenantID, request scim.Request, maximum int, admit scim.ProtocolAdmission) (scim.Response, error) {
	e.maximum = maximum
	response, err := e.ExecuteManagedAdmittedRead(ctx, tenant, request, admit)
	if err != nil {
		return response, err
	}
	if e.admittedErr != nil {
		return scim.Response{}, e.admittedErr
	}
	return response, nil
}

type managedDiscoveryFixture struct {
	config   scimhttp.ManagedDiscoveryConfig
	executor *managedDiscoveryExecutor
	base     protocolFixture
}

func newManagedDiscoveryFixture(body string) managedDiscoveryFixture {
	base := newProtocolFixture()
	executor := &managedDiscoveryExecutor{managedUsersExecutor: &managedUsersExecutor{
		client:   base.executor.client,
		response: scim.Response{Status: 200, ContentType: "application/scim+json", Body: []byte(body)},
	}}
	return managedDiscoveryFixture{base: base, executor: executor, config: scimhttp.ManagedDiscoveryConfig{
		Network: base.config.Network, Executor: executor, Rate: base.config.Rate,
		Limits: scim.DefaultLimits(), MaximumDuration: time.Second, MaximumMembers: scim.DefaultGroupMembers,
	}}
}

func (f managedDiscoveryFixture) router(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	feature, err := scimhttp.NewManagedDiscoveryFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return protocolRouter(t, f.config.Network, operations)
}

func TestManagedDiscoveryTLSPreservesFourLiteralCatalogsAndOneSharedAdmission(t *testing.T) {
	f := newManagedDiscoveryFixture(managedDiscoverySchemasBody)
	f.config.MaximumMembers = 7
	f.executor.client.ID = "native-catalog-client"
	handler, document := f.router(t)
	if f.executor.calls != 0 || f.base.backend.calls != 0 {
		t.Fatal("catalog construction performed native or quota IO")
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	client := server.Client()
	defer client.CloseIdleConnections()
	var firstKeys [3]string
	for i, route := range managedDiscoveryRoutes() {
		t.Run(route.id, func(t *testing.T) {
			f.executor.response.Body = []byte(route.body)
			r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+route.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Host = "directory.example"
			r.Header.Set("Authorization", "Bearer "+syntheticBearer)
			response, err := client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			body, readErr := io.ReadAll(io.LimitReader(response.Body, int64(f.config.Limits.ResponseBytes)+1))
			closeErr := response.Body.Close()
			if response.StatusCode != 200 || readErr != nil || closeErr != nil || string(body) != route.body {
				t.Fatalf("native catalog prose or envelope changed over TLS: %d", response.StatusCode)
			}
			if response.Header.Get("Content-Type") != "application/scim+json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("ETag") != "" || response.Header.Get("Location") != "" || response.Header.Get("Set-Cookie") != "" {
				t.Fatal("catalog gained unrelated metadata or lost protocol headers")
			}
			got := f.executor.request
			if got.Operation != route.operation || got.ResourceID != route.target || got.Credential.Token() != syntheticBearer || got.Query != (scim.Query{}) || got.Body != nil || got.ContentType != "" || got.ContentEncoding != "" || got.IfMatch != "" || got.IdempotencyKey != "" || f.executor.tenant != f.executor.client.TenantID || f.executor.maximum != 7 {
				t.Fatal("catalog changed native selectors, explicit member limit or trusted tenant")
			}
			if f.executor.calls != i+1 || f.base.backend.calls != i+1 || len(f.base.backend.last.Requests) != 3 {
				t.Fatal("catalog did not use exactly one shared atomic protocol admission")
			}
			for bucket, limit := range []uint64{120, 240, 600} {
				got := f.base.backend.last.Requests[bucket]
				if got.Policy.Limit() != limit || got.Policy.Period() != time.Minute || got.Cost != 1 {
					t.Fatal("catalog changed a shared protocol rate policy")
				}
				if i == 0 {
					firstKeys[bucket] = got.Key.String()
				} else if got.Key.String() != firstKeys[bucket] {
					t.Fatal("catalog operation split the same native client, IP or tenant quota")
				}
			}
			validateManagedDiscoveryWire(t, document, route.template, "200", response.Header.Get("Content-Type"), body, true)
		})
	}
	if len(document.Operations()) != 4 || strings.Contains(string(document.JSON()), syntheticBearer) {
		t.Fatal("catalog selection or OpenAPI credential redaction changed")
	}
	for _, operation := range document.Operations() {
		if operation.Route.Method != http.MethodGet || operation.Record.RatePolicy != "rate.protocol" {
			t.Fatal("catalog documentation differs from its canonical protocol GET")
		}
	}
}

func TestManagedDiscoveryWireSeparatesPathSelectorsFromCatalogProseAndResponseOwners(t *testing.T) {
	f := newManagedDiscoveryFixture(managedDiscoverySchemasBody)
	_, document := f.router(t)
	for _, route := range managedDiscoveryRoutes() {
		t.Run(route.id, func(t *testing.T) {
			operation := managedDiscoveryWire(t, document, route.template)
			if operation.OperationID != route.id || len(operation.RequestBody) != 0 {
				t.Fatal("catalog documents the wrong operation or a GET request body")
			}
			if route.parameter == "" {
				if len(operation.Parameters) != 0 {
					t.Fatal("catalog collection acquired a selector")
				}
			} else {
				if len(operation.Parameters) != 1 || operation.Parameters[0].Name != route.parameter || operation.Parameters[0].In != "path" || !operation.Parameters[0].Required {
					t.Fatal("catalog item lost its distinct required canonical path parameter")
				}
				value, err := json.Marshal(route.target)
				if err != nil {
					t.Fatal(err)
				}
				validateManagedDiscoverySchema(t, operation.Parameters[0].Schema, value, true)
				for _, invalid := range []string{`""`, `"../User"`, `"User/child"`, `"A person's directory profile."`} {
					validateManagedDiscoverySchema(t, operation.Parameters[0].Schema, []byte(invalid), false)
				}
			}
			validateManagedDiscoveryWire(t, document, route.template, "200", "application/scim+json", []byte(route.body), true)
			other := managedDiscoveryTypeBody
			if route.operation == scim.ResourceTypeGet {
				other = managedDiscoverySchemaBody
			} else if route.operation == scim.SchemasList {
				other = managedDiscoveryTypesBody
			} else if route.operation == scim.ResourceTypesList {
				other = managedDiscoverySchemasBody
			}
			for _, invalid := range []string{other, `[]`, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"id":"user","meta":{"version":"1"}}`} {
				validateManagedDiscoveryWire(t, document, route.template, "200", "application/scim+json", []byte(invalid), false)
			}
			if route.operation == scim.ResourceTypeGet || route.operation == scim.ResourceTypesList {
				for _, invalid := range []string{
					strings.Replace(route.body, `{"schema":"urn:example:directory:2.0:User","required":false}`, `"urn:example:directory:2.0:User"`, 1),
					strings.Replace(route.body, `,"required":false`, ``, 1),
				} {
					validateManagedDiscoveryWire(t, document, route.template, "200", "application/scim+json", []byte(invalid), false)
				}
			}
			for _, header := range []string{"ETag", "Location"} {
				if _, present := operation.Responses["200"].Headers[header]; present {
					t.Fatal("catalog response documents unrelated authority metadata")
				}
			}
		})
	}
}

func TestManagedDiscoveryAdmissionGuardsAndOnlyAdmittedNotFound(t *testing.T) {
	for _, route := range managedDiscoveryRoutes() {
		for _, mode := range []string{"auth", "policy", "foreign-tenant", "limited", "unavailable", "skip", "double", "ignore", "late-error", "unadmitted-404", "admitted-404", "canceled-before", "canceled-after"} {
			t.Run(route.id+"/"+mode, func(t *testing.T) {
				f := newManagedDiscoveryFixture(route.body)
				r := protocolRequest(http.MethodGet, route.path, "")
				ctx, cancel := context.WithCancel(r.Context())
				defer cancel()
				r = r.WithContext(ctx)
				want, charges := 503, 0
				switch mode {
				case "auth":
					f.executor.err, want = scim.NewError(401, ""), 401
				case "policy":
					f.executor.err, want = scim.NewError(403, ""), 403
				case "foreign-tenant":
					f.executor.client.TenantID, want = "other-tenant", 403
				case "limited":
					f.base.backend.limited, want, charges = true, 429, 1
				case "unavailable":
					f.base.backend.unavailable, charges = true, 1
				case "skip":
					f.executor.mode = mode
				case "double", "late-error":
					f.executor.mode, charges = mode, 1
				case "ignore":
					f.executor.mode, f.base.backend.limited, charges = mode, true, 1
				case "unadmitted-404":
					f.executor.err = scim.NewError(404, "")
				case "admitted-404":
					if route.parameter == "" {
						return
					}
					r = protocolRequest(http.MethodGet, strings.TrimSuffix(route.path, route.target)+"Unknown", "")
					if route.operation == scim.SchemaGet {
						r = protocolRequest(http.MethodGet, strings.TrimSuffix(route.path, route.target)+"urn:example:unknown", "")
					}
					f.executor.admittedErr, want, charges = scim.NewError(404, ""), 404, 1
				case "canceled-before":
					f.executor.before = cancel
				case "canceled-after":
					f.executor.after, charges = cancel, 1
				}
				handler, document := f.router(t)
				w := managedServe(handler, r)
				assertProtocolError(t, w, want)
				if f.executor.calls != 1 || f.base.backend.calls != charges || w.Header().Get("ETag") != "" || w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), "directory profile") || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), syntheticBearer) {
					t.Fatal("catalog denial changed admission custody or disclosed native output")
				}
				if mode == "limited" && w.Header().Get("Retry-After") != "3" || mode == "auth" && w.Header().Get("WWW-Authenticate") != "Bearer" {
					t.Fatal("catalog lost protocol retry or bearer challenge metadata")
				}
				validateManagedDiscoveryWire(t, document, route.template, strconv.Itoa(w.Code), w.Header().Get("Content-Type"), w.Body.Bytes(), true)
			})
		}
	}
}

func TestManagedDiscoveryRejectsAlternateAuthorityAndFramingBeforeNative(t *testing.T) {
	for _, route := range managedDiscoveryRoutes() {
		f := newManagedDiscoveryFixture(route.body)
		handler, document := f.router(t)
		for _, mode := range []string{"query", "empty-query", "body", "empty-reader", "transfer", "trailer", "encoding", "media", "cookie", "missing-bearer", "duplicate-bearer", "key", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range", "Range", "cleartext", "foreign-host"} {
			t.Run(route.id+"/"+mode, func(t *testing.T) {
				r, want := protocolRequest(http.MethodGet, route.path, ""), 400
				switch mode {
				case "query":
					r.URL.RawQuery = "attributes=id&tenantID=other-tenant"
					r.RequestURI = r.URL.RequestURI()
				case "empty-query":
					r.URL.ForceQuery = true
					r.RequestURI = r.URL.RequestURI()
				case "body":
					r.Body, r.ContentLength = io.NopCloser(strings.NewReader("{}")), 2
				case "empty-reader":
					r.Body = io.NopCloser(strings.NewReader(""))
				case "transfer":
					r.TransferEncoding = []string{"chunked"}
				case "trailer":
					r.Trailer = http.Header{"X-Trailer": []string{"forbidden"}}
				case "encoding", "media":
					name, value := "Content-Encoding", "gzip"
					if mode == "media" {
						name, value = "Content-Type", "application/scim+json"
					}
					r.Header.Set(name, value)
					want = 415
				case "cookie":
					r.AddCookie(&http.Cookie{Name: "session", Value: syntheticBearer})
				case "missing-bearer":
					r.Header.Del("Authorization")
					want = 401
				case "duplicate-bearer":
					r.Header.Add("Authorization", "Bearer "+syntheticBearer)
				case "key":
					r.Header.Set("Idempotency-Key", "forbidden")
				case "cleartext":
					r.TLS, r.URL.Scheme, want = nil, "http", 403
				case "foreign-host":
					r.Host, want = "unselected.example", 421
				default:
					r.Header.Set(mode, "forbidden")
				}
				w := managedServe(handler, r)
				if w.Code != want || f.executor.calls != 0 || f.base.backend.calls != 0 || w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), syntheticBearer) {
					t.Fatalf("catalog framing or authority denial reached native or quota: %d want %d", w.Code, want)
				}
				validateManagedDiscoveryWire(t, document, route.template, strconv.Itoa(w.Code), w.Header().Get("Content-Type"), w.Body.Bytes(), true)
			})
		}
	}
}

func TestManagedDiscoveryUsesCanonicalRouterPathValuesWithoutMutatingCaller(t *testing.T) {
	for _, route := range managedDiscoveryRoutes() {
		if route.parameter == "" {
			continue
		}
		f := newManagedDiscoveryFixture(route.body)
		handler, _ := f.router(t)
		r := protocolRequest(http.MethodGet, route.path, "")
		r.SetPathValue("schema_uri", "forged-schema")
		r.SetPathValue("resource_type_id", "forged-type")
		r.SetPathValue("resource_id", "forged-resource")
		if w := managedServe(handler, r); w.Code != 200 || f.executor.request.ResourceID != route.target || f.executor.request.Operation != route.operation || r.PathValue("schema_uri") != "forged-schema" || r.PathValue("resource_type_id") != "forged-type" || r.PathValue("resource_id") != "forged-resource" {
			t.Fatal("catalog trusted a forged target or mutated caller path values")
		}
		for _, path := range []string{route.path + "/", route.path + "/child", strings.Replace(route.path, "/v2/", "/v1/", 1), strings.Replace(route.path, "/scim/", "/SCIM/", 1), strings.TrimSuffix(route.path, route.target) + "%55ser", strings.TrimSuffix(route.path, route.target) + ".search"} {
			before := f.executor.calls
			if w := managedServe(handler, protocolRequest(http.MethodGet, path, "")); w.Code != 404 || f.executor.calls != before || f.base.backend.calls != 1 || w.Header().Get("Location") != "" {
				t.Fatalf("noncanonical catalog target reached native or redirected: %s %d", path, w.Code)
			}
		}
	}
}

func TestManagedDiscoveryWithholdsInvalidOrUnboundedNativeWire(t *testing.T) {
	for _, route := range managedDiscoveryRoutes() {
		for _, mode := range []string{"malformed", "empty", "oversized", "status", "media", "etag", "location"} {
			t.Run(route.id+"/"+mode, func(t *testing.T) {
				f := newManagedDiscoveryFixture(route.body)
				switch mode {
				case "malformed":
					f.executor.response.Body = []byte(`{"schemas":`)
				case "empty":
					f.executor.response.Body = nil
				case "oversized":
					f.config.Limits.ResponseBytes = len(route.body) - 1
				case "status":
					f.executor.response.Status = 201
				case "media":
					f.executor.response.ContentType = "application/json"
				case "etag":
					f.executor.response.ETag = `"catalog-version"`
				case "location":
					f.executor.response.Location = "https://directory.example" + route.path
				}
				handler, document := f.router(t)
				w := managedServe(handler, protocolRequest(http.MethodGet, route.path, ""))
				assertProtocolError(t, w, 503)
				if f.executor.calls != 1 || f.base.backend.calls != 1 || strings.Contains(w.Body.String(), "directory profile") || w.Header().Get("ETag") != "" || w.Header().Get("Location") != "" {
					t.Fatal("invalid native catalog escaped the bounded disclosure boundary")
				}
				validateManagedDiscoveryWire(t, document, route.template, "503", w.Header().Get("Content-Type"), w.Body.Bytes(), true)
			})
		}
	}
}

func TestManagedDiscoveryRejectsInvalidConfigurationWithoutIO(t *testing.T) {
	for _, mode := range []string{"nil-owner", "typed-nil", "limits", "network", "rate", "deadline", "negative-members", "oversized-members"} {
		f := newManagedDiscoveryFixture(managedDiscoverySchemasBody)
		switch mode {
		case "nil-owner":
			f.config.Executor = nil
		case "typed-nil":
			f.config.Executor = (*managedDiscoveryExecutor)(nil)
		case "limits":
			f.config.Limits.ResponseBytes = 0
		case "network":
			f.config.Network.TenantHosts = nil
		case "rate":
			f.config.Rate.Shared = nil
		case "deadline":
			f.config.MaximumDuration = 0
		case "negative-members":
			f.config.MaximumMembers = -1
		case "oversized-members":
			f.config.MaximumMembers = scim.DefaultGroupMembers + 1
		}
		if _, err := scimhttp.NewManagedDiscoveryFeature(f.config); !errors.Is(err, identityhttp.ErrInvalidInput) || f.executor.calls != 0 || f.base.backend.calls != 0 {
			t.Fatalf("invalid catalog configuration accepted or caused IO: %s", mode)
		}
	}
}

type managedDiscoveryWireOperation struct {
	OperationID string          `json:"operationId"`
	RequestBody json.RawMessage `json:"requestBody"`
	Parameters  []struct {
		Name     string          `json:"name"`
		In       string          `json:"in"`
		Required bool            `json:"required"`
		Schema   json.RawMessage `json:"schema"`
	} `json:"parameters"`
	Responses map[string]struct {
		Headers map[string]json.RawMessage `json:"headers"`
		Content map[string]struct {
			Schema json.RawMessage `json:"schema"`
		} `json:"content"`
	} `json:"responses"`
}

func managedDiscoveryWire(t *testing.T, document identityhttp.OpenAPIDocument, path string) managedDiscoveryWireOperation {
	t.Helper()
	var wire struct {
		Paths map[string]map[string]managedDiscoveryWireOperation `json:"paths"`
	}
	if err := json.Unmarshal(document.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	methods, present := wire.Paths[path]
	if !present || len(methods) != 1 || methods["get"].OperationID == "" || len(wire.Paths) != 4 {
		t.Fatalf("catalog OpenAPI lost its four exact GET owners: %s", path)
	}
	return methods["get"]
}

func validateManagedDiscoveryWire(t *testing.T, document identityhttp.OpenAPIDocument, path, status, media string, body []byte, valid bool) {
	t.Helper()
	definition := managedDiscoveryWire(t, document, path).Responses[status].Content[media].Schema
	if len(definition) == 0 {
		t.Fatalf("catalog OpenAPI omitted %s %s %s", path, status, media)
	}
	validateManagedDiscoverySchema(t, definition, body, valid)
}

func validateManagedDiscoverySchema(t *testing.T, definition, body []byte, valid bool) {
	t.Helper()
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
		t.Fatalf("catalog wire validation = %v, want %v: %v", result.Valid, valid, err)
	}
}
