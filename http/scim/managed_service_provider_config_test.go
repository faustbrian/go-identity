package scimhttp_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	jsonschema "github.com/faustbrian/go-json-schema/v2"
	scim "github.com/faustbrian/go-scim"
)

const managedServiceProviderConfigBody = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],"patch":{"supported":false},"bulk":{"supported":false,"maxOperations":0,"maxPayloadSize":0},"filter":{"supported":true,"maxResults":17},"changePassword":{"supported":false},"sort":{"supported":true},"etag":{"supported":true},"authenticationSchemes":[{"type":"oauthbearertoken","name":"OAuth Bearer Token","description":"Scoped bearer token","specUri":"https://www.rfc-editor.org/rfc/rfc6750","primary":true}]}`

// Native acceptance owns current bearer and both policy checks. Only that
// execution boundary is doubled here; routing, TLS, wire and quota are real.
type managedServiceProviderConfigExecutor struct {
	*managedUsersExecutor
	maximum      int
	capabilities scim.ServiceProviderCapabilities
}

func (e *managedServiceProviderConfigExecutor) ExecuteManagedAdmittedServiceProviderConfig(ctx context.Context, tenant identity.TenantID, request scim.Request, maximum int, capabilities scim.ServiceProviderCapabilities, admit scim.ProtocolAdmission) (scim.Response, error) {
	e.maximum, e.capabilities = maximum, capabilities
	return e.ExecuteManagedAdmittedRead(ctx, tenant, request, admit)
}

type managedServiceProviderConfigFixture struct {
	config   scimhttp.ManagedServiceProviderConfig
	executor *managedServiceProviderConfigExecutor
	base     protocolFixture
}

func newManagedServiceProviderConfigFixture(t *testing.T) managedServiceProviderConfigFixture {
	t.Helper()
	capabilities, err := scim.NewServiceProviderCapabilities(scim.UserList, scim.GroupGet)
	if err != nil {
		t.Fatal(err)
	}
	base := newProtocolFixture()
	executor := &managedServiceProviderConfigExecutor{managedUsersExecutor: &managedUsersExecutor{
		client:   base.executor.client,
		response: scim.Response{Status: 200, ContentType: "application/scim+json", Body: []byte(managedServiceProviderConfigBody)},
	}}
	limits := scim.DefaultLimits()
	limits.PageDefault, limits.PageMax = 7, 17
	return managedServiceProviderConfigFixture{base: base, executor: executor, config: scimhttp.ManagedServiceProviderConfig{
		Network: base.config.Network, Executor: executor, Rate: base.config.Rate,
		Limits: limits, MaximumDuration: time.Second, MaximumMembers: 7, Capabilities: capabilities,
	}}
}

func (f managedServiceProviderConfigFixture) router(t *testing.T) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	feature, err := scimhttp.NewManagedServiceProviderConfigFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return protocolRouter(t, f.config.Network, operations)
}

func TestManagedServiceProviderConfigTLSUsesSelectedProfileAndOneSharedAdmission(t *testing.T) {
	f := newManagedServiceProviderConfigFixture(t)
	f.executor.client.ID = "native-capability-client"
	handler, document := f.router(t)
	if f.executor.calls != 0 || f.base.backend.calls != 0 {
		t.Fatal("capability construction performed native or quota IO")
	}
	operations := document.Operations()
	if len(operations) != 1 || operations[0].Record.OperationID != string(scim.ServiceProviderConfig) || operations[0].Route.Method != http.MethodGet || operations[0].Route.Path != providerConfigPath || operations[0].Record.RatePolicy != "rate.protocol" {
		t.Fatal("capability selection must bind only its canonical protocol GET")
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	client := server.Client()
	defer client.CloseIdleConnections()
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+providerConfigPath, nil)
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
	if response.StatusCode != 200 || readErr != nil || closeErr != nil || string(body) != managedServiceProviderConfigBody {
		t.Fatalf("selected native capability document changed over TLS: %d", response.StatusCode)
	}
	if response.Header.Get("Content-Type") != "application/scim+json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("ETag") != "" || response.Header.Get("Location") != "" || response.Header.Get("Set-Cookie") != "" {
		t.Fatal("capability response lost protocol headers or gained resource/session metadata")
	}
	got := f.executor.request
	if got.Operation != scim.ServiceProviderConfig || got.ResourceID != "" || got.Credential.Token() != syntheticBearer || got.Query != (scim.Query{}) || got.Body != nil || got.ContentType != "" || got.ContentEncoding != "" || got.IfMatch != "" || got.IdempotencyKey != "" || f.executor.tenant != f.executor.client.TenantID || f.executor.maximum != 7 || f.executor.capabilities != f.config.Capabilities {
		t.Fatal("capability transport changed exact operation, native scope, member ceiling or selected profile")
	}
	if f.executor.calls != 1 || f.base.backend.calls != 1 || len(f.base.backend.last.Requests) != 3 {
		t.Fatal("capability disclosure did not use one shared atomic protocol admission")
	}
	for bucket, limit := range []uint64{120, 240, 600} {
		request := f.base.backend.last.Requests[bucket]
		if request.Policy.Limit() != limit || request.Policy.Period() != time.Minute || request.Cost != 1 {
			t.Fatal("capability disclosure changed a shared protocol rate policy")
		}
	}
	if strings.Contains(string(document.JSON()), syntheticBearer) {
		t.Fatal("capability OpenAPI disclosed the bearer")
	}
}

func TestManagedServiceProviderConfigProjectsConfiguredGroupBulkLimitsAndRejectsMismatches(t *testing.T) {
	policy := scim.BulkPolicy{MaxOperations: 27, MaxPayloadBytes: 32768, MaxOperationBytes: 4096}
	capabilities, err := scim.NewServiceProviderCapabilitiesWithGroupBulk(policy, scim.Bulk, scim.GroupGet)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.NewReplacer(
		`"patch":{"supported":false}`, `"patch":{"supported":true}`,
		`"bulk":{"supported":false,"maxOperations":0,"maxPayloadSize":0}`, `"bulk":{"supported":true,"maxOperations":27,"maxPayloadSize":32768}`,
		`"filter":{"supported":true`, `"filter":{"supported":false`,
		`"sort":{"supported":true}`, `"sort":{"supported":false}`,
	).Replace(managedServiceProviderConfigBody)
	for _, mode := range []string{"exact", "wrong-operations", "wrong-payload", "missing-bulk"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedServiceProviderConfigFixture(t)
			f.config.Capabilities = capabilities
			f.config.Network.Limits.MaximumBodyBytes = uint64(policy.MaxPayloadBytes)
			f.config.Network.Limits.MaximumDecodedBytes = uint64(policy.MaxPayloadBytes)
			responseBody, want := body, http.StatusOK
			switch mode {
			case "wrong-operations":
				responseBody, want = strings.Replace(body, `"maxOperations":27`, `"maxOperations":28`, 1), 503
			case "wrong-payload":
				responseBody, want = strings.Replace(body, `"maxPayloadSize":32768`, `"maxPayloadSize":32769`, 1), 503
			case "missing-bulk":
				responseBody, want = managedServiceProviderConfigBody, 503
			}
			f.executor.response.Body = []byte(responseBody)
			handler, document := f.router(t)
			response := serveProtocol(handler, protocolRequest(http.MethodGet, providerConfigPath, ""))
			if want != http.StatusOK {
				assertProtocolError(t, response, want)
			} else if response.Code != want || response.Body.String() != body || f.executor.capabilities.GroupBulkPolicy() != policy {
				t.Fatal("managed discovery lost its selected Group-only Bulk capabilities")
			}
			if f.executor.calls != 1 || f.base.backend.calls != 1 {
				t.Fatal("managed Bulk discovery bypassed native authority or shared admission")
			}
			var wire struct {
				Paths map[string]map[string]managedDiscoveryWireOperation `json:"paths"`
			}
			if err := json.Unmarshal(document.JSON(), &wire); err != nil {
				t.Fatal(err)
			}
			definition := wire.Paths[providerConfigPath]["get"].Responses["200"].Content["application/scim+json"].Schema
			validateManagedDiscoverySchema(t, definition, []byte(body), true)
			if mode != "exact" {
				validateManagedDiscoverySchema(t, definition, []byte(responseBody), false)
			}
		})
	}
}

func TestManagedServiceProviderConfigRejectsGroupBulkLimitsAboveBodyCapacity(t *testing.T) {
	policy := scim.BulkPolicy{MaxOperations: 27, MaxPayloadBytes: 32768, MaxOperationBytes: 4096}
	capabilities, err := scim.NewServiceProviderCapabilitiesWithGroupBulk(policy, scim.Bulk)
	if err != nil {
		t.Fatal(err)
	}
	for _, limit := range []string{"raw", "decoded", "native"} {
		t.Run(limit, func(t *testing.T) {
			f := newManagedServiceProviderConfigFixture(t)
			f.config.Capabilities = capabilities
			f.config.Network.Limits.MaximumBodyBytes = uint64(policy.MaxPayloadBytes)
			f.config.Network.Limits.MaximumDecodedBytes = uint64(policy.MaxPayloadBytes)
			switch limit {
			case "raw":
				f.config.Network.Limits.MaximumBodyBytes--
			case "decoded":
				f.config.Network.Limits.MaximumDecodedBytes--
			case "native":
				f.config.Limits.BodyBytes = policy.MaxPayloadBytes - 1
			}
			if _, err := scimhttp.NewManagedServiceProviderConfigFeature(f.config); err == nil {
				t.Fatal("managed discovery advertised a payload larger than actual body capacity")
			}
			if f.executor.calls != 0 || f.base.backend.calls != 0 {
				t.Fatal("invalid discovery construction performed native or quota IO")
			}
		})
	}
}

func TestManagedServiceProviderConfigWireAndParserRequireExactBearerOnlyGET(t *testing.T) {
	f := newManagedServiceProviderConfigFixture(t)
	handler, document := f.router(t)
	var wire struct {
		Paths map[string]map[string]struct {
			managedDiscoveryWireOperation
			Security []map[string][]string `json:"security"`
		} `json:"paths"`
		Components struct {
			SecuritySchemes map[string]struct{ Type, Scheme string } `json:"securitySchemes"`
		} `json:"components"`
	}
	if err := json.Unmarshal(document.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	operation := wire.Paths[providerConfigPath]["get"]
	if len(wire.Paths) != 1 || len(wire.Paths[providerConfigPath]) != 1 || operation.OperationID != string(scim.ServiceProviderConfig) || len(operation.Parameters) != 0 || len(operation.RequestBody) != 0 || len(operation.Security) != 1 || len(operation.Security[0]) != 1 {
		t.Fatal("capability wire is not the single targetless, bodyless bearer GET")
	}
	for name := range operation.Security[0] {
		if scheme := wire.Components.SecuritySchemes[name]; scheme.Type != "http" || scheme.Scheme != "bearer" {
			t.Fatal("capability wire authentication differs from required bearer execution")
		}
	}
	definition := operation.Responses["200"].Content["application/scim+json"].Schema
	if len(definition) == 0 {
		t.Fatal("capability wire omitted its actual 200 document schema")
	}
	validateManagedDiscoverySchema(t, definition, []byte(managedServiceProviderConfigBody), true)
	for _, invalid := range []string{
		strings.Replace(managedServiceProviderConfigBody, `"patch":{"supported":false}`, `"patch":{"supported":true}`, 1),
		strings.Replace(managedServiceProviderConfigBody, `"bulk":{"supported":false`, `"bulk":{"supported":true`, 1),
		strings.Replace(managedServiceProviderConfigBody, `"maxOperations":0`, `"maxOperations":1`, 1),
		strings.Replace(managedServiceProviderConfigBody, `"maxPayloadSize":0`, `"maxPayloadSize":1`, 1),
		strings.Replace(managedServiceProviderConfigBody, `"maxResults":17`, `"maxResults":18`, 1),
		strings.Replace(managedServiceProviderConfigBody, `"filter":{"supported":true`, `"filter":{"supported":false`, 1),
		strings.Replace(managedServiceProviderConfigBody, `"changePassword":{"supported":false}`, `"changePassword":{"supported":true}`, 1),
		strings.Replace(managedServiceProviderConfigBody, `"sort":{"supported":true}`, `"sort":{"supported":false}`, 1),
		strings.Replace(managedServiceProviderConfigBody, `"etag":{"supported":true}`, `"etag":{"supported":false}`, 1),
		strings.Replace(managedServiceProviderConfigBody, `"type":"oauthbearertoken"`, `"type":"httpbasic"`, 1),
		strings.Replace(managedServiceProviderConfigBody, `"primary":true`, `"primary":false`, 1),
		strings.Replace(managedServiceProviderConfigBody, `"patch":{"supported":false}`, `"patch":{"supported":false,"extra":true}`, 1),
		strings.Replace(managedServiceProviderConfigBody, `{"schemas":`, `{"extra":true,"schemas":`, 1),
		`{}`, `null`,
	} {
		validateManagedDiscoverySchema(t, definition, []byte(invalid), false)
	}
	compiler, err := jsonschema.NewCompiler()
	if err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(t.Context(), definition)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := schema.Validate(t.Context(), nil); err == nil && result.Valid {
		t.Fatal("capability 200 wire accepted no document body")
	}
	for _, mode := range []string{"wrong-path", "wrong-method", "query", "empty-query", "key", "cookie", "missing-bearer"} {
		t.Run(mode, func(t *testing.T) {
			r, want := protocolRequest(http.MethodGet, providerConfigPath, ""), 400
			switch mode {
			case "wrong-path":
				r, want = protocolRequest(http.MethodGet, providerConfigPath+"/", ""), 404
			case "wrong-method":
				r, want = protocolRequest(http.MethodPost, providerConfigPath, ""), 405
			case "query":
				r.URL.RawQuery = "count=0"
				r.RequestURI = r.URL.RequestURI()
			case "empty-query":
				r.URL.ForceQuery = true
				r.RequestURI = r.URL.RequestURI()
			case "key":
				r.Header.Set("Idempotency-Key", "not-supported")
			case "cookie":
				r.Header.Del("Authorization")
				r.AddCookie(&http.Cookie{Name: "session", Value: syntheticBearer})
			case "missing-bearer":
				r.Header.Del("Authorization")
				want = 401
			}
			w := managedServe(handler, r)
			if w.Code != want || f.executor.calls != 0 || f.base.backend.calls != 0 || w.Header().Get("Location") != "" || w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), syntheticBearer) {
				t.Fatalf("noncanonical capability request reached native/quota or changed denial: got %d, want %d", w.Code, want)
			}
			if mode == "missing-bearer" && w.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Fatal("capability bearer-required denial lost its challenge")
			}
		})
	}
}

func TestManagedServiceProviderConfigWithholdsDeniedOrIncorrectNativeProjection(t *testing.T) {
	for _, mode := range []string{"auth", "policy", "foreign-tenant", "limited", "unavailable", "skip", "double", "ignore", "late-error", "wrong-patch", "wrong-bulk", "wrong-page-max", "wrong-auth", "empty"} {
		t.Run(mode, func(t *testing.T) {
			f := newManagedServiceProviderConfigFixture(t)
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
			case "wrong-patch":
				f.executor.response.Body = []byte(strings.Replace(managedServiceProviderConfigBody, `"patch":{"supported":false}`, `"patch":{"supported":true}`, 1))
				charges = 1
			case "wrong-bulk":
				f.executor.response.Body = []byte(strings.Replace(managedServiceProviderConfigBody, `"maxOperations":0`, `"maxOperations":1`, 1))
				charges = 1
			case "wrong-page-max":
				f.executor.response.Body = []byte(strings.Replace(managedServiceProviderConfigBody, `"maxResults":17`, `"maxResults":18`, 1))
				charges = 1
			case "wrong-auth":
				f.executor.response.Body = []byte(strings.Replace(managedServiceProviderConfigBody, `"type":"oauthbearertoken"`, `"type":"httpbasic"`, 1))
				charges = 1
			case "empty":
				f.executor.response.Body, charges = nil, 1
			}
			handler, _ := f.router(t)
			w := managedServe(handler, protocolRequest(http.MethodGet, providerConfigPath, ""))
			assertProtocolError(t, w, want)
			if f.executor.calls != 1 || f.base.backend.calls != charges || w.Header().Get("ETag") != "" || w.Header().Get("Location") != "" || w.Header().Get("Set-Cookie") != "" || strings.Contains(w.Body.String(), "authenticationSchemes") || strings.Contains(w.Body.String(), "private native diagnostic") {
				t.Fatal("denied or incorrect capability projection escaped the native disclosure boundary")
			}
			if mode == "limited" && w.Header().Get("Retry-After") != "3" || mode == "auth" && w.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Fatal("capability denial lost protocol retry or bearer challenge metadata")
			}
		})
	}
}
