package scimhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	jsonschema "github.com/faustbrian/go-json-schema/v2"
	scim "github.com/faustbrian/go-scim"
)

const bulkOnlyConfigBody = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],"patch":{"supported":true},"bulk":{"supported":true,"maxOperations":27,"maxPayloadSize":32768},"filter":{"supported":false,"maxResults":17},"changePassword":{"supported":false},"sort":{"supported":false},"etag":{"supported":true},"authenticationSchemes":[{"type":"oauthbearertoken","name":"OAuth Bearer Token","description":"Scoped bearer token","specUri":"https://www.rfc-editor.org/rfc/rfc6750","primary":true}]}`

// Keep the legacy executor intact: the new selection must use its distinct
// native discovery boundary, not the embedded combined-profile method.
type bulkOnlyExecutor struct {
	*protocolExecutor
	pageMax   int
	onlyCalls int
	response  scim.Response
	err       error
	mode      string
}

func (e *bulkOnlyExecutor) BulkDiscoveryPageMax() int { return e.pageMax }

func (e *bulkOnlyExecutor) ReadBulkOnlyServiceProviderConfig(ctx context.Context, credential authentication.BearerCredential, admit scim.ProtocolAdmission) (scim.Response, error) {
	e.onlyCalls++
	e.configCredential = credential
	if e.err != nil {
		return scim.Response{}, e.err
	}
	if e.mode != "skip" {
		if err := admit(ctx, e.client); err != nil && e.mode != "ignore" {
			return scim.Response{}, err
		}
	}
	if e.mode == "double" {
		if err := admit(ctx, e.client); err != nil {
			return scim.Response{}, err
		}
	}
	return e.response, nil
}

func newBulkOnlyFixture() (scimhttp.BulkOnlyFeatureConfig, *bulkOnlyExecutor, *strictProtocolBackend) {
	base := newProtocolFixture()
	base.executor.policy = scim.BulkPolicy{MaxOperations: 27, MaxPayloadBytes: 32768, MaxOperationBytes: 4096}
	executor := &bulkOnlyExecutor{
		protocolExecutor: base.executor, pageMax: 17,
		response: scim.Response{Status: http.StatusOK, ContentType: "application/scim+json", Body: []byte(bulkOnlyConfigBody)},
	}
	return scimhttp.BulkOnlyFeatureConfig{
		Network: base.config.Network, Executor: executor, Rate: base.config.Rate, MaximumDuration: time.Second,
	}, executor, base.backend
}

func bulkOnlyRouter(t *testing.T, config scimhttp.BulkOnlyFeatureConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	feature, err := scimhttp.NewBulkOnlyFeature(config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return protocolRouter(t, config.Network, operations)
}

func bulkOnlyInvalidDocuments() []struct{ name, body string } {
	return []struct{ name, body string }{
		{"patch", strings.Replace(bulkOnlyConfigBody, `"patch":{"supported":true}`, `"patch":{"supported":false}`, 1)},
		{"bulk", strings.Replace(bulkOnlyConfigBody, `"bulk":{"supported":true`, `"bulk":{"supported":false`, 1)},
		{"operations", strings.Replace(bulkOnlyConfigBody, `"maxOperations":27`, `"maxOperations":28`, 1)},
		{"payload", strings.Replace(bulkOnlyConfigBody, `"maxPayloadSize":32768`, `"maxPayloadSize":32769`, 1)},
		{"filter", strings.Replace(bulkOnlyConfigBody, `"filter":{"supported":false`, `"filter":{"supported":true`, 1)},
		{"page-max", strings.Replace(bulkOnlyConfigBody, `"maxResults":17`, `"maxResults":18`, 1)},
		{"default-page-max", strings.Replace(bulkOnlyConfigBody, `"maxResults":17`, `"maxResults":1000`, 1)},
		{"password", strings.Replace(bulkOnlyConfigBody, `"changePassword":{"supported":false}`, `"changePassword":{"supported":true}`, 1)},
		{"sort", strings.Replace(bulkOnlyConfigBody, `"sort":{"supported":false}`, `"sort":{"supported":true}`, 1)},
		{"etag", strings.Replace(bulkOnlyConfigBody, `"etag":{"supported":true}`, `"etag":{"supported":false}`, 1)},
		{"authentication", strings.Replace(bulkOnlyConfigBody, `"type":"oauthbearertoken"`, `"type":"httpbasic"`, 1)},
		{"primary", strings.Replace(bulkOnlyConfigBody, `"primary":true`, `"primary":false`, 1)},
		{"unknown-top-level", strings.Replace(bulkOnlyConfigBody, `{"schemas":`, `{"extra":true,"schemas":`, 1)},
		{"unknown-flag-field", strings.Replace(bulkOnlyConfigBody, `"patch":{"supported":true}`, `"patch":{"supported":true,"extra":true}`, 1)},
		{"unknown-bulk-field", strings.Replace(bulkOnlyConfigBody, `"maxOperations":27`, `"extra":true,"maxOperations":27`, 1)},
		{"unknown-filter-field", strings.Replace(bulkOnlyConfigBody, `"maxResults":17`, `"extra":true,"maxResults":17`, 1)},
		{"unknown-authentication-field", strings.Replace(bulkOnlyConfigBody, `"primary":true`, `"primary":true,"extra":true`, 1)},
		{"missing-etag", strings.Replace(bulkOnlyConfigBody, `"etag":{"supported":true},`, "", 1)},
		{"empty-object", `{}`},
		{"null", `null`},
	}
}

func TestBulkOnlyFeatureRoutesAndDiscoveryMatchEffectiveCapabilities(t *testing.T) {
	config, executor, backend := newBulkOnlyFixture()
	handler, document := bulkOnlyRouter(t, config)
	if executor.bulkCalls != 0 || executor.configCalls != 0 || executor.onlyCalls != 0 || backend.calls != 0 {
		t.Fatal("construction executed native work or protocol admission")
	}
	operations := document.Operations()
	if len(operations) != 2 || operations[0].Record.OperationID != "identity.scim.bulk" || operations[0].Route.Method != http.MethodPost || operations[0].Route.Path != bulkPath || operations[1].Record.OperationID != "identity.scim.service-provider-config" || operations[1].Route.Method != http.MethodGet || operations[1].Route.Path != providerConfigPath {
		t.Fatal("Bulk-only selection must expose the same two canonical Bulk and discovery operations")
	}
	for _, operation := range operations {
		if operation.Record.RatePolicy != "rate.protocol" {
			t.Fatal("Bulk-only operation changed the shared protocol rate policy")
		}
	}
	bulk := serveProtocol(handler, protocolRequest(http.MethodPost, bulkPath, bulkRequestBody))
	if bulk.Code != http.StatusOK || bulk.Body.String() != bulkResponseBody || executor.bulkCalls != 1 || string(executor.request.Body) != bulkRequestBody || executor.request.Credential.Token() != syntheticBearer || backend.calls != 1 {
		t.Fatal("Bulk-only selection changed native Bulk input, output or admission")
	}
	discovery := serveProtocol(handler, protocolRequest(http.MethodGet, providerConfigPath, ""))
	if discovery.Code != http.StatusOK || discovery.Body.String() != bulkOnlyConfigBody || executor.configCredential.Token() != syntheticBearer || executor.onlyCalls != 1 || executor.configCalls != 0 {
		t.Fatal("Bulk-only discovery did not preserve the authorized native body and distinct execution path")
	}
	if discovery.Header().Get("Content-Type") != "application/scim+json" || discovery.Header().Get("Cache-Control") != "no-store" || discovery.Header().Get("ETag") != "" || discovery.Header().Get("Location") != "" || discovery.Header().Get("Set-Cookie") != "" {
		t.Fatal("discovery changed protocol media or disclosed resource/session metadata")
	}
	if backend.calls != 2 || len(backend.last.Requests) != 3 {
		t.Fatal("discovery did not consume exactly one shared atomic admission")
	}
	for bucket, limit := range []uint64{120, 240, 600} {
		request := backend.last.Requests[bucket]
		if request.Policy.Limit() != limit || request.Policy.Period() != time.Minute || request.Cost != 1 {
			t.Fatal("discovery changed the shared quota dimensions")
		}
	}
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
	if len(wire.Paths) != 2 || len(wire.Paths[bulkPath]) != 1 || wire.Paths[bulkPath]["post"].OperationID != "identity.scim.bulk" || len(wire.Paths[providerConfigPath]) != 1 || operation.OperationID != "identity.scim.service-provider-config" || len(operation.Parameters) != 0 || len(operation.RequestBody) != 0 || len(operation.Security) != 1 || len(operation.Security[0]) != 1 {
		t.Fatal("Bulk-only OpenAPI differs from the two mounted operations or bodyless bearer discovery")
	}
	for name := range operation.Security[0] {
		if scheme := wire.Components.SecuritySchemes[name]; scheme.Type != "http" || scheme.Scheme != "bearer" {
			t.Fatal("discovery OpenAPI does not require the native bearer")
		}
	}
	definition := operation.Responses["200"].Content["application/scim+json"].Schema
	compiler, err := jsonschema.NewCompiler()
	if err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(t.Context(), definition)
	if err != nil {
		t.Fatal(err)
	}
	result, err := schema.Validate(t.Context(), discovery.Body.Bytes())
	if err != nil || !result.Valid {
		t.Fatal("OpenAPI rejected the exact authorized Bulk-only response", err)
	}
	for _, invalid := range bulkOnlyInvalidDocuments() {
		t.Run("wire/"+invalid.name, func(t *testing.T) {
			result, err := schema.Validate(t.Context(), []byte(invalid.body))
			if err != nil || result.Valid {
				t.Fatal("Bulk-only success schema accepted a mismatched or non-closed capability document", err)
			}
		})
	}
}

func TestBulkOnlyFeatureRejectsInvalidLimitsAndWithholdsUnapprovedDiscovery(t *testing.T) {
	for _, mode := range []string{"zero-page-max", "negative-page-max", "oversized-page-max", "operations", "payload", "operation-bytes", "duration"} {
		t.Run("configuration/"+mode, func(t *testing.T) {
			config, executor, backend := newBulkOnlyFixture()
			switch mode {
			case "zero-page-max":
				executor.pageMax = 0
			case "negative-page-max":
				executor.pageMax = -1
			case "oversized-page-max":
				executor.pageMax = scim.DefaultLimits().PageMax + 1
			case "operations":
				executor.policy.MaxOperations = 0
			case "payload":
				executor.policy.MaxPayloadBytes = 16383
			case "operation-bytes":
				executor.policy.MaxOperationBytes = executor.policy.MaxPayloadBytes + 1
			case "duration":
				config.MaximumDuration = 0
			}
			if _, err := scimhttp.NewBulkOnlyFeature(config); !errors.Is(err, identityhttp.ErrInvalidInput) || executor.bulkCalls != 0 || executor.configCalls != 0 || executor.onlyCalls != 0 || backend.calls != 0 {
				t.Fatal("invalid effective limits accepted or performed native/quota work")
			}
		})
	}
	for _, mode := range []string{"auth", "policy", "foreign-tenant", "limited", "unavailable", "skip", "double", "ignore", "status", "media"} {
		t.Run("disclosure/"+mode, func(t *testing.T) {
			config, executor, backend := newBulkOnlyFixture()
			want, charges := http.StatusServiceUnavailable, 0
			switch mode {
			case "auth":
				executor.err, want = scim.NewError(401, ""), 401
			case "policy":
				executor.err, want = scim.NewError(403, ""), 403
			case "foreign-tenant":
				executor.client.TenantID, want = "other-tenant", 403
			case "limited":
				backend.limited, want, charges = true, 429, 1
			case "unavailable":
				backend.unavailable, charges = true, 1
			case "skip":
				executor.mode = mode
			case "double":
				executor.mode, charges = mode, 1
			case "ignore":
				executor.mode, backend.limited, charges = mode, true, 1
			case "status":
				executor.response.Status, charges = 201, 1
			case "media":
				executor.response.ContentType, charges = "application/json", 1
			}
			handler, _ := bulkOnlyRouter(t, config)
			response := serveProtocol(handler, protocolRequest(http.MethodGet, providerConfigPath, ""))
			assertProtocolError(t, response, want)
			if executor.onlyCalls != 1 || executor.configCalls != 0 || executor.bulkCalls != 0 || backend.calls != charges || strings.Contains(response.Body.String(), "authenticationSchemes") {
				t.Fatal("unapproved capability output escaped or used legacy discovery/admission")
			}
		})
	}
	for _, invalid := range bulkOnlyInvalidDocuments() {
		t.Run("native/"+invalid.name, func(t *testing.T) {
			config, executor, backend := newBulkOnlyFixture()
			executor.response.Body = []byte(invalid.body)
			handler, _ := bulkOnlyRouter(t, config)
			response := serveProtocol(handler, protocolRequest(http.MethodGet, providerConfigPath, ""))
			assertProtocolError(t, response, http.StatusServiceUnavailable)
			if executor.onlyCalls != 1 || executor.configCalls != 0 || backend.calls != 1 || strings.Contains(response.Body.String(), "authenticationSchemes") {
				t.Fatal("incorrect native capability projection was disclosed or bypassed the shared gate")
			}
		})
	}
}
