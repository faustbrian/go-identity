package scimhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	scim "github.com/faustbrian/go-scim"
)

const managedGroupAndUserDeleteBulkBody = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"DELETE","path":"/Users/synthetic-user","version":"\"original-user\""},{"method":"POST","path":"/Groups","bulkId":"synthetic-group","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Synthetic Group"}}]}`
const managedGroupAndUserDeleteBulkResponse = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkResponse"],"Operations":[{"method":"DELETE","status":"204"},{"method":"POST","bulkId":"synthetic-group","status":"201","location":"https://tenant.example/scim/v2/Groups/synthetic-group","version":"\"created-group\""}]}`

// The native port is the only doubled boundary. Native parser, graph and
// durable-result semantics are proved by the native owner's contract tests.
type managedGroupAndUserDeleteBulkExecutor struct {
	*managedGroupBulkExecutor
	selectedCalls int
	groupCalls    int
	deadline      time.Time
	resultOnError bool
}

func (e *managedGroupAndUserDeleteBulkExecutor) ExecuteManagedGroupBulkProtocol(context.Context, identity.TenantID, scim.BulkRequest, scim.ProtocolAdmission) ([]byte, error) {
	e.groupCalls++
	return nil, scim.NewError(501, "")
}

func (e *managedGroupAndUserDeleteBulkExecutor) ExecuteManagedGroupAndUserDeleteBulkProtocol(ctx context.Context, tenant identity.TenantID, request scim.BulkRequest, admit scim.ProtocolAdmission) ([]byte, error) {
	e.selectedCalls++
	e.deadline, _ = ctx.Deadline()
	if e.resultOnError {
		return []byte(managedGroupAndUserDeleteBulkResponse), errors.New("synthetic-native-unavailable")
	}
	return e.managedGroupBulkExecutor.ExecuteManagedGroupBulkProtocol(ctx, tenant, request, admit)
}

func managedGroupAndUserDeleteBulkConfig() (protocolFixture, *managedGroupAndUserDeleteBulkExecutor, scimhttp.ManagedGroupAndUserDeleteBulkConfig) {
	base := newManagedGroupBulkBase()
	executor := &managedGroupAndUserDeleteBulkExecutor{managedGroupBulkExecutor: &managedGroupBulkExecutor{
		protocolExecutor: base.executor, result: []byte(managedGroupAndUserDeleteBulkResponse),
	}}
	return base, executor, scimhttp.ManagedGroupAndUserDeleteBulkConfig{
		Network: base.config.Network, Executor: executor, Rate: base.config.Rate,
		Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy(), MaximumDuration: time.Second,
	}
}

func managedGroupAndUserDeleteBulkRouter(t *testing.T, config scimhttp.ManagedGroupAndUserDeleteBulkConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	feature, err := scimhttp.NewManagedGroupAndUserDeleteBulkFeature(config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return protocolRouter(t, config.Network, operations)
}

func TestManagedGroupAndUserDeleteBulkSelectsNativePortAndPreservesOriginalInput(t *testing.T) {
	base, executor, config := managedGroupAndUserDeleteBulkConfig()
	handler, document := managedGroupAndUserDeleteBulkRouter(t, config)
	if executor.selectedCalls != 0 || base.backend.calls != 0 {
		t.Fatal("construction performed native or quota IO")
	}
	selected := document.Operations()
	if len(selected) != 1 || selected[0].Record.OperationID != "identity.scim.bulk" || selected[0].Route.Method != http.MethodPost || selected[0].Route.Path != bulkPath {
		t.Fatal("explicit profile must select only the canonical Bulk POST")
	}
	for _, key := range []string{"", "synthetic-original-bulk-key"} {
		request := protocolRequest(http.MethodPost, bulkPath, managedGroupAndUserDeleteBulkBody)
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response := serveProtocol(handler, request)
		if response.Code != http.StatusOK || response.Body.String() != managedGroupAndUserDeleteBulkResponse || response.Header().Get("Content-Type") != "application/scim+json" || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Set-Cookie") != "" {
			t.Fatalf("complete native response changed: %d %s", response.Code, response.Body.String())
		}
		if executor.tenant != executor.client.TenantID || executor.request.Credential.Token() != syntheticBearer || string(executor.request.Body) != managedGroupAndUserDeleteBulkBody {
			t.Fatal("actual tenant, bearer or bounded original body changed")
		}
		if key == "" {
			if executor.request.IdempotencyKey != nil {
				t.Fatal("transport allocated an absent optional key")
			}
		} else {
			original, err := identity.NewIdempotencyKey([]byte(key))
			if err != nil || executor.request.IdempotencyKey == nil {
				t.Fatal("transport lost the optional original key")
			}
			want, _ := original.Digest([32]byte{2})
			got, err := executor.request.IdempotencyKey.Digest([32]byte{2})
			if err != nil || got != want {
				t.Fatal("transport replaced the original key")
			}
		}
	}
	if executor.selectedCalls != 2 || executor.groupCalls != 0 || base.backend.calls != 2 || len(base.backend.last.Requests) != 3 {
		t.Fatal("explicit native selection or shared atomic protocol admission changed")
	}
	if executor.deadline.IsZero() || time.Until(executor.deadline) > config.MaximumDuration {
		t.Fatal("native call was not bounded by the configured request duration")
	}
}

func TestManagedGroupAndUserDeleteBulkPreservesNativeDenialAndWithholdsIncompleteResults(t *testing.T) {
	for _, mode := range []string{"auth", "profile", "foreign-tenant", "limited", "unavailable", "skip", "double", "ignore", "empty", "oversized", "result-and-error"} {
		t.Run(mode, func(t *testing.T) {
			base, executor, config := managedGroupAndUserDeleteBulkConfig()
			want, charges := 503, 0
			switch mode {
			case "auth":
				executor.err, want = scim.NewError(401, ""), 401
			case "profile":
				executor.err, want = scim.NewError(501, ""), 501
			case "foreign-tenant":
				executor.client.TenantID, want = "other-tenant", 403
			case "limited":
				base.backend.limited, want, charges = true, 429, 1
			case "unavailable":
				base.backend.unavailable, charges = true, 1
			case "skip":
				executor.mode = mode
			case "double":
				executor.mode, charges = mode, 1
			case "ignore":
				executor.mode, base.backend.limited, charges = mode, true, 1
			case "empty":
				executor.result, charges = []byte{}, 1
			case "oversized":
				executor.result, charges = []byte(strings.Repeat(" ", config.Response.MaxBytes+1)), 1
			case "result-and-error":
				executor.resultOnError = true
			}
			handler, _ := managedGroupAndUserDeleteBulkRouter(t, config)
			response := serveProtocol(handler, protocolRequest(http.MethodPost, bulkPath, managedGroupAndUserDeleteBulkBody))
			assertProtocolError(t, response, want)
			if executor.selectedCalls != 1 || executor.groupCalls != 0 || base.backend.calls != charges || strings.Contains(response.Body.String(), "synthetic-native-unavailable") {
				t.Fatal("native denial, selected port, quota or redacted failure changed")
			}
		})
	}
}

func TestManagedGroupAndUserDeleteBulkRejectsUnsupportedEnvelopeBeforeNativeWork(t *testing.T) {
	for _, mode := range []string{"missing-bearer", "cookie-only", "query", "media", "encoding", "conditional", "trailer"} {
		t.Run(mode, func(t *testing.T) {
			base, executor, config := managedGroupAndUserDeleteBulkConfig()
			request := protocolRequest(http.MethodPost, bulkPath, managedGroupAndUserDeleteBulkBody)
			want := 400
			switch mode {
			case "missing-bearer", "cookie-only":
				request.Header.Del("Authorization")
				if mode == "cookie-only" {
					request.AddCookie(&http.Cookie{Name: "session", Value: syntheticBearer})
				}
				want = 401
			case "query":
				request.URL.RawQuery = "count=1"
				request.RequestURI = request.URL.RequestURI()
			case "media":
				request.Header.Set("Content-Type", "application/json")
				want = 415
			case "encoding":
				request.Header.Set("Content-Encoding", "gzip")
				want = 415
			case "conditional":
				request.Header.Set("If-Match", `"original"`)
			case "trailer":
				request.Trailer = http.Header{"X-Synthetic": []string{"unused"}}
			}
			handler, _ := managedGroupAndUserDeleteBulkRouter(t, config)
			response := serveProtocol(handler, request)
			if mode == "trailer" {
				// NetworkResolver rejects existing trailers before SCIM dispatch;
				// the shared router owns that unchanged JSON envelope denial.
				if response.Code != want || response.Header().Get("Content-Type") != "application/json" || response.Body.String() != "{\"error\":\"invalid_request\"}\n" {
					t.Fatalf("outer envelope denial = %d %q %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
				}
			} else {
				assertProtocolError(t, response, want)
			}
			if executor.selectedCalls != 0 || base.backend.calls != 0 {
				t.Fatal("unsupported envelope reached native work or quota admission")
			}
		})
	}
}

func TestManagedGroupAndUserDeleteBulkBoundsInputBeforeNativeWork(t *testing.T) {
	for _, limit := range []string{"raw", "decoded"} {
		t.Run(limit, func(t *testing.T) {
			base, executor, config := managedGroupAndUserDeleteBulkConfig()
			config.Request.MaxPayloadBytes, config.Request.MaxOperationBytes = 16384, 4096
			config.Network.Limits.MaximumBodyBytes, config.Network.Limits.MaximumDecodedBytes = 32768, 32768
			if limit == "raw" {
				config.Network.Limits.MaximumBodyBytes = 16384
			} else {
				config.Network.Limits.MaximumDecodedBytes = 16384
			}
			handler, _ := managedGroupAndUserDeleteBulkRouter(t, config)
			response := serveProtocol(handler, protocolRequest(http.MethodPost, bulkPath, managedGroupAndUserDeleteBulkBody+strings.Repeat(" ", 16384)))
			assertProtocolError(t, response, http.StatusRequestEntityTooLarge)
			if executor.selectedCalls != 0 || base.backend.calls != 0 {
				t.Fatal("oversized body reached native work or quota admission")
			}
		})
	}
}

func TestManagedGroupAndUserDeleteBulkRejectsInvalidConfigAndRedactsCustody(t *testing.T) {
	for _, mode := range []string{"nil", "typed-nil", "no-tenant", "duration", "request", "response", "raw-cap", "decoded-cap", "rate"} {
		t.Run(mode, func(t *testing.T) {
			base, executor, config := managedGroupAndUserDeleteBulkConfig()
			switch mode {
			case "nil":
				config.Executor = nil
			case "typed-nil":
				config.Executor = (*managedGroupAndUserDeleteBulkExecutor)(nil)
			case "no-tenant":
				config.Network.TenantHosts = nil
			case "duration":
				config.MaximumDuration = 0
			case "request":
				config.Request = scim.BulkPolicy{}
			case "response":
				config.Response = scim.BulkResponsePolicy{}
			case "raw-cap":
				config.Network.Limits.MaximumBodyBytes--
			case "decoded-cap":
				config.Network.Limits.MaximumDecodedBytes--
			case "rate":
				config.Rate = scimhttp.ProtocolRateConfig{}
			}
			if _, err := scimhttp.NewManagedGroupAndUserDeleteBulkFeature(config); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatalf("invalid configuration = %v, want invalid input", err)
			}
			if executor.selectedCalls != 0 || base.backend.calls != 0 {
				t.Fatal("invalid construction performed native or quota IO")
			}
			if got := fmt.Sprintf("%+v", config); got != "scimhttp.ManagedGroupAndUserDeleteBulkConfig(redacted)" {
				t.Fatalf("configuration exposed custody: %s", got)
			}
			if _, err := json.Marshal(config); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("configuration allowed implicit JSON export")
			}
			if _, err := config.MarshalText(); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("configuration allowed implicit text export")
			}
		})
	}
}

func TestManagedGroupAndUserDeleteBulkWireRestrictsUserMethodsWithoutChangingGroupProfile(t *testing.T) {
	_, _, config := managedGroupAndUserDeleteBulkConfig()
	_, document := managedGroupAndUserDeleteBulkRouter(t, config)
	var wire struct {
		Paths map[string]struct {
			Post struct {
				Description string `json:"description"`
				RequestBody struct {
					Content map[string]struct {
						Schema json.RawMessage `json:"schema"`
					} `json:"content"`
				} `json:"requestBody"`
			} `json:"post"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(document.JSON(), &wire); err != nil {
		t.Fatal(err)
	}
	operation := wire.Paths[bulkPath].Post
	if !strings.Contains(operation.Description, "acyclic User DELETE") || !strings.Contains(operation.Description, "User POST, PUT and PATCH are not supported") {
		t.Fatal("wire did not describe the exact selected native methods")
	}
	schema := operation.RequestBody.Content["application/scim+json"].Schema
	validateManagedDiscoverySchema(t, schema, []byte(managedGroupAndUserDeleteBulkBody), true)
	for _, method := range []string{"POST", "PUT", "PATCH"} {
		body := strings.Replace(managedGroupAndUserDeleteBulkBody, `"method":"DELETE"`, `"method":"`+method+`"`, 1)
		validateManagedDiscoverySchema(t, schema, []byte(body), false)
	}
	_, executor, _ := managedGroupAndUserDeleteBulkConfig()
	_, groupDocument := managedGroupBulkRouter(t, scimhttp.ManagedGroupBulkConfig{
		Network: config.Network, Executor: executor, Rate: config.Rate,
		Request: config.Request, Response: config.Response, MaximumDuration: config.MaximumDuration,
	})
	if !strings.Contains(string(groupDocument.JSON()), "Group-only") || strings.Contains(string(groupDocument.JSON()), "acyclic User DELETE") {
		t.Fatal("existing Group-only wire changed to the new profile")
	}
}
