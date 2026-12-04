package scimhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	scim "github.com/faustbrian/go-scim"
)

const managedBulkUserCreateBody = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Users","bulkId":"synthetic-user","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"synthetic-user@example.test","active":true}},{"method":"POST","path":"/Groups","bulkId":"synthetic-group","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Synthetic Group","members":[{"value":"bulkId:synthetic-user","type":"User"}]}}]}`
const managedBulkUserCreateResponse = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkResponse"],"Operations":[{"method":"POST","bulkId":"synthetic-user","status":"201","location":"https://directory.example/scim/v2/Users/synthetic-user","version":"\"created-user\""},{"method":"POST","bulkId":"synthetic-group","status":"201","location":"https://directory.example/scim/v2/Groups/synthetic-group","version":"\"created-group\""}]}`

type managedBulkUserCreateExecutor struct {
	*managedGroupAndUserDeleteBulkExecutor
	managedCalls int
}

func (e *managedBulkUserCreateExecutor) ExecuteManagedBulkProtocol(ctx context.Context, tenant identity.TenantID, request scim.BulkRequest, admit scim.ProtocolAdmission) ([]byte, error) {
	e.managedCalls++
	return e.managedGroupBulkExecutor.ExecuteManagedGroupBulkProtocol(ctx, tenant, request, admit)
}

func managedBulkUserCreateConfig() (protocolFixture, *managedBulkUserCreateExecutor, scimhttp.ManagedBulkConfig) {
	base, existing, config := managedGroupAndUserDeleteBulkConfig()
	executor := &managedBulkUserCreateExecutor{managedGroupAndUserDeleteBulkExecutor: existing}
	executor.result = []byte(managedBulkUserCreateResponse)
	return base, executor, scimhttp.ManagedBulkConfig{
		Network: config.Network, Executor: executor, Rate: config.Rate,
		Request: config.Request, Response: config.Response, MaximumDuration: config.MaximumDuration, UserCreate: true,
	}
}

func managedBulkUserCreateRouter(t *testing.T, config scimhttp.ManagedBulkConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	feature, err := scimhttp.NewManagedBulkFeature(config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return protocolRouter(t, config.Network, operations)
}

func TestManagedBulkUserCreateSelectsExplicitNativePortAndPreservesOriginalRequest(t *testing.T) {
	base, executor, config := managedBulkUserCreateConfig()
	handler, document := managedBulkUserCreateRouter(t, config)
	if executor.managedCalls != 0 || base.backend.calls != 0 {
		t.Fatal("construction performed native or quota IO")
	}
	selected := document.Operations()
	if len(selected) != 1 || selected[0].Record.OperationID != "identity.scim.bulk" || selected[0].Route.Method != http.MethodPost || selected[0].Route.Path != bulkPath {
		t.Fatal("managed Bulk must select only the canonical Bulk POST")
	}
	for _, key := range []string{"", "synthetic-user-create-bulk-key"} {
		request := protocolRequest(http.MethodPost, bulkPath, managedBulkUserCreateBody)
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response := serveProtocol(handler, request)
		if response.Code != http.StatusOK || response.Body.String() != managedBulkUserCreateResponse || response.Header().Get("Content-Type") != "application/scim+json" || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Set-Cookie") != "" {
			t.Fatalf("complete native response changed: %d %s", response.Code, response.Body.String())
		}
		if executor.tenant != executor.client.TenantID || executor.request.Credential.Token() != syntheticBearer || string(executor.request.Body) != managedBulkUserCreateBody {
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
	if executor.managedCalls != 2 || executor.selectedCalls != 0 || executor.groupCalls != 0 || base.backend.calls != 2 || len(base.backend.last.Requests) != 3 {
		t.Fatal("explicit native port or shared atomic protocol admission changed")
	}
}

func TestManagedBulkUserCreateWireSelectsCreateAndDeleteIndependently(t *testing.T) {
	for _, create := range []bool{false, true} {
		for _, remove := range []bool{false, true} {
			t.Run(fmt.Sprintf("create-%t-delete-%t", create, remove), func(t *testing.T) {
				_, _, config := managedBulkUserCreateConfig()
				config.UserCreate, config.UserDelete = create, remove
				_, document := managedBulkUserCreateRouter(t, config)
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
				if !strings.Contains(operation.Description, "ExecuteManagedBulkProtocol") || !strings.Contains(operation.Description, "User PUT, PATCH and cycles are unsupported") {
					t.Fatal("wire omitted explicit native selection or unsupported User variants")
				}
				schema := operation.RequestBody.Content["application/scim+json"].Schema
				validateManagedDiscoverySchema(t, schema, []byte(managedGroupBulkBody), true)
				validateManagedDiscoverySchema(t, schema, []byte(managedBulkUserCreateBody), create)
				validateManagedDiscoverySchema(t, schema, []byte(managedGroupAndUserDeleteBulkBody), remove)
				for _, child := range []string{
					`{"method":"POST","path":"/Users/synthetic-user","bulkId":"created-user","data":{}}`,
					`{"method":"POST","path":"/Users","data":{}}`,
					`{"method":"POST","path":"/Users","bulkId":"created-user"}`,
					`{"method":"POST","path":"/Users","bulkId":"created-user","data":{},"version":"\"old\""}`,
					`{"method":"PUT","path":"/Users/synthetic-user","data":{}}`,
					`{"method":"PATCH","path":"/Users/synthetic-user","data":{}}`,
				} {
					body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[` + child + `]}`
					validateManagedDiscoverySchema(t, schema, []byte(body), false)
				}
			})
		}
	}
}

func TestManagedBulkUserCreatePreservesNativeDenialsAndAdmissionBounds(t *testing.T) {
	for _, mode := range []string{"auth", "profile", "foreign-tenant", "limited", "skip", "double", "empty", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			base, executor, config := managedBulkUserCreateConfig()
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
			case "skip":
				executor.mode = mode
			case "double":
				executor.mode, charges = mode, 1
			case "empty":
				executor.result, charges = []byte{}, 1
			case "oversized":
				executor.result, charges = []byte(strings.Repeat(" ", config.Response.MaxBytes+1)), 1
			}
			handler, _ := managedBulkUserCreateRouter(t, config)
			response := serveProtocol(handler, protocolRequest(http.MethodPost, bulkPath, managedBulkUserCreateBody))
			assertProtocolError(t, response, want)
			if executor.managedCalls != 1 || executor.selectedCalls != 0 || executor.groupCalls != 0 || base.backend.calls != charges {
				t.Fatal("native denial, explicit port or shared quota changed")
			}
		})
	}
}

func TestManagedBulkUserCreateBoundsInputAndRetainsBearerEnvelope(t *testing.T) {
	for _, mode := range []string{"body-limit", "missing-bearer", "conditional"} {
		t.Run(mode, func(t *testing.T) {
			base, executor, config := managedBulkUserCreateConfig()
			request := protocolRequest(http.MethodPost, bulkPath, managedBulkUserCreateBody)
			want := http.StatusBadRequest
			switch mode {
			case "body-limit":
				config.Request.MaxPayloadBytes, config.Request.MaxOperationBytes = 16384, 4096
				request = protocolRequest(http.MethodPost, bulkPath, managedBulkUserCreateBody+strings.Repeat(" ", 16384))
				want = http.StatusRequestEntityTooLarge
			case "missing-bearer":
				request.Header.Del("Authorization")
				want = http.StatusUnauthorized
			case "conditional":
				request.Header.Set("If-Match", `"original"`)
			}
			handler, _ := managedBulkUserCreateRouter(t, config)
			assertProtocolError(t, serveProtocol(handler, request), want)
			if executor.managedCalls != 0 || base.backend.calls != 0 {
				t.Fatal("unsupported envelope reached native work or quota admission")
			}
		})
	}
}

func TestManagedBulkUserCreateRejectsInvalidConfigurationAndRedactsCustody(t *testing.T) {
	for _, mode := range []string{"nil", "typed-nil", "no-tenant", "duration", "request", "response", "raw-cap", "decoded-cap", "rate"} {
		t.Run(mode, func(t *testing.T) {
			base, executor, config := managedBulkUserCreateConfig()
			switch mode {
			case "nil":
				config.Executor = nil
			case "typed-nil":
				config.Executor = (*managedBulkUserCreateExecutor)(nil)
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
			if _, err := scimhttp.NewManagedBulkFeature(config); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatalf("invalid configuration = %v, want invalid input", err)
			}
			if executor.managedCalls != 0 || base.backend.calls != 0 {
				t.Fatal("invalid construction performed native or quota IO")
			}
			if got := fmt.Sprintf("%+v", config); got != "scimhttp.ManagedBulkConfig(redacted)" {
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
