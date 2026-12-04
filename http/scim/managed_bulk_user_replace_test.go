package scimhttp_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
)

const managedBulkUserReplaceBody = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"PUT","path":"/Users/AAAAAAAAAAAAAAAAAAAAAQ","version":"\"original-user:7\"","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"replacement@example.test","active":false}}]}`
const managedBulkUserReplaceResponse = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkResponse"],"Operations":[{"method":"PUT","status":"200","location":"https://directory.example/scim/v2/Users/AAAAAAAAAAAAAAAAAAAAAQ","version":"\"replaced-user:8\""}]}`

func managedBulkUserReplaceRouter(t *testing.T, config scimhttp.ManagedBulkConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	feature, err := scimhttp.NewManagedBulkWithUserReplaceFeature(config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return protocolRouter(t, config.Network, operations)
}

func managedBulkUserReplaceWire(t *testing.T, document identityhttp.OpenAPIDocument) (json.RawMessage, string) {
	t.Helper()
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
	return operation.RequestBody.Content["application/scim+json"].Schema, operation.Description
}

func TestManagedBulkUserReplaceRequiresExplicitSelectionAndCompleteConditionalData(t *testing.T) {
	for _, create := range []bool{false, true} {
		for _, remove := range []bool{false, true} {
			t.Run(fmt.Sprintf("create-%t-delete-%t", create, remove), func(t *testing.T) {
				_, _, config := managedBulkUserCreateConfig()
				config.UserCreate, config.UserDelete = create, remove
				_, original := managedBulkUserCreateRouter(t, config)
				originalSchema, _ := managedBulkUserReplaceWire(t, original)
				validateManagedDiscoverySchema(t, originalSchema, []byte(managedBulkUserReplaceBody), false)

				_, selected := managedBulkUserReplaceRouter(t, config)
				schema, description := managedBulkUserReplaceWire(t, selected)
				validateManagedDiscoverySchema(t, schema, []byte(managedBulkUserReplaceBody), true)
				validateManagedDiscoverySchema(t, schema, []byte(managedGroupBulkBody), true)
				validateManagedDiscoverySchema(t, schema, []byte(managedBulkUserCreateBody), create)
				validateManagedDiscoverySchema(t, schema, []byte(managedGroupAndUserDeleteBulkBody), remove)
				if !strings.Contains(description, "ExecuteManagedBulkProtocol") || !strings.Contains(description, "User PATCH and cycles are unsupported") {
					t.Fatal("selected wire omitted native ownership or unavailable User variants")
				}
				for name, body := range map[string]string{
					"missing-version":   strings.Replace(managedBulkUserReplaceBody, `,"version":"\"original-user:7\""`, "", 1),
					"weak-version":      strings.Replace(managedBulkUserReplaceBody, `\"original-user:7\"`, `W/\"original-user:7\"`, 1),
					"unquoted-version":  strings.Replace(managedBulkUserReplaceBody, `\"original-user:7\"`, `original-user:7`, 1),
					"missing-data":      strings.Replace(managedBulkUserReplaceBody, `,"data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"replacement@example.test","active":false}`, "", 1),
					"missing-user-name": strings.Replace(managedBulkUserReplaceBody, `,"userName":"replacement@example.test"`, "", 1),
					"missing-schemas":   strings.Replace(managedBulkUserReplaceBody, `"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],`, "", 1),
					"collection-target": strings.Replace(managedBulkUserReplaceBody, "/Users/AAAAAAAAAAAAAAAAAAAAAQ", "/Users", 1),
					"query-target":      strings.Replace(managedBulkUserReplaceBody, "/Users/AAAAAAAAAAAAAAAAAAAAAQ", "/Users/AAAAAAAAAAAAAAAAAAAAAQ?x=1", 1),
					"patch":             strings.Replace(managedBulkUserReplaceBody, `"method":"PUT"`, `"method":"PATCH"`, 1),
				} {
					t.Run(name, func(t *testing.T) {
						validateManagedDiscoverySchema(t, schema, []byte(body), false)
					})
				}
				_, originalAgain := managedBulkUserCreateRouter(t, config)
				if string(original.JSON()) != string(originalAgain.JSON()) {
					t.Fatal("explicit replacement selection mutated the old OpenAPI document")
				}
			})
		}
	}
}

func TestManagedBulkUserReplacePreservesOriginalRequestAndOptionalKeyOnOneExecutorCall(t *testing.T) {
	for _, key := range []string{"", "synthetic-user-replace-bulk-key"} {
		t.Run(fmt.Sprintf("keyed-%t", key != ""), func(t *testing.T) {
			base, executor, config := managedBulkUserCreateConfig()
			config.UserCreate = false
			executor.result = []byte(managedBulkUserReplaceResponse)
			handler, document := managedBulkUserReplaceRouter(t, config)
			if executor.managedCalls != 0 || base.backend.calls != 0 {
				t.Fatal("construction performed native or quota IO")
			}
			selected := document.Operations()
			if len(selected) != 1 || selected[0].Record.OperationID != "identity.scim.bulk" || selected[0].Route.Method != http.MethodPost || selected[0].Route.Path != bulkPath {
				t.Fatal("replacement selection changed the single canonical Bulk route")
			}
			request := protocolRequest(http.MethodPost, bulkPath, managedBulkUserReplaceBody)
			if key != "" {
				request.Header.Set("Idempotency-Key", key)
			}
			response := serveProtocol(handler, request)
			if response.Code != http.StatusOK || response.Body.String() != managedBulkUserReplaceResponse || response.Header().Get("Content-Type") != "application/scim+json" || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Set-Cookie") != "" {
				t.Fatalf("complete native response changed: %d %s", response.Code, response.Body.String())
			}
			if executor.tenant != executor.client.TenantID || executor.request.Credential.Token() != syntheticBearer || string(executor.request.Body) != managedBulkUserReplaceBody {
				t.Fatal("tenant, bearer, strong original version or complete body changed")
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
					t.Fatal("transport replaced the optional original key")
				}
			}
			if executor.managedCalls != 1 || executor.selectedCalls != 0 || executor.groupCalls != 0 || executor.bulkCalls != 1 || base.backend.calls != 1 || len(base.backend.last.Requests) != 3 {
				t.Fatal("replacement selection changed the single executor call or shared admission")
			}
		})
	}
}
