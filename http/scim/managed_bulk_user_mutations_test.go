package scimhttp_test

import (
	"crypto/sha256"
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

const managedBulkUserPatchBody = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"PATCH","path":"/Users/AAAAAAAAAAAAAAAAAAAAAQ","version":"\"original-user:7\"","data":{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"userName","value":"patched@example.test"},{"op":"replace","path":"active","value":false}]}}]}`
const managedBulkUserPatchResponse = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkResponse"],"Operations":[{"method":"PATCH","status":"200","location":"https://directory.example/scim/v2/Users/AAAAAAAAAAAAAAAAAAAAAQ","version":"\"patched-user:8\""}]}`

func managedBulkUserMutationsRouter(t *testing.T, config scimhttp.ManagedBulkConfig, users scimhttp.ManagedBulkUserMutations) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	feature, err := scimhttp.NewManagedBulkWithUserMutationsFeature(config, users)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return protocolRouter(t, config.Network, operations)
}

func TestManagedBulkUserMutationsWireSelectsOnlyExplicitChildMethods(t *testing.T) {
	for _, create := range []bool{false, true} {
		for _, remove := range []bool{false, true} {
			for _, users := range []scimhttp.ManagedBulkUserMutations{{}, {Replace: true}, {Patch: true}, {Replace: true, Patch: true}} {
				t.Run(fmt.Sprintf("create-%t-delete-%t-put-%t-patch-%t", create, remove, users.Replace, users.Patch), func(t *testing.T) {
					_, _, config := managedBulkUserCreateConfig()
					config.UserCreate, config.UserDelete = create, remove
					_, document := managedBulkUserMutationsRouter(t, config, users)
					schema, description := managedBulkUserReplaceWire(t, document)
					validateManagedDiscoverySchema(t, schema, []byte(managedGroupBulkBody), true)
					validateManagedDiscoverySchema(t, schema, []byte(managedBulkUserCreateBody), create)
					validateManagedDiscoverySchema(t, schema, []byte(managedGroupAndUserDeleteBulkBody), remove)
					validateManagedDiscoverySchema(t, schema, []byte(managedBulkUserReplaceBody), users.Replace)
					validateManagedDiscoverySchema(t, schema, []byte(managedBulkUserPatchBody), users.Patch)
					if users.Patch && (!strings.Contains(description, "ExecuteManagedBulkProtocol") || !strings.Contains(description, "cycles") || !strings.Contains(description, "UserPatch=true")) {
						t.Fatal("PATCH wire omitted immutable native ownership or acyclic selection")
					}
				})
			}
		}
	}
}

func TestManagedBulkUserMutationsWireRequiresConditionalPatchOperationData(t *testing.T) {
	_, _, config := managedBulkUserCreateConfig()
	_, document := managedBulkUserMutationsRouter(t, config, scimhttp.ManagedBulkUserMutations{Patch: true})
	schema, _ := managedBulkUserReplaceWire(t, document)
	for _, operation := range []string{
		`{"op":"add","path":"externalId","value":"original-patch-correlation"}`,
		`{"op":"replace","value":{"userName":"patched@example.test","active":false}}`,
		`{"op":"remove","path":"displayName"}`,
	} {
		body := strings.Replace(managedBulkUserPatchBody, `{"op":"replace","path":"userName","value":"patched@example.test"},{"op":"replace","path":"active","value":false}`, operation, 1)
		validateManagedDiscoverySchema(t, schema, []byte(body), true)
	}
	for name, body := range map[string]string{
		"missing-version":   strings.Replace(managedBulkUserPatchBody, `,"version":"\"original-user:7\""`, "", 1),
		"weak-version":      strings.Replace(managedBulkUserPatchBody, `\"original-user:7\"`, `W/\"original-user:7\"`, 1),
		"collection-target": strings.Replace(managedBulkUserPatchBody, "/Users/AAAAAAAAAAAAAAAAAAAAAQ", "/Users", 1),
		"query-target":      strings.Replace(managedBulkUserPatchBody, "/Users/AAAAAAAAAAAAAAAAAAAAAQ", "/Users/AAAAAAAAAAAAAAAAAAAAAQ?x=1", 1),
		"wrong-data-schema": strings.Replace(managedBulkUserPatchBody, "urn:ietf:params:scim:api:messages:2.0:PatchOp", "urn:ietf:params:scim:schemas:core:2.0:User", 1),
		"replacement-data":  strings.Replace(managedBulkUserReplaceBody, `"method":"PUT"`, `"method":"PATCH"`, 1),
		"empty-operations":  strings.Replace(managedBulkUserPatchBody, `[{"op":"replace","path":"userName","value":"patched@example.test"},{"op":"replace","path":"active","value":false}]`, `[]`, 1),
		"missing-value":     strings.Replace(managedBulkUserPatchBody, `,"value":"patched@example.test"`, "", 1),
		"unknown-operation": strings.Replace(managedBulkUserPatchBody, `"op":"replace"`, `"op":"merge"`, 1),
		"remove-with-value": strings.Replace(managedBulkUserPatchBody, `"op":"replace"`, `"op":"remove"`, 1),
	} {
		t.Run(name, func(t *testing.T) { validateManagedDiscoverySchema(t, schema, []byte(body), false) })
	}
}

func TestManagedBulkUserMutationsPreservesOpaqueOriginalRequestAndSingleRoute(t *testing.T) {
	for _, key := range []string{"", "synthetic-user-patch-bulk-original"} {
		t.Run(fmt.Sprintf("keyed-%t", key != ""), func(t *testing.T) {
			base, executor, config := managedBulkUserCreateConfig()
			executor.result = []byte(managedBulkUserPatchResponse)
			handler, document := managedBulkUserMutationsRouter(t, config, scimhttp.ManagedBulkUserMutations{Patch: true})
			selected := document.Operations()
			if len(selected) != 1 || selected[0].Record.OperationID != "identity.scim.bulk" || selected[0].Route.Method != http.MethodPost || selected[0].Route.Path != bulkPath || executor.managedCalls != 0 || base.backend.calls != 0 {
				t.Fatal("construction must select only canonical Bulk POST without native or quota IO")
			}
			request := protocolRequest(http.MethodPost, bulkPath, managedBulkUserPatchBody)
			if key != "" {
				request.Header.Set("Idempotency-Key", key)
			}
			response := serveProtocol(handler, request)
			if response.Code != http.StatusOK || response.Body.String() != managedBulkUserPatchResponse || response.Header().Get("Content-Type") != "application/scim+json" || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Set-Cookie") != "" {
				t.Fatal("selected PATCH wire changed complete native response", response.Code)
			}
			if executor.tenant != executor.client.TenantID || executor.request.Credential.Token() != syntheticBearer || string(executor.request.Body) != managedBulkUserPatchBody {
				t.Fatal("actual tenant, bearer, strong child version or complete PATCH data changed")
			}
			if key == "" {
				if executor.request.IdempotencyKey != nil {
					t.Fatal("transport invented an absent original key")
				}
			} else {
				original, err := identity.NewIdempotencyKey([]byte(key))
				if err != nil || executor.request.IdempotencyKey == nil {
					t.Fatal("transport lost original optional key", err)
				}
				want, _ := original.Digest([32]byte{2})
				got, err := executor.request.IdempotencyKey.Digest([32]byte{2})
				if err != nil || got != want {
					t.Fatal("transport replaced original optional key", err)
				}
			}
			if executor.managedCalls != 1 || executor.selectedCalls != 0 || executor.groupCalls != 0 || executor.bulkCalls != 1 || base.backend.calls != 1 || len(base.backend.last.Requests) != 3 {
				t.Fatal("PATCH selection changed opaque executor or shared admission ownership")
			}
		})
	}
}

func TestManagedBulkUserMutationsRetainsNativeProfileDenialAndOwnerRequirement(t *testing.T) {
	base, executor, config := managedBulkUserCreateConfig()
	executor.err = scim.NewError(501, "")
	handler, _ := managedBulkUserMutationsRouter(t, config, scimhttp.ManagedBulkUserMutations{Patch: true})
	assertProtocolError(t, serveProtocol(handler, protocolRequest(http.MethodPost, bulkPath, managedBulkUserPatchBody)), 501)
	if executor.managedCalls != 1 || executor.bulkCalls != 1 || base.backend.calls != 0 {
		t.Fatal("native unselected-profile denial must precede quota and remain native-owned")
	}
	for _, owner := range []scimhttp.ManagedBulkExecutor{nil, (*managedBulkUserCreateExecutor)(nil)} {
		config.Executor = owner
		if _, err := scimhttp.NewManagedBulkWithUserMutationsFeature(config, scimhttp.ManagedBulkUserMutations{Patch: true}); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("PATCH wire requires the explicit native owner", err)
		}
	}
}

func TestManagedBulkUserMutationsRetainsLegacyOpenAPIBytes(t *testing.T) {
	// Captured before adding this selection: preserve complete public documents,
	// not just equivalent schema validation, when sharing the PUT child shape.
	want := map[string]string{
		"original/create-false/delete-false": "a57a220b97347ef1bb21a425b3bc831758ab9b8f190a7f5d65783a38f5416fa4",
		"replace/create-false/delete-false":  "0b090f402e20cd16771c48c48309c976ea3624049c171c03ab5c4672cb91e05e",
		"original/create-false/delete-true":  "fc7e4cd8a1456af7c5345df4875cb857d73abca8f1bd9f2eec8a5b8b3c916315",
		"replace/create-false/delete-true":   "cac753d82608de3a4c6711159f26387a18df9f07f9ec4df4d67ba9e92c2c615f",
		"original/create-true/delete-false":  "a1e487f408c3016d2a3f2d42564de45bbe19c5c9b206a46163f4ca5944c6bcc4",
		"replace/create-true/delete-false":   "d8afcbb2ef886df27a5746395a37da9b4876e2846a2e2ab0737b862e6981daf3",
		"original/create-true/delete-true":   "23135e1d61bbe40b7e4311faf836a8a79844f48df2f551e35585b9d9c1f30229",
		"replace/create-true/delete-true":    "a646a1ba79327989259876f2e3865fc6a93a0c12a93dc223e28621cb8e935ae4",
	}
	for _, create := range []bool{false, true} {
		for _, remove := range []bool{false, true} {
			_, _, config := managedBulkUserCreateConfig()
			config.UserCreate, config.UserDelete = create, remove
			for _, profile := range []struct {
				name string
				make func(scimhttp.ManagedBulkConfig) (identityhttp.Feature, error)
			}{
				{"original", scimhttp.NewManagedBulkFeature},
				{"replace", scimhttp.NewManagedBulkWithUserReplaceFeature},
			} {
				feature, err := profile.make(config)
				if err != nil {
					t.Fatal(err)
				}
				operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
				if err != nil {
					t.Fatal(err)
				}
				_, document := protocolRouter(t, config.Network, operations)
				name := fmt.Sprintf("%s/create-%t/delete-%t", profile.name, create, remove)
				if got := fmt.Sprintf("%x", sha256.Sum256(document.JSON())); got != want[name] {
					t.Fatal("existing constructor changed its emitted OpenAPI bytes", name, got)
				}
			}
		}
	}
}
