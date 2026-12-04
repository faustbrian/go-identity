package scimhttp_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	scim "github.com/faustbrian/go-scim"
)

const managedGroupBulkBody = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Groups","bulkId":"synthetic-group","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Synthetic Group"}}]}`

// Only the managed native owner is doubled: routing, tenant resolution and
// atomic rate admission use their real transport boundaries.
type managedGroupBulkExecutor struct {
	*protocolExecutor
	tenant identity.TenantID
	mode   string
	result []byte
	err    error
}

func (e *managedGroupBulkExecutor) ExecuteManagedGroupBulkProtocol(ctx context.Context, tenant identity.TenantID, request scim.BulkRequest, admit scim.ProtocolAdmission) ([]byte, error) {
	e.tenant = tenant
	if e.err != nil {
		e.bulkCalls++
		return nil, e.err
	}
	if e.mode == "skip" {
		e.bulkCalls++
		return []byte(bulkResponseBody), nil
	}
	result, err := e.ExecuteBulkProtocol(ctx, request, admit)
	if e.mode == "ignore" {
		return []byte(bulkResponseBody), nil
	}
	if err != nil {
		return nil, err
	}
	if e.mode == "double" {
		_ = admit(ctx, e.client)
	}
	if e.result != nil {
		result = e.result
	}
	return result, nil
}

func managedGroupBulkRouter(t *testing.T, config scimhttp.ManagedGroupBulkConfig) (http.Handler, identityhttp.OpenAPIDocument) {
	t.Helper()
	feature, err := scimhttp.NewManagedGroupBulkFeature(config)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return protocolRouter(t, config.Network, operations)
}

func newManagedGroupBulkBase() protocolFixture {
	base := newProtocolFixture()
	base.config.Network.Limits.MaximumBodyBytes = uint64(scim.DefaultBulkPolicy().MaxPayloadBytes)
	base.config.Network.Limits.MaximumDecodedBytes = uint64(scim.DefaultBulkPolicy().MaxPayloadBytes)
	return base
}

func TestManagedGroupBulkMountsOnlyCanonicalPOSTWithManagedTenantAndOptionalOriginalKey(t *testing.T) {
	base := newManagedGroupBulkBase()
	executor := &managedGroupBulkExecutor{protocolExecutor: base.executor}
	config := scimhttp.ManagedGroupBulkConfig{
		Network: base.config.Network, Executor: executor, Rate: base.config.Rate,
		Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy(), MaximumDuration: time.Second,
	}
	handler, document := managedGroupBulkRouter(t, config)
	selected := document.Operations()
	if len(selected) != 1 || selected[0].Record.OperationID != "identity.scim.bulk" || selected[0].Route.Method != http.MethodPost || selected[0].Route.Path != bulkPath {
		t.Fatal("managed Bulk must select only the canonical Bulk POST")
	}
	if executor.bulkCalls != 0 || base.backend.calls != 0 {
		t.Fatal("managed Bulk construction performed native or rate IO")
	}
	for _, key := range []string{"", "synthetic-managed-original"} {
		request := protocolRequest(http.MethodPost, bulkPath, managedGroupBulkBody)
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response := serveProtocol(handler, request)
		if response.Code != http.StatusOK || response.Body.String() != bulkResponseBody || response.Header().Get("Content-Type") != "application/scim+json" || response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Set-Cookie") != "" {
			t.Fatalf("managed Bulk response changed native output: %d %s", response.Code, response.Body.String())
		}
		if executor.tenant != executor.client.TenantID || executor.request.Credential.Token() != syntheticBearer || string(executor.request.Body) != managedGroupBulkBody {
			t.Fatal("managed Bulk lost the actual tenant, bearer or bounded original body")
		}
		if key == "" {
			if executor.request.IdempotencyKey != nil {
				t.Fatal("managed Bulk allocated an absent optional key")
			}
		} else {
			original, err := identity.NewIdempotencyKey([]byte(key))
			if err != nil || executor.request.IdempotencyKey == nil {
				t.Fatal("managed Bulk lost the supplied optional key")
			}
			want, _ := original.Digest([32]byte{2})
			got, err := executor.request.IdempotencyKey.Digest([32]byte{2})
			if err != nil || got != want {
				t.Fatal("managed Bulk replaced the supplied original key")
			}
		}
	}
	if executor.bulkCalls != 2 || base.backend.calls != 2 || len(base.backend.last.Requests) != 3 {
		t.Fatal("managed Bulk bypassed the shared atomic protocol quota")
	}
	if !strings.Contains(string(document.JSON()), "Group-only") {
		t.Fatal("managed Bulk wire did not disclose its Group-only native profile")
	}
}

func TestManagedGroupBulkPreservesNativeAuthorityAndAdmissionFailures(t *testing.T) {
	for _, mode := range []string{"auth", "policy", "foreign-tenant", "limited", "unavailable", "skip", "double", "ignore", "empty", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			base := newManagedGroupBulkBase()
			executor := &managedGroupBulkExecutor{protocolExecutor: base.executor}
			config := scimhttp.ManagedGroupBulkConfig{
				Network: base.config.Network, Executor: executor, Rate: base.config.Rate,
				Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy(), MaximumDuration: time.Second,
			}
			want, charges := 503, 0
			switch mode {
			case "auth":
				executor.err, want = scim.NewError(401, ""), 401
			case "policy":
				executor.err, want = scim.NewError(403, ""), 403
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
			}
			handler, _ := managedGroupBulkRouter(t, config)
			response := serveProtocol(handler, protocolRequest(http.MethodPost, bulkPath, managedGroupBulkBody))
			assertProtocolError(t, response, want)
			if executor.bulkCalls != 1 || base.backend.calls != charges {
				t.Fatalf("native/admission calls = %d/%d, want 1/%d", executor.bulkCalls, base.backend.calls, charges)
			}
		})
	}
}

func TestManagedGroupBulkBoundsBodyByBothTransportLimitsBeforeNativeExecution(t *testing.T) {
	for _, limit := range []string{"raw", "decoded"} {
		t.Run(limit, func(t *testing.T) {
			base := newManagedGroupBulkBase()
			executor := &managedGroupBulkExecutor{protocolExecutor: base.executor}
			config := scimhttp.ManagedGroupBulkConfig{
				Network: base.config.Network, Executor: executor, Rate: base.config.Rate,
				Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy(), MaximumDuration: time.Second,
			}
			config.Request.MaxPayloadBytes = 16384
			config.Request.MaxOperationBytes = 4096
			if limit == "raw" {
				config.Network.Limits.MaximumBodyBytes = 16384
				config.Network.Limits.MaximumDecodedBytes = 32768
			} else {
				config.Network.Limits.MaximumBodyBytes = 32768
				config.Network.Limits.MaximumDecodedBytes = 16384
			}
			handler, _ := managedGroupBulkRouter(t, config)
			response := serveProtocol(handler, protocolRequest(http.MethodPost, bulkPath, managedGroupBulkBody+strings.Repeat(" ", 16384)))
			assertProtocolError(t, response, http.StatusRequestEntityTooLarge)
			if executor.bulkCalls != 0 || base.backend.calls != 0 {
				t.Fatal("oversized raw or decoded body reached native work or admission")
			}
		})
	}
}

func TestManagedGroupBulkRejectsInvalidConfigurationWithoutNativeIO(t *testing.T) {
	for _, mode := range []string{"nil", "typed-nil", "no-tenant", "duration", "request", "response", "raw-cap", "decoded-cap"} {
		t.Run(mode, func(t *testing.T) {
			base := newManagedGroupBulkBase()
			executor := &managedGroupBulkExecutor{protocolExecutor: base.executor}
			config := scimhttp.ManagedGroupBulkConfig{
				Network: base.config.Network, Executor: executor, Rate: base.config.Rate,
				Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy(), MaximumDuration: time.Second,
			}
			switch mode {
			case "nil":
				config.Executor = nil
			case "typed-nil":
				config.Executor = (*managedGroupBulkExecutor)(nil)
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
			}
			if _, err := scimhttp.NewManagedGroupBulkFeature(config); err == nil {
				t.Fatal("invalid managed Bulk configuration was accepted")
			}
			if executor.bulkCalls != 0 || base.backend.calls != 0 {
				t.Fatal("invalid managed Bulk construction performed native or quota IO")
			}
		})
	}
}

func TestManagedGroupBulkRejectsUnsupportedEnvelopesBeforeNativeExecution(t *testing.T) {
	for _, mode := range []string{"missing-bearer", "cookie-only", "query", "media", "encoding", "conditional"} {
		t.Run(mode, func(t *testing.T) {
			base := newManagedGroupBulkBase()
			executor := &managedGroupBulkExecutor{protocolExecutor: base.executor}
			config := scimhttp.ManagedGroupBulkConfig{
				Network: base.config.Network, Executor: executor, Rate: base.config.Rate,
				Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy(), MaximumDuration: time.Second,
			}
			request := protocolRequest(http.MethodPost, bulkPath, managedGroupBulkBody)
			want := 400
			switch mode {
			case "missing-bearer":
				request.Header.Del("Authorization")
				want = 401
			case "cookie-only":
				request.Header.Del("Authorization")
				request.AddCookie(&http.Cookie{Name: "session", Value: syntheticBearer})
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
			}
			handler, _ := managedGroupBulkRouter(t, config)
			response := serveProtocol(handler, request)
			if response.Code != want || executor.bulkCalls != 0 || base.backend.calls != 0 {
				t.Fatalf("unsupported %s envelope = %d, want %d without native/quota work", mode, response.Code, want)
			}
		})
	}
}
