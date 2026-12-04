//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestReferencePostgresSCIMManagedGroupBulkHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedGroupsRead: true,
		scimManagedGroupBulk: true, scimManagedServiceProviderConfig: true,
	})
}

func configureReferenceSCIMManagedGroupBulk(c *reference.StoreConfiguration) {
	policy := scimpg.ManagedGroupBulkPolicy{
		MaximumMembers: c.HTTPManagedSCIMGroupsRead.MaximumMembers,
		Request:        scim.BulkPolicy{MaxOperations: 4, MaxPayloadBytes: 16 << 10, MaxOperationBytes: 4 << 10},
		Response:       scim.DefaultBulkResponsePolicy(),
	}
	c.HTTPManagedSCIMGroupBulk = &reference.HTTPManagedSCIMGroupBulkConfiguration{Policy: policy}
}

func proveReferenceSCIMManagedGroupBulkTLS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource) {
	t.Helper()
	profile := c.HTTPManagedSCIMGroupsRead.Native
	native := referenceManagedUsersNative(t, c, source, *profile)
	connection, _ := referenceManagedGroupReadConnections(t, ctx, features, cookies, csrf, source, *profile, native)
	bearer := connection.Bearer.Token()
	call := func(method, path, key string, input []byte, expected int) ([]byte, http.Header) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(input))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+bearer)
		if len(input) > 0 {
			request.Header.Set("Content-Type", "application/scim+json")
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("managed SCIM HTTPS request", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(body) > 1<<20 || response.StatusCode != expected || response.Header.Get("Content-Type") != "application/scim+json" {
			t.Fatalf("managed SCIM %s %s: got status %d, want %d", method, path, response.StatusCode, expected)
		}
		if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Set-Cookie") != "" || bytes.Contains(body, []byte(bearer)) {
			t.Fatal("managed SCIM response lost credential or cache custody")
		}
		return body, response.Header
	}
	provider, _ := call(http.MethodGet, "/scim/v2/ServiceProviderConfig", "", nil, http.StatusOK)
	var capabilities struct {
		Bulk struct {
			Supported      bool
			MaxOperations  int
			MaxPayloadSize int
		}
	}
	policy := c.HTTPManagedSCIMGroupBulk.Policy.Request
	if json.Unmarshal(provider, &capabilities) != nil || !capabilities.Bulk.Supported || capabilities.Bulk.MaxOperations != policy.MaxOperations || capabilities.Bulk.MaxPayloadSize != policy.MaxPayloadBytes {
		t.Fatal("authorized discovery did not report the effective Group Bulk limits")
	}
	const groupName = "Reference Group Bulk"
	input := []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Groups","bulkId":"create-group","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"` + groupName + `"}}]}`)
	const key = "reference-group-bulk-original"
	first, _ := call(http.MethodPost, "/scim/v2/Bulk", key, input, http.StatusOK)
	var bulk struct {
		Schemas    []string
		Operations []struct {
			Method   string
			BulkID   string `json:"bulkId"`
			Status   string
			Location string
			Version  string
		}
	}
	if json.Unmarshal(first, &bulk) != nil || len(bulk.Schemas) != 1 || bulk.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:BulkResponse" || len(bulk.Operations) != 1 {
		t.Fatal("managed Group Bulk did not return its processed child")
	}
	group := bulk.Operations[0]
	location, err := url.Parse(group.Location)
	if err != nil || group.Method != "POST" || group.BulkID != "create-group" || group.Status != "201" || group.Version == "" || !strings.HasPrefix(location.Path, "/scim/v2/Groups/") {
		t.Fatal("managed Group Bulk did not acknowledge a created Group")
	}
	replayed, _ := call(http.MethodPost, "/scim/v2/Bulk", key, input, http.StatusOK)
	if !bytes.Equal(replayed, first) {
		t.Fatal("same operation key changed the original processed result")
	}
	changed := bytes.Replace(input, []byte(groupName), []byte("Different Group"), 1)
	call(http.MethodPost, "/scim/v2/Bulk", key, changed, http.StatusConflict)
	users := []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Users","bulkId":"create-user","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"outside-group-profile"}}]}`)
	call(http.MethodPost, "/scim/v2/Bulk", "reference-user-bulk-unselected", users, http.StatusNotImplemented)
	stored, headers := call(http.MethodGet, location.Path, "", nil, http.StatusOK)
	var resource struct{ DisplayName string }
	if json.Unmarshal(stored, &resource) != nil || resource.DisplayName != groupName || headers.Get("ETag") != group.Version {
		t.Fatal("ordinary Group read did not see the original committed child")
	}
	listing, _ := call(http.MethodGet, "/scim/v2/Groups", "", nil, http.StatusOK)
	var groups struct{ TotalResults int }
	if json.Unmarshal(listing, &groups) != nil || groups.TotalResults != 1 {
		t.Fatal("duplicate or changed Bulk request created an additional Group")
	}
}
