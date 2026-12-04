//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"path"
	"testing"

	"github.com/faustbrian/go-identity/reference"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestReferencePostgresSCIMManagedBulkUserCreateHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedGroupsRead: true,
		scimManagedBulkUserCreate: true, scimManagedServiceProviderConfig: true,
	})
}

func configureReferenceSCIMManagedBulkUserCreate(c *reference.StoreConfiguration) {
	c.HTTPManagedSCIMBulk = &reference.HTTPManagedSCIMBulkConfiguration{
		Policy: scimpg.ManagedBulkPolicy{Group: referenceManagedGroupBulkPolicy(c), UserCreate: true},
	}
}

func proveReferenceSCIMManagedBulkUserCreate(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource, connection scimpg.ConnectionCreateResult, call func(string, string, string, []byte, int) ([]byte, http.Header)) {
	t.Helper()
	const key = "reference-bulk-user-create-original"
	request := []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[` +
		`{"method":"POST","path":"/Groups","bulkId":"linked-group","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Group with future User","members":[{"type":"User","value":"bulkId:new-user"}]}},` +
		`{"method":"POST","path":"/Users","bulkId":"new-user","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"reference-bulk-managed-user","displayName":"SCIM display only"}}]}`)
	original, _ := call(http.MethodPost, "/scim/v2/Bulk", key, request, http.StatusOK)
	var result struct {
		Operations []struct{ Method, Status, BulkID, Location, Version string }
	}
	if err := json.Unmarshal(original, &result); err != nil || len(result.Operations) != 2 ||
		result.Operations[0].Method != "POST" || result.Operations[0].Status != "201" || result.Operations[0].BulkID != "linked-group" ||
		result.Operations[1].Method != "POST" || result.Operations[1].Status != "201" || result.Operations[1].BulkID != "new-user" ||
		result.Operations[1].Version == "" {
		t.Fatal("managed HTTPS Bulk did not return the original Group and User creations", err)
	}
	groupLocation, err := url.Parse(result.Operations[0].Location)
	if err != nil {
		t.Fatal(err)
	}
	userLocation, err := url.Parse(result.Operations[1].Location)
	if err != nil {
		t.Fatal(err)
	}
	userID := path.Base(userLocation.Path)
	group, _ := call(http.MethodGet, groupLocation.Path, "", nil, http.StatusOK)
	var groupBody struct {
		Members []struct{ Type, Value string }
	}
	if err := json.Unmarshal(group, &groupBody); err != nil || len(groupBody.Members) != 1 ||
		groupBody.Members[0].Type != "User" || groupBody.Members[0].Value != userID {
		t.Fatal("ordinary Group read did not return the original forward-referenced User", err)
	}
	replay, _ := call(http.MethodPost, "/scim/v2/Bulk", key, request, http.StatusOK)
	if !bytes.Equal(original, replay) {
		t.Fatal("same-key retry changed the completed managed Bulk response")
	}
	scope := connection.Connection.Scope()
	var active, detached bool
	if err := source.pool.Raw().QueryRow(ctx, `SELECT i.status='active',
 NOT EXISTS(SELECT 1 FROM organization.memberships m WHERE m.tenant_id=u.tenant_id AND m.organization_id=u.organization_id AND m.user_id=u.user_id)
 FROM scim.users u JOIN identity.users i USING(tenant_id,user_id)
 WHERE u.tenant_id=$1 AND u.organization_id=$2 AND u.provider_id=$3 AND u.connection_id=$4 AND u.resource_id=$5 AND u.deleted_at IS NULL`,
		string(otpTenant), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), userID).Scan(&active, &detached); err != nil || !active || !detached {
		t.Fatal("User POST did not retain an active identity and projection without implicit organization membership", err)
	}
	deleteRequest, err := json.Marshal(map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"},
		"Operations": []map[string]any{{"method": "DELETE", "path": "/Users/" + userID, "version": result.Operations[1].Version}},
	})
	if err != nil {
		t.Fatal(err)
	}
	call(http.MethodPost, "/scim/v2/Bulk", "reference-bulk-user-delete-unselected", deleteRequest, http.StatusNotImplemented)
}
