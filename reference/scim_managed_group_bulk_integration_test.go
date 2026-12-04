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
	"time"

	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestReferencePostgresSCIMManagedGroupBulkHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedGroupsRead: true,
		scimManagedGroupBulk: true, scimManagedServiceProviderConfig: true,
	})
}

func TestReferencePostgresSCIMManagedGroupAndUserDeleteBulkHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedGroupsRead: true,
		scimManagedBulkUserDelete: true, scimManagedServiceProviderConfig: true,
	})
}

func TestReferencePostgresSCIMManagedBulkUserReplaceHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedGroupsRead: true,
		scimManagedBulkUserReplace: true, scimManagedServiceProviderConfig: true,
	})
}

func TestReferencePostgresSCIMManagedBulkUserPatchHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedGroupsRead: true,
		scimManagedBulkUserPatch: true, scimManagedServiceProviderConfig: true,
	})
}

func referenceManagedGroupBulkPolicy(c *reference.StoreConfiguration) scimpg.ManagedGroupBulkPolicy {
	return scimpg.ManagedGroupBulkPolicy{
		MaximumMembers: c.HTTPManagedSCIMGroupsRead.MaximumMembers,
		Request:        scim.BulkPolicy{MaxOperations: 4, MaxPayloadBytes: 16 << 10, MaxOperationBytes: 4 << 10},
		Response:       scim.DefaultBulkResponsePolicy(),
	}
}

func configureReferenceSCIMManagedGroupBulk(c *reference.StoreConfiguration, withUserDelete bool) {
	policy := referenceManagedGroupBulkPolicy(c)
	if withUserDelete {
		c.HTTPManagedSCIMGroupAndUserDeleteBulk = &reference.HTTPManagedSCIMGroupAndUserDeleteBulkConfiguration{Policy: policy}
	} else {
		c.HTTPManagedSCIMGroupBulk = &reference.HTTPManagedSCIMGroupBulkConfiguration{Policy: policy}
	}
}

func configureReferenceSCIMManagedBulkUserReplace(c *reference.StoreConfiguration) {
	c.HTTPManagedSCIMBulkWithUserReplace = &reference.HTTPManagedSCIMBulkConfiguration{
		Policy: scimpg.ManagedBulkPolicy{Group: referenceManagedGroupBulkPolicy(c)},
	}
}

func configureReferenceSCIMManagedBulkUserPatch(c *reference.StoreConfiguration) {
	c.HTTPManagedSCIMBulkWithUserMutations = &reference.HTTPManagedSCIMBulkUserMutationsConfiguration{
		Policy: scimpg.ManagedBulkPolicy{Group: referenceManagedGroupBulkPolicy(c)},
		Users:  scimpg.ManagedBulkUserMutations{Patch: true},
	}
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
	var policy scim.BulkPolicy
	switch {
	case c.HTTPManagedSCIMBulkWithUserMutations != nil:
		policy = c.HTTPManagedSCIMBulkWithUserMutations.Policy.Group.Request
	case c.HTTPManagedSCIMBulkWithUserReplace != nil:
		policy = c.HTTPManagedSCIMBulkWithUserReplace.Policy.Group.Request
	case c.HTTPManagedSCIMBulk != nil:
		policy = c.HTTPManagedSCIMBulk.Policy.Group.Request
	case c.HTTPManagedSCIMGroupAndUserDeleteBulk != nil:
		policy = c.HTTPManagedSCIMGroupAndUserDeleteBulk.Policy.Request
	default:
		policy = c.HTTPManagedSCIMGroupBulk.Policy.Request
	}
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
	userCreateSelected := c.HTTPManagedSCIMBulk != nil && c.HTTPManagedSCIMBulk.Policy.UserCreate
	if !userCreateSelected {
		users := []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[{"method":"POST","path":"/Users","bulkId":"create-user","data":{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"outside-group-profile"}}]}`)
		call(http.MethodPost, "/scim/v2/Bulk", "reference-user-bulk-unselected", users, http.StatusNotImplemented)
	}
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
	if c.HTTPManagedSCIMGroupAndUserDeleteBulk != nil {
		proveReferenceSCIMManagedBulkUserWithdrawal(t, ctx, source, native, connection, call, http.MethodDelete)
	}
	if c.HTTPManagedSCIMBulkWithUserReplace != nil {
		proveReferenceSCIMManagedBulkUserWithdrawal(t, ctx, source, native, connection, call, http.MethodPut)
	}
	if c.HTTPManagedSCIMBulkWithUserMutations != nil && c.HTTPManagedSCIMBulkWithUserMutations.Users.Patch {
		proveReferenceSCIMManagedBulkUserWithdrawal(t, ctx, source, native, connection, call, http.MethodPatch)
	}
	if userCreateSelected {
		proveReferenceSCIMManagedBulkUserCreate(t, ctx, source, connection, call)
	}
}

func proveReferenceSCIMManagedBulkUserWithdrawal(t *testing.T, ctx context.Context, source referenceDirectorySCIMSource, native *scimpg.ManagedConnectionService, connection scimpg.ConnectionCreateResult, call func(string, string, string, []byte, int) ([]byte, http.Header), method string) {
	t.Helper()
	created, err := native.ExecuteManagedProvisioning(ctx, otpTenant, scim.Request{
		Operation: scim.UserCreate, Credential: connection.Bearer, IdempotencyKey: "reference-managed-bulk-delete-user",
		ContentType: "application/scim+json",
		Body:        []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"reference-managed-bulk-delete-user"}`),
	})
	var resource struct{ ID string }
	if err != nil || created.Status != http.StatusCreated || created.ETag == "" || json.Unmarshal(created.Body, &resource) != nil || resource.ID == "" {
		t.Fatal("seed an actual User in the managed bearer scope", err)
	}
	scope := connection.Connection.Scope()
	var user string
	if err := source.pool.Raw().QueryRow(ctx, `SELECT user_id FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`,
		string(otpTenant), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), resource.ID).Scan(&user); err != nil {
		t.Fatal("read the fixture's exact managed source binding", err)
	}
	authority, err := organizationpg.OrganizationAuthorityScope(otpTenant, scope.OrganizationID, identity.UserID(user))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authoritypg.InitializeAuthority(ctx, source.pool.Raw(), authority, time.Second); err != nil {
		t.Fatal("initialize fixture member authority", err)
	}
	if _, err := source.pool.Raw().Exec(ctx, `WITH member AS (
 INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version)
 VALUES($1,$2,$3,'member','active',1,1) RETURNING tenant_id,organization_id,user_id
), aggregate AS (
 UPDATE organization.organizations SET member_count=member_count+1,version=version+1
 WHERE tenant_id=$1 AND organization_id=$2 RETURNING tenant_id,organization_id
)
INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active)
SELECT m.tenant_id,m.organization_id,m.user_id,1,$4,$5,$6,1,true FROM member m JOIN aggregate a USING(tenant_id,organization_id)`,
		string(otpTenant), string(scope.OrganizationID), user, string(scope.ProviderID), string(scope.ProviderConnectionID), resource.ID); err != nil {
		t.Fatal("seed the only directory source under the Reference-installed history", err)
	}
	child := map[string]any{"method": method, "path": "/Users/" + resource.ID, "version": created.ETag}
	wantStatus := "204"
	switch method {
	case http.MethodPut:
		child["data"] = json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"reference-managed-bulk-delete-user","active":false}`)
		wantStatus = "200"
	case http.MethodPatch:
		child["data"] = json.RawMessage(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)
		wantStatus = "200"
	}
	request, err := json.Marshal(map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"},
		"Operations": []map[string]any{
			child,
			{"method": "POST", "path": "/Groups", "bulkId": "after-withdrawal", "data": json.RawMessage(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"After User withdrawal"}`)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	const key = "reference-mixed-withdrawal-original"
	first, _ := call(http.MethodPost, "/scim/v2/Bulk", key, request, http.StatusOK)
	var result struct {
		Operations []struct{ Method, Status, Location, Version string }
	}
	if json.Unmarshal(first, &result) != nil || len(result.Operations) != 2 || result.Operations[0].Method != method || result.Operations[0].Status != wantStatus ||
		result.Operations[1].Method != "POST" || result.Operations[1].Status != "201" {
		t.Fatal("HTTPS did not report the original User withdrawal and the succeeding Group")
	}
	if method != http.MethodDelete && (result.Operations[0].Version == "" || result.Operations[0].Version == string(created.ETag)) {
		t.Fatal("the write did not advance the exact User version")
	}
	replay, _ := call(http.MethodPost, "/scim/v2/Bulk", key, request, http.StatusOK)
	if !bytes.Equal(first, replay) {
		t.Fatal("retry changed the original mixed Bulk response")
	}
	var removed, withdrawn, tombstoned, identityActive bool
	var projectionWire []byte
	if err := source.pool.Raw().QueryRow(ctx, `SELECT m.state='removed' AND m.version=2,NOT g.active AND g.version=2,
 u.deleted_at IS NOT NULL,i.status='active',u.resource
FROM organization.memberships m JOIN organization.directory_membership_grants g USING(tenant_id,organization_id,user_id)
JOIN scim.users u USING(tenant_id,organization_id,provider_id,connection_id,resource_id,user_id)
JOIN identity.users i USING(tenant_id,user_id)
WHERE u.tenant_id=$1 AND u.organization_id=$2 AND u.provider_id=$3 AND u.connection_id=$4 AND u.resource_id=$5 AND u.generation=2`,
		string(otpTenant), string(scope.OrganizationID), string(scope.ProviderID), string(scope.ProviderConnectionID), resource.ID).Scan(&removed, &withdrawn, &tombstoned, &identityActive, &projectionWire); err != nil || !removed || !withdrawn || tombstoned != (method == http.MethodDelete) || !identityActive {
		t.Fatal("HTTPS did not withdraw only the selected directory source and retain the global identity", err)
	}
	if method != http.MethodDelete {
		var projection scim.Resource
		if json.Unmarshal(projectionWire, &projection) != nil || projection.ID != resource.ID ||
			string(projection.Version) != result.Operations[0].Version || projection.Attributes["active"] != false {
			t.Fatal("the retained User projection did not match the inactive write")
		}
	}
	location, err := url.Parse(result.Operations[1].Location)
	if err != nil || !strings.HasPrefix(location.Path, "/scim/v2/Groups/") {
		t.Fatal("the legitimate Group child did not return its location", err)
	}
	call(http.MethodGet, location.Path, "", nil, http.StatusOK)
}
