//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"testing"

	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresSCIMManagedServiceProviderConfigHTTPS(t *testing.T) {
	for _, profile := range []struct {
		name  string
		patch bool
	}{
		{name: "without-user-patch"},
		{name: "with-conditional-user-patch", patch: true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, organization: true,
				scimManagedServiceProviderConfig: true,
				scimManagedUsersList:             true, scimManagedGroupsRead: true,
				scimManagedUsersPatch: profile.patch,
			})
		})
	}
}

func proveReferenceSCIMManagedServiceProviderConfigTLS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource, document []byte) {
	t.Helper()
	if !c.HTTPManagedSCIMServiceProviderConfig || c.HTTPManagedSCIMUsersList == nil || c.HTTPManagedSCIMUsersList.Native == nil || c.HTTPManagedSCIMGroupsRead == nil || !c.HTTPManagedSCIMGroupsRead.EnableList {
		t.Fatal("managed capabilities require the selected User and Group readers with their existing native owner")
	}
	if c.SCIMBulk != nil || c.HTTPManagedSCIMDiscovery || c.HTTPManagedSCIMCreate != nil || c.HTTPManagedSCIMRootSearch != nil || c.HTTPManagedSCIMUsersSearch != nil || c.HTTPManagedSCIMGroupsSearch != nil {
		t.Fatal("capability acceptance must select the no-Bulk projection independently of catalog, management and Search")
	}
	profile := *c.HTTPManagedSCIMUsersList.Native
	assertReferenceManagedCapabilitiesWire(t, document, c.HTTPManagedSCIMUsersPatch != nil, profile.Provisioning.Limits.PageMax)
	native := referenceManagedUsersNative(t, c, source, profile)
	connection, other := referenceManagedGroupReadConnections(t, ctx, features, cookies, csrf, source, profile, native)
	before := referenceManagedGroupReadState(t, ctx, source)
	secrets := []string{connection.Bearer.Token(), other.Bearer.Token(), source.bearer.Token()}
	for _, cookie := range cookies {
		secrets = append(secrets, cookie.Value)
	}

	call := func(path, bearer string, status int) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("managed capability TLS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if response.StatusCode != status || response.TLS == nil || readErr != nil || closeErr != nil || len(wire) > 1<<20 {
			t.Fatalf("managed capability TLS %s: status %d want %d; cleanup %v/%v", path, response.StatusCode, status, readErr, closeErr)
		}
		if response.Header.Get("Content-Type") != "application/scim+json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Set-Cookie") != "" || response.Header.Get("Location") != "" || response.Header.Get("ETag") != "" {
			t.Fatal("managed capability response changed SCIM media, cache or credential custody")
		}
		for _, secret := range secrets {
			if secret != "" && bytes.Contains(wire, []byte(secret)) {
				t.Fatal("managed capability response disclosed a credential")
			}
		}
		return wire
	}

	expected := `{
 "schemas":["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
 "patch":{"supported":` + strconv.FormatBool(c.HTTPManagedSCIMUsersPatch != nil) + `},
 "bulk":{"supported":false,"maxOperations":0,"maxPayloadSize":0},
 "filter":{"supported":true,"maxResults":` + strconv.Itoa(profile.Provisioning.Limits.PageMax) + `},
 "changePassword":{"supported":false},"sort":{"supported":true},"etag":{"supported":true},
 "authenticationSchemes":[{"type":"oauthbearertoken","name":"OAuth Bearer Token","description":"Scoped bearer token","specUri":"https://www.rfc-editor.org/rfc/rfc6750","primary":true}]
}`
	assertCapabilities := func(bearer string) {
		t.Helper()
		wire := call("/scim/v2/ServiceProviderConfig", bearer, http.StatusOK)
		var actual, wanted any
		if json.Unmarshal(wire, &actual) != nil || json.Unmarshal([]byte(expected), &wanted) != nil || !reflect.DeepEqual(actual, wanted) {
			t.Fatal("TLS capability document differs from the exact selected no-Bulk profile and effective PageMax")
		}
	}
	assertCapabilities(connection.Bearer.Token())
	assertCapabilities(other.Bearer.Token())

	for _, path := range []string{"/scim/v2/Users", "/scim/v2/Groups"} {
		wire := call(path, connection.Bearer.Token(), http.StatusOK)
		var page struct {
			Schemas      []string          `json:"schemas"`
			TotalResults int               `json:"totalResults"`
			Resources    []json.RawMessage `json:"Resources"`
		}
		if json.Unmarshal(wire, &page) != nil || len(page.Schemas) != 1 || page.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:ListResponse" || page.TotalResults != 0 || len(page.Resources) != 0 {
			t.Fatal("advertised collection did not use its actual empty issued-connection scope")
		}
	}
	for _, bearer := range []string{"", "not-an-issued-managed-bearer", source.bearer.Token()} {
		wire := call("/scim/v2/ServiceProviderConfig", bearer, http.StatusUnauthorized)
		var denial struct {
			Schemas []string `json:"schemas"`
			Status  string   `json:"status"`
		}
		if json.Unmarshal(wire, &denial) != nil || len(denial.Schemas) != 1 || denial.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:Error" || denial.Status != "401" {
			t.Fatal("invalid credential did not receive the exact SCIM error schema and status")
		}
		for _, field := range []string{"authenticationSchemes", "maxResults", "maxOperations", "changePassword", "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"} {
			if bytes.Contains(wire, []byte(field)) {
				t.Fatal("invalid credential disclosed capability metadata")
			}
		}
	}
	assertCapabilities(connection.Bearer.Token())
	if referenceManagedGroupReadState(t, ctx, source) != before {
		t.Fatal("capability reads or denials changed protected resources, identities, commands, audits or outbox")
	}
}

func assertReferenceManagedCapabilitiesWire(t *testing.T, raw []byte, patch bool, pageMax int) {
	t.Helper()
	var document struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
			Responses   map[string]struct {
				Content map[string]struct {
					Schema struct {
						Properties map[string]struct {
							Properties map[string]struct {
								Constant any `json:"const"`
							} `json:"properties"`
						} `json:"properties"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"responses"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal("decode Reference OpenAPI", err)
	}
	methods := document.Paths["/scim/v2/ServiceProviderConfig"]
	operation := methods["get"]
	if len(methods) != 1 || operation.OperationID != "identity.scim.service-provider-config" || document.Paths["/scim/v2/Bulk"] != nil {
		t.Fatal("OpenAPI did not select one independent no-Bulk capability endpoint")
	}
	properties := operation.Responses["200"].Content["application/scim+json"].Schema.Properties
	for _, expected := range []struct {
		group, field string
		value        any
	}{
		{"patch", "supported", patch}, {"filter", "supported", true}, {"filter", "maxResults", float64(pageMax)},
		{"bulk", "supported", false}, {"bulk", "maxOperations", float64(0)}, {"bulk", "maxPayloadSize", float64(0)},
		{"changePassword", "supported", false}, {"sort", "supported", true}, {"etag", "supported", true},
	} {
		if !reflect.DeepEqual(properties[expected.group].Properties[expected.field].Constant, expected.value) {
			t.Fatalf("OpenAPI capability %s.%s differs from the mounted profile", expected.group, expected.field)
		}
	}
}
