//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestReferencePostgresSCIMEmploymentHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true,
		scimManagedUsersList: true, scimManagedUsersGet: true, scimManagedUsersCreate: true,
		scimManagedUsersReplace: true, scimManagedUsersPatch: true, scimManagedUsersDelete: true,
		scimManagedUsersSearch: true, scimEmployment: &referenceSCIMEmploymentWitness{},
	})
}

type referenceSCIMEmploymentWitness struct{}

func (*referenceSCIMEmploymentWitness) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource) {
	t.Helper()
	profile := c.HTTPManagedSCIMUsersList.Native
	if profile == nil {
		t.Fatal("employment journey requires the selected managed native owner")
	}
	native, bearer := referenceManagedUsersConnection(t, ctx, c, features, cookies, csrf, source, *profile)
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	human := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	path, err := scim.ParseMappingPath("userName", nil, profile.Provisioning.Limits)
	if err != nil {
		t.Fatal(err)
	}
	mappings, err := scim.NewMappingSet([]scim.Mapping{{Source: path, Target: profile.Provisioning.UserNameField, Writable: true}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-employment-other-connection"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := native.ConnectionCreate(ctx, scimpg.ConnectionCreateRequest{Authentication: human.auth,
		OrganizationID: source.config.Scope.OrganizationID, ProviderID: "reference-employment-other-provider", Mappings: mappings, IdempotencyKey: key})
	if err != nil || other.Bearer.Token() == "" {
		t.Fatal("issue the genuine second connection used for scoped denial", err)
	}
	call := func(method, resourcePath, token, etag, body string, status int) (map[string]any, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+resourcePath, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if etag != "" {
			req.Header.Set("If-Match", etag)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/scim+json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal("employment profile HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(resp.Body, 8193))
		closeErr := resp.Body.Close()
		if resp.StatusCode != status || resp.TLS == nil || readErr != nil || closeErr != nil || len(wire) > 8192 {
			t.Fatalf("employment HTTPS status %d want %d; cleanup %v/%v", resp.StatusCode, status, readErr, closeErr)
		}
		if resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("employment projection changed browser session/cache custody")
		}
		secrets := []string{bearer, other.Bearer.Token(), source.bearer.Token()}
		for _, cookie := range cookies {
			secrets = append(secrets, cookie.Value)
		}
		for _, secret := range secrets {
			if secret != "" && bytes.Contains(wire, []byte(secret)) {
				t.Fatal("employment projection disclosed credential custody")
			}
		}
		doc := map[string]any{}
		if len(wire) != 0 && (resp.Header.Get("Content-Type") != "application/scim+json" || json.Unmarshal(wire, &doc) != nil) {
			t.Fatal("invalid employment SCIM response")
		}
		if status >= 400 {
			schemas, ok := doc["schemas"].([]any)
			if !ok || len(schemas) != 1 || schemas[0] != "urn:ietf:params:scim:api:messages:2.0:Error" || doc["status"] != strconv.Itoa(status) {
				t.Fatal("employment denial lost its typed SCIM error envelope")
			}
		}
		return doc, resp.Header.Get("ETag")
	}
	assertEmployment := func(doc map[string]any, title string, userType any) {
		t.Helper()
		if doc["title"] != title || doc["userType"] != userType {
			t.Fatal("stored employment projection differs from accepted descriptors")
		}
	}
	const create = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"reference-employment-profile","title":"Engineer","userType":"External collaborator"}`
	created, originalVersion := call(http.MethodPost, "/scim/v2/Users", bearer, "", create, http.StatusCreated)
	id, ok := created["id"].(string)
	if !ok || id == "" || originalVersion == "" {
		t.Fatal("employment create lost authoritative resource metadata")
	}
	resourcePath := "/scim/v2/Users/" + id
	assertEmployment(created, "Engineer", "External collaborator")
	got, version := call(http.MethodGet, resourcePath, bearer, "", "", http.StatusOK)
	assertEmployment(got, "Engineer", "External collaborator")
	if version != originalVersion {
		t.Fatal("employment read lost its original version")
	}
	call(http.MethodGet, resourcePath, "", "", "", http.StatusUnauthorized)
	foreign, _ := call(http.MethodGet, resourcePath, other.Bearer.Token(), "", "", http.StatusNotFound)
	if foreign["title"] != nil || foreign["userType"] != nil || foreign["id"] != nil {
		t.Fatal("another connection disclosed employment resource data")
	}
	const patch = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"title","value":"Principal Engineer"},{"op":"replace","path":"userType","value":"Employee"}]}`
	call(http.MethodPatch, resourcePath, other.Bearer.Token(), originalVersion, patch, http.StatusNotFound)
	patched, next := call(http.MethodPatch, resourcePath, bearer, originalVersion, patch, http.StatusOK)
	assertEmployment(patched, "Principal Engineer", "Employee")
	if next == "" || next == originalVersion {
		t.Fatal("employment PATCH did not advance version")
	}
	stale := strings.Replace(patch, "Principal Engineer", "Must not commit", 1)
	call(http.MethodPatch, resourcePath, bearer, originalVersion, stale, http.StatusPreconditionFailed)
	invalid := strings.Replace(patch, `"value":"Employee"`, `"value":false`, 1)
	call(http.MethodPatch, resourcePath, bearer, next, invalid, http.StatusBadRequest)
	got, version = call(http.MethodGet, resourcePath, bearer, "", "", http.StatusOK)
	assertEmployment(got, "Principal Engineer", "Employee")
	if version != next {
		t.Fatal("denied employment mutation changed the stored version")
	}
	const search = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"userType eq \"EMPLOYEE\"","sortBy":"title","startIndex":1,"count":1,"attributes":["title"]}`
	page, _ := call(http.MethodPost, "/scim/v2/Users/.search", bearer, "", search, http.StatusOK)
	resources, ok := page["Resources"].([]any)
	if !ok || len(resources) != 1 || page["totalResults"] != float64(1) || page["startIndex"] != float64(1) || page["itemsPerPage"] != float64(1) {
		t.Fatal("employment query lost exact native snapshot totals")
	}
	assertEmployment(resources[0].(map[string]any), "Principal Engineer", nil)
	const replace = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"reference-employment-profile","title":"Consultant"}`
	replaced, final := call(http.MethodPut, resourcePath, bearer, next, replace, http.StatusOK)
	assertEmployment(replaced, "Consultant", nil)
	got, version = call(http.MethodGet, resourcePath, bearer, "", "", http.StatusOK)
	assertEmployment(got, "Consultant", nil)
	if final == "" || version != final {
		t.Fatal("employment replacement lost its authoritative stored version")
	}
	call(http.MethodDelete, resourcePath, bearer, final, "", http.StatusNoContent)
	call(http.MethodGet, resourcePath, bearer, "", "", http.StatusNotFound)
}
