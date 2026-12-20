//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresSCIMPhoneNumbersHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true,
		scimManagedUsersList: true, scimManagedUsersGet: true, scimManagedUsersCreate: true,
		scimManagedUsersReplace: true, scimManagedUsersPatch: true, scimManagedUsersDelete: true,
		scimManagedUsersSearch: true, scimPhoneNumbers: &referenceSCIMPhoneNumbersWitness{},
	})
}

type referenceSCIMPhoneNumbersWitness struct{}

func (*referenceSCIMPhoneNumbersWitness) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource) {
	t.Helper()
	profile := c.HTTPManagedSCIMUsersList.Native
	if profile == nil {
		t.Fatal("phone journey requires the selected managed native owner")
	}
	_, bearer := referenceManagedUsersConnection(t, ctx, c, features, cookies, csrf, source, *profile)
	call := func(method, path, token, etag, body string, status int) (map[string]any, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewBufferString(body))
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
			t.Fatal("phone profile HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(resp.Body, 8193))
		closeErr := resp.Body.Close()
		if resp.StatusCode != status || resp.TLS == nil || readErr != nil || closeErr != nil || len(wire) > 8192 {
			t.Fatalf("phone profile status %d want %d; cleanup %v/%v", resp.StatusCode, status, readErr, closeErr)
		}
		if bytes.Contains(wire, []byte(bearer)) || resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("phone projection disclosed credential or changed session/cache policy")
		}
		doc := map[string]any{}
		if len(wire) != 0 && json.Unmarshal(wire, &doc) != nil {
			t.Fatal("invalid phone profile response")
		}
		return doc, resp.Header.Get("ETag")
	}
	const create = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"reference-phone-profile","phoneNumbers":[{"value":"tel:+1-201-555-0123","type":"work","primary":true}]}`
	created, version := call(http.MethodPost, "/scim/v2/Users", bearer, "", create, http.StatusCreated)
	id, ok := created["id"].(string)
	if !ok || id == "" || version == "" {
		t.Fatal("phone create lost authoritative resource metadata")
	}
	path := "/scim/v2/Users/" + id
	assertPhone := func(doc map[string]any, value string) {
		t.Helper()
		phones, ok := doc["phoneNumbers"].([]any)
		if !ok || len(phones) != 1 || phones[0].(map[string]any)["value"] != value {
			t.Fatal("durable phone projection differs from accepted value")
		}
	}
	assertPhone(created, "tel:+1-201-555-0123")
	got, _ := call(http.MethodGet, path, bearer, "", "", http.StatusOK)
	assertPhone(got, "tel:+1-201-555-0123")
	call(http.MethodGet, path, "", "", "", http.StatusUnauthorized)
	const patch = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"phoneNumbers[type eq \"work\"].value","value":"tel:+1-201-555-0124"}]}`
	patched, next := call(http.MethodPatch, path, bearer, version, patch, http.StatusOK)
	assertPhone(patched, "tel:+1-201-555-0124")
	if next == "" || next == version {
		t.Fatal("phone PATCH did not advance version")
	}
	stalePatch := strings.Replace(patch, "tel:+1-201-555-0124", "tel:+1-201-555-0999", 1)
	call(http.MethodPatch, path, bearer, version, stalePatch, http.StatusPreconditionFailed)
	got, _ = call(http.MethodGet, path, bearer, "", "", http.StatusOK)
	assertPhone(got, "tel:+1-201-555-0124")
	const search = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"phoneNumbers[type eq \"WORK\" and value eq \"tel:+1-201-555-0124\"]","sortBy":"phoneNumbers","count":1,"attributes":["phoneNumbers.value"]}`
	page, _ := call(http.MethodPost, "/scim/v2/Users/.search", bearer, "", search, http.StatusOK)
	resources, ok := page["Resources"].([]any)
	if !ok || len(resources) != 1 || page["totalResults"] != float64(1) || page["itemsPerPage"] != float64(1) {
		t.Fatal("phone filter did not use one exact native snapshot")
	}
	assertPhone(resources[0].(map[string]any), "tel:+1-201-555-0124")
	const replace = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"reference-phone-profile"}`
	replaced, final := call(http.MethodPut, path, bearer, next, replace, http.StatusOK)
	if replaced["phoneNumbers"] != nil {
		t.Fatal("replace retained omitted phone projection")
	}
	call(http.MethodDelete, path, bearer, final, "", http.StatusNoContent)
	call(http.MethodGet, path, bearer, "", "", http.StatusNotFound)
}
