//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"testing"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestReferencePostgresSCIMManagedUsersSearchHTTPS(t *testing.T) {
	t.Run("standalone-user-search", func(t *testing.T) {
		proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
			postgresBaseline: true, organization: true, scimManagedUsersSearch: true,
		})
	})
	t.Run("with-user-list-and-get", func(t *testing.T) {
		proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
			postgresBaseline: true, organization: true, scimManagedUsersSearch: true,
			scimManagedUsersList: true, scimManagedUsersGet: true,
		})
	})
}

func configureReferenceSCIMManagedUsersSearch(c *reference.StoreConfiguration) {
	n := &reference.HTTPManagedSCIMUsersSearchConfiguration{}
	if c.HTTPManagedSCIMUsersList == nil && c.HTTPManagedSCIMUsersGet == nil {
		profile := referenceManagedSCIMNativeConfiguration(c.HTTPManagedSCIMCreate)
		n.Native = &profile
		c.HTTPManagedSCIMCreate = nil
		if c.SCIMBulk == nil {
			n.RateNamespace, n.RateKey = "reference-scim-users-search", [32]byte{0xb8}
		}
	}
	c.HTTPManagedSCIMUsersSearch = n
}

func proveReferenceSCIMUsersSearchRejectsCompetingOwners(t *testing.T, c reference.StoreConfiguration, deps reference.ReferenceDependencies) {
	t.Helper()
	invalid := func(selected reference.HTTPManagedSCIMUsersSearchConfiguration) {
		t.Helper()
		c.HTTPManagedSCIMUsersSearch = &selected
		stores, err := reference.ComposeStores(c, deps)
		if err == nil {
			_ = stores.Close(t.Context())
		}
		var input identity.InvalidInputError
		if !errors.As(err, &input) || input.Field != "reference_http_managed_scim_users_search" {
			t.Fatal("competing managed User Search owner reached construction", err)
		}
	}
	selected := *c.HTTPManagedSCIMUsersSearch
	if c.HTTPManagedSCIMUsersList != nil || c.HTTPManagedSCIMUsersGet != nil {
		competingNative := selected
		if c.HTTPManagedSCIMUsersList != nil {
			competingNative.Native = c.HTTPManagedSCIMUsersList.Native
		} else {
			competingNative.Native = c.HTTPManagedSCIMUsersGet.Native
		}
		invalid(competingNative)
		competingRate := selected
		competingRate.RateNamespace, competingRate.RateKey = "separate-search-budget", [32]byte{1}
		invalid(competingRate)
		return
	}
	missingNative := selected
	missingNative.Native = nil
	invalid(missingNative)
	missingRate := selected
	missingRate.RateNamespace, missingRate.RateKey = "", [32]byte{}
	invalid(missingRate)
}

func proveReferenceSCIMUsersSearchHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource) {
	t.Helper()
	profile := c.HTTPManagedSCIMUsersSearch.Native
	if profile == nil && c.HTTPManagedSCIMUsersList != nil {
		profile = c.HTTPManagedSCIMUsersList.Native
	}
	if profile == nil && c.HTTPManagedSCIMUsersGet != nil {
		profile = c.HTTPManagedSCIMUsersGet.Native
	}
	if profile == nil {
		t.Fatal("Search journey requires the selected managed native owner")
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
	key, err := identity.NewIdempotencyKey([]byte("reference-search-other-provider"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := native.ConnectionCreate(ctx, scimpg.ConnectionCreateRequest{Authentication: human.auth,
		OrganizationID: source.config.Scope.OrganizationID, ProviderID: "reference-search-other-provider", Mappings: mappings, IdempotencyKey: key})
	if err != nil || other.Bearer.Token() == "" {
		t.Fatal("issue second provider-scoped Search connection", err)
	}
	if c.HTTPManagedSCIMUsersList != nil {
		proveReferenceSCIMUsersListTLS(t, ctx, client, base, native, bearer, false, c.HTTPManagedSCIMUsersGet != nil)
	}
	if c.HTTPManagedSCIMUsersGet != nil {
		proveReferenceSCIMUsersGetTLS(t, ctx, client, base, native, bearer, source.bearer.Token(), cookies, false)
	}
	proveReferenceSCIMUsersSearchTLS(t, ctx, client, base, native, bearer, other.Bearer.Token(), source.bearer.Token(), cookies, source)
}

func proveReferenceSCIMUsersSearchTLS(t *testing.T, ctx context.Context, client *http.Client, base string, native *scimpg.ManagedConnectionService, bearer, otherBearer, configuredBearer string, cookies []*http.Cookie, source referenceDirectorySCIMSource) {
	t.Helper()
	credential := authentication.NewBearerCredential(bearer)
	ids := make(map[string]string)
	for i, name := range []string{"reference-search-charlie", "reference-search-alpha", "reference-search-bravo", "reference-search-other-provider"} {
		selected := credential
		if i == 3 {
			selected = authentication.NewBearerCredential(otherBearer)
		}
		created, err := native.ExecuteManagedProvisioning(ctx, otpTenant, scim.Request{
			Operation: scim.UserCreate, Credential: selected, IdempotencyKey: "reference-search-seed-" + strconv.Itoa(i),
			ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"` + name + `","externalId":"not-projected"}`),
		})
		var resource struct {
			ID string `json:"id"`
		}
		if err != nil || created.Status != http.StatusCreated || json.Unmarshal(created.Body, &resource) != nil || resource.ID == "" {
			t.Fatal("seed persisted provider-scoped Search resource", err)
		}
		ids[name] = resource.ID
	}
	const searchPath = "/scim/v2/Users/.search"
	call := func(method, path, token string, input []byte, wantStatus int, protocol bool, changes ...func(*http.Request)) ([]byte, http.Header, int) {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(input))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", "application/scim+json")
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		for _, change := range changes {
			change(request)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("managed User Search TLS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		status := response.StatusCode
		if (wantStatus != 0 && status != wantStatus) || (wantStatus == 0 && status != http.StatusOK && status != http.StatusTooManyRequests) || readErr != nil || closeErr != nil || len(wire) > 1<<20 || (response.Header.Get("Content-Type") == "application/scim+json") != protocol {
			t.Fatalf("managed User Search TLS %s %s: status %d want %d; media %q, cleanup %v/%v", method, path, status, wantStatus, response.Header.Get("Content-Type"), readErr, closeErr)
		}
		if response.Header.Get("Set-Cookie") != "" || response.Header.Get("Location") != "" || response.Header.Get("ETag") != "" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("Search changed read-only protocol headers or browser session custody")
		}
		for _, secret := range []string{bearer, otherBearer, configuredBearer, cookies[0].Value} {
			if secret != "" && bytes.Contains(wire, []byte(secret)) {
				t.Fatal("Search disclosed credential custody")
			}
		}
		if status != http.StatusOK {
			for name, id := range ids {
				if bytes.Contains(wire, []byte(name)) || bytes.Contains(wire, []byte(id)) {
					t.Fatal("denied Search disclosed a native User")
				}
			}
			if protocol {
				var denial struct {
					Schemas []string `json:"schemas"`
					Status  string   `json:"status"`
				}
				if json.Unmarshal(wire, &denial) != nil || len(denial.Schemas) != 1 || denial.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:Error" || denial.Status != strconv.Itoa(status) {
					t.Fatal("Search denial changed exact SCIM error status/schema")
				}
			}
		}
		return wire, response.Header.Clone(), status
	}
	const searchPrefix = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:SearchRequest"],"filter":"userName sw \"reference-search-\""`
	for _, selection := range []struct {
		suffix          string
		start, count    int
		projectUserName bool
		excludeUserName bool
	}{
		{`,"sortBy":"userName","sortOrder":"descending","startIndex":2,"count":1,"attributes":["userName"]}`, 2, 1, true, false},
		{`,"count":0}`, 1, 0, false, false},
		{`,"sortBy":"userName","excludedAttributes":["userName"]}`, 1, 3, false, true},
	} {
		body := []byte(searchPrefix + selection.suffix)
		expected, err := native.ExecuteManagedAdmittedUserSearch(ctx, otpTenant, scim.Request{
			Operation: scim.UserSearch, Credential: credential, ContentType: "application/scim+json", Body: body,
		}, func(context.Context, scim.ProtocolClient) *scim.Error { return nil })
		if err != nil || expected.Status != http.StatusOK {
			t.Fatal("read actual native scoped Search oracle", err)
		}
		wire, _, _ := call(http.MethodPost, searchPath, bearer, body, http.StatusOK, true)
		if !bytes.Equal(wire, expected.Body) || bytes.Contains(wire, []byte(ids["reference-search-other-provider"])) {
			t.Fatal("TLS Search changed native filter, sort, page, projection or provider scope")
		}
		var page struct {
			Schemas      []string         `json:"schemas"`
			TotalResults int              `json:"totalResults"`
			StartIndex   int              `json:"startIndex"`
			ItemsPerPage int              `json:"itemsPerPage"`
			Resources    []map[string]any `json:"Resources"`
		}
		if json.Unmarshal(wire, &page) != nil || len(page.Schemas) != 1 || page.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:ListResponse" || page.TotalResults != 3 || page.StartIndex != selection.start || page.ItemsPerPage != selection.count || len(page.Resources) != selection.count {
			t.Fatal("Search omitted its exact scoped RFC ListResponse")
		}
		if selection.projectUserName && (page.Resources[0]["id"] != ids["reference-search-bravo"] || page.Resources[0]["userName"] != "reference-search-bravo" || page.Resources[0]["externalId"] != nil) {
			t.Fatal("Search ignored selected sort, pagination or attributes")
		}
		if selection.excludeUserName {
			for _, resource := range page.Resources {
				if resource["userName"] != nil {
					t.Fatal("Search ignored excludedAttributes")
				}
			}
		}
	}
	rateState := func() string {
		t.Helper()
		var state string
		if err := source.pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(jsonb_build_object('key',encode(state_key,'hex'),'state',state,'expires',expires_at) ORDER BY state_key)::text,'[]') FROM public.rate_limit_states WHERE state->>'policy_id' LIKE 'identity-http-scim-protocol-%'`).Scan(&state); err != nil {
			t.Fatal("read actual protocol admission state", err)
		}
		return state
	}
	before := rateState()
	body := []byte(searchPrefix + `,"count":0}`)
	call(http.MethodPost, searchPath, "", body, http.StatusBadRequest, true, func(r *http.Request) { r.AddCookie(cookies[0]) })
	call(http.MethodPost, searchPath, "not-an-issued-managed-bearer", body, http.StatusUnauthorized, true)
	call(http.MethodPost, searchPath, configuredBearer, body, http.StatusUnauthorized, true)
	call(http.MethodPost, searchPath, bearer, body, http.StatusForbidden, true, func(r *http.Request) { r.Host = "localhost" })
	call(http.MethodPost, searchPath, bearer, body, http.StatusUnsupportedMediaType, true, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") })
	for _, malformed := range []string{`{`, `{"schemas":[]}`, searchPrefix + `,"count":1,"COUNT":2}`} {
		call(http.MethodPost, searchPath, bearer, []byte(malformed), http.StatusBadRequest, true)
	}
	for _, absent := range []string{"/scim/v2/.search", "/scim/v2/Groups/.search"} {
		call(http.MethodPost, absent, bearer, body, http.StatusNotFound, false)
	}
	if rateState() != before {
		t.Fatal("malformed, unknown-authority or unselected Search consumed protocol admission")
	}
	limited := false
	for attempt := 0; attempt < 180; attempt++ {
		wire, headers, status := call(http.MethodPost, searchPath, bearer, body, 0, true)
		if status == http.StatusTooManyRequests {
			want, err := json.Marshal(scim.NewError(http.StatusTooManyRequests, ""))
			retry, retryErr := strconv.Atoi(headers.Get("Retry-After"))
			if err != nil || !bytes.Equal(bytes.TrimSpace(wire), want) || retryErr != nil || retry < 1 || retry > 3600 {
				t.Fatal("Search rate denial lost stable redaction or bounded Retry-After")
			}
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("actual shared native protocol budget never denied Search")
	}
}
