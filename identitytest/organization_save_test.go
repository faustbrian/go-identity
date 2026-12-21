package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestOrganizationSavePreservesExactIntentAndPublicOutcome(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict, http.StatusServiceUnavailable, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprintf("status-%d", status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/v1/organization/update" || r.URL.RawQuery != "" ||
					r.Header.Get("Authorization") != "Bearer "+organizationCreateBearer || r.Header.Get("Idempotency-Key") != "original-save-key" ||
					len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" || r.Header.Get("Origin") != "" {
					t.Error("save changed the ordinary update operation or borrowed authority")
				}
				var body struct {
					ID      string `json:"organizationID"`
					Version uint64 `json:"organizationVersion"`
					Name    string `json:"name"`
					Slug    string `json:"slug"`
				}
				decoder := json.NewDecoder(r.Body)
				decoder.DisallowUnknownFields()
				if decoder.Decode(&body) != nil || body.ID != "Fixture-Organization" || body.Version != 7 || body.Name != "Saved Örganization" || body.Slug != "saved-organization" {
					t.Error("save changed explicit organization metadata or its expected version")
				}
				w.Header().Set("Location", "https://foreign.invalid/unchosen")
				w.Header().Set("X-Native-Outcome", "retained")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"native":"unchanged"}`)
			}))
			t.Cleanup(server.Close)
			base := organizationCreateRequest(t, server)
			jar := &organizationCreateObservedJar{}
			base.Client.Jar = jar
			req := identitytest.OrganizationUpdateRequest{Client: base.Client, Origin: base.Origin, Bearer: base.Bearer,
				OrganizationID: "Fixture-Organization", OrganizationVersion: 7,
				Name: "Saved Örganization", Slug: "saved-organization", RequestKey: "original-save-key"}
			response, err := identitytest.IdentitytestOrganizationSave(t, t.Context(), req)
			if err != nil || response == nil {
				t.Fatal("save did not return the ordinary public response")
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != status || string(body) != `{"native":"unchanged"}` || response.Header.Get("X-Native-Outcome") != "retained" ||
				response.Request.URL.String() != server.URL+"/v1/organization/update" || response.Request.GetBody != nil || calls.Load() != 1 {
				t.Fatal("save consumed the outcome, followed a redirect or enabled replay")
			}
			if jar.reads.Load() != 0 || jar.writes.Load() != 0 || base.Client.Jar != jar {
				t.Fatal("save accessed or replaced ambient browser authority")
			}
		})
	}
}

func TestIdentitytestOrganizationSaveRejectsAbsentOwnerAndInvalidVersion(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestOrganizationSave(owner, t.Context(), identitytest.OrganizationUpdateRequest{})
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) || invalid.Field != "owner" {
			t.Fatal("save accepted absent test ownership")
		}
	}
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	base := organizationCreateRequest(t, server)
	for _, version := range []uint64{0, ^uint64(0)} {
		req := identitytest.OrganizationUpdateRequest{Client: base.Client, Origin: base.Origin, Bearer: base.Bearer,
			OrganizationID: "Fixture-Organization", OrganizationVersion: version,
			Name: "Saved organization", Slug: "saved-organization", RequestKey: "original-save-key"}
		response, err := identitytest.IdentitytestOrganizationSave(t, t.Context(), req)
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) || calls.Load() != 0 {
			t.Fatal("save guessed an expected version or contacted the service")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	response, err := identitytest.IdentitytestOrganizationSave(t, ctx, identitytest.OrganizationUpdateRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("save replaced the original cancellation")
	}
}

func TestIdentitytestOrganizationSaveCleanupClosesResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("own response lifetime", func(t *testing.T) {
		base := organizationCreateRequest(t, server)
		var err error
		response, err = identitytest.IdentitytestOrganizationSave(t, t.Context(), identitytest.OrganizationUpdateRequest{
			Client: base.Client, Origin: base.Origin, Bearer: base.Bearer,
			OrganizationID: "Fixture-Organization", OrganizationVersion: 7,
			Name: "Saved organization", Slug: "saved-organization", RequestKey: "original-save-key",
		})
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("save ended the response lifetime before the owning test")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("owning test cleanup did not cancel response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("owning test cleanup did not close the response body")
	}
}

func ExampleIdentitytestOrganizationSave() {
	saveFixture := func(t testing.TB, ctx context.Context, client *http.Client, origin, bearer, key, id string, version uint64) {
		t.Helper()
		response, err := identitytest.IdentitytestOrganizationSave(t, ctx, identitytest.OrganizationUpdateRequest{
			Client: client, Origin: origin, Bearer: bearer, RequestKey: key,
			OrganizationID: id, OrganizationVersion: version,
			Name: "Saved test organization", Slug: "saved-test-organization",
		})
		if err != nil {
			t.Fatal("organization save did not return a response")
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatal("organization save was not accepted")
		}
		// Decode and assert the native commit outcome before using the update.
	}
	_ = saveFixture
}
