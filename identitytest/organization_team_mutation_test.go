package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func teamMutationCalls(t *testing.T, server *httptest.Server) map[string]func(testing.TB, context.Context) (*http.Response, error) {
	t.Helper()
	base := organizationCreateRequest(t, server)
	jar := &organizationCreateObservedJar{}
	base.Client.Jar = jar
	transport, timeout := base.Client.Transport, base.Client.Timeout
	base.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
		t.Error("team mutation invoked caller redirect policy")
		return nil
	}
	t.Cleanup(func() {
		if jar.reads.Load() != 0 || jar.writes.Load() != 0 || base.Client.Jar != jar || base.Client.Transport != transport || base.Client.Timeout != timeout {
			t.Error("team mutation accessed browser custody or changed caller client configuration")
		}
	})
	return map[string]func(testing.TB, context.Context) (*http.Response, error){
		"create": func(owner testing.TB, ctx context.Context) (*http.Response, error) {
			return identitytest.IdentitytestOrganizationTeamCreate(owner, ctx, identitytest.OrganizationTeamCreateRequest{
				Client: base.Client, Origin: base.Origin, Bearer: base.Bearer, OrganizationID: "Organization-Ö", TeamID: "Team-Ä",
				OrganizationVersion: 7, Name: "Engineering Ö", RequestKey: "team-original-create",
			})
		},
		"update": func(owner testing.TB, ctx context.Context) (*http.Response, error) {
			return identitytest.IdentitytestOrganizationTeamUpdate(owner, ctx, identitytest.OrganizationTeamUpdateRequest{
				Client: base.Client, Origin: base.Origin, Bearer: base.Bearer, OrganizationID: "Organization-Ö", TeamID: "Team-Ä",
				OrganizationVersion: 9, TeamVersion: 2, Name: "Platform Ö", RequestKey: "team-original-update",
			})
		},
		"delete": func(owner testing.TB, ctx context.Context) (*http.Response, error) {
			return identitytest.IdentitytestOrganizationTeamDelete(owner, ctx, identitytest.OrganizationTeamDeleteRequest{
				Client: base.Client, Origin: base.Origin, Bearer: base.Bearer, OrganizationID: "Organization-Ö", TeamID: "Team-Ä",
				OrganizationVersion: 10, TeamVersion: 3,
			})
		},
	}
}

func TestIdentitytestOrganizationTeamMutationExactIntentAndExplicitRetry(t *testing.T) {
	for _, operation := range []string{"create", "update", "delete"} {
		t.Run(operation, func(t *testing.T) {
			var calls atomic.Int32
			var original string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := calls.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || r.Method != http.MethodPost || r.URL.Path != "/v1/organization/team/"+operation || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != int64(len(body)) {
					t.Error("team mutation changed the exact native POST endpoint")
				}
				if r.Header.Get("Authorization") != "Bearer "+organizationCreateBearer || len(r.Header.Values("Authorization")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Cookies()) != 0 || r.Header.Get("Origin") != "" || r.Header.Get("X-CSRF-Token") != "" {
					t.Error("team mutation replaced original bearer authority")
				}
				wantKey := "team-original-" + operation
				want := `{"organizationID":"Organization-Ö","teamID":"Team-Ä","organizationVersion":7,"name":"Engineering Ö"}`
				switch operation {
				case "update":
					want = `{"organizationID":"Organization-Ö","teamID":"Team-Ä","organizationVersion":9,"teamVersion":2,"name":"Platform Ö"}`
				case "delete":
					wantKey = ""
					want = `{"organizationID":"Organization-Ö","teamID":"Team-Ä","organizationVersion":10,"teamVersion":3}`
				}
				if string(body) != want || r.Header.Get("Idempotency-Key") != wantKey || operation == "delete" && len(r.Header.Values("Idempotency-Key")) != 0 || operation != "delete" && len(r.Header.Values("Idempotency-Key")) != 1 {
					t.Error("team mutation changed exact fields, versions or original key policy")
				}
				if call == 1 {
					original = string(body)
				} else if string(body) != original {
					t.Error("explicit retry changed the original native intent")
				}
				w.Header().Set("Cache-Control", "no-store")
				http.SetCookie(w, &http.Cookie{Name: "native", Value: "synthetic-team-response", Path: "/", Secure: true})
				_, _ = io.WriteString(w, `{"committed":true,"native":"original-result"}`)
			}))
			t.Cleanup(server.Close)
			invoke := teamMutationCalls(t, server)[operation]
			for range 2 {
				response, err := invoke(t, t.Context())
				if err != nil || response == nil {
					t.Fatal("original team mutation did not return HTTP response")
				}
				body, err := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if err != nil || string(body) != `{"committed":true,"native":"original-result"}` || response.Request.GetBody != nil || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 1 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					t.Fatal("team mutation changed native result or enabled implicit replay")
				}
			}
			if calls.Load() != 2 {
				t.Fatal("team mutation issued an unsolicited request")
			}
		})
	}
}

func TestIdentitytestOrganizationTeamMutationPreservesUnreadNativeResponses(t *testing.T) {
	for _, operation := range []string{"create", "update", "delete"} {
		for _, status := range []int{200, 403, 409, 429, 503, 307} {
			t.Run(fmt.Sprintf("%s-%d", operation, status), func(t *testing.T) {
				var calls atomic.Int32
				release := make(chan struct{})
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					_, _ = io.Copy(io.Discard, r.Body)
					w.Header().Set("Location", "https://"+r.Host+"/other")
					w.Header().Set("X-Native-Outcome", "retained")
					w.WriteHeader(status)
					w.(http.Flusher).Flush()
					select {
					case <-release:
						_, _ = io.WriteString(w, `{"native":"team-outcome"}`)
					case <-r.Context().Done():
					}
				}))
				t.Cleanup(server.Close)
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				response, err := teamMutationCalls(t, server)[operation](t, ctx)
				close(release)
				if err != nil || response == nil {
					t.Fatal("team mutation read the withheld response or interpreted its status")
				}
				body, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				deadline, bounded := response.Request.Context().Deadline()
				wantDeadline, _ := ctx.Deadline()
				if readErr != nil || string(body) != `{"native":"team-outcome"}` || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || calls.Load() != 1 || !bounded || !deadline.Equal(wantDeadline) {
					t.Fatal("team mutation changed native response, followed redirect or extended deadline")
				}
			})
		}
	}
}

func TestIdentitytestOrganizationTeamMutationRejectsInvalidInputsBeforeIO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.OrganizationTeamCreateRequest)
	}{
		{"no client", func(r *identitytest.OrganizationTeamCreateRequest) { r.Client = nil }},
		{"no bearer", func(r *identitytest.OrganizationTeamCreateRequest) { r.Bearer = "" }},
		{"no organization", func(r *identitytest.OrganizationTeamCreateRequest) { r.OrganizationID = "" }},
		{"no team", func(r *identitytest.OrganizationTeamCreateRequest) { r.TeamID = "" }},
		{"padded team", func(r *identitytest.OrganizationTeamCreateRequest) { r.TeamID = "Team A" }},
		{"oversized team", func(r *identitytest.OrganizationTeamCreateRequest) { r.TeamID = strings.Repeat("t", 129) }},
		{"zero organization version", func(r *identitytest.OrganizationTeamCreateRequest) { r.OrganizationVersion = 0 }},
		{"overflow organization version", func(r *identitytest.OrganizationTeamCreateRequest) { r.OrganizationVersion = ^uint64(0) }},
		{"empty name", func(r *identitytest.OrganizationTeamCreateRequest) { r.Name = "" }},
		{"padded name", func(r *identitytest.OrganizationTeamCreateRequest) { r.Name = " Team" }},
		{"oversized name", func(r *identitytest.OrganizationTeamCreateRequest) { r.Name = strings.Repeat("n", 257) }},
		{"no key", func(r *identitytest.OrganizationTeamCreateRequest) { r.RequestKey = "" }},
		{"foreign origin", func(r *identitytest.OrganizationTeamCreateRequest) { r.Origin = "https://example.invalid:8443" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := organizationCreateRequest(t, server)
			request := identitytest.OrganizationTeamCreateRequest{Client: base.Client, Origin: base.Origin, Bearer: base.Bearer,
				OrganizationID: "Org-A", TeamID: "Team-A", OrganizationVersion: 1, Name: "Team", RequestKey: "team-create"}
			test.change(&request)
			response, err := identitytest.IdentitytestOrganizationTeamCreate(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
				t.Fatal("invalid team creation was accepted")
			}
			update := identitytest.OrganizationTeamUpdateRequest{Client: request.Client, Origin: request.Origin, Bearer: request.Bearer,
				OrganizationID: request.OrganizationID, TeamID: request.TeamID, OrganizationVersion: request.OrganizationVersion,
				TeamVersion: 1, Name: request.Name, RequestKey: request.RequestKey}
			response, err = identitytest.IdentitytestOrganizationTeamUpdate(t, t.Context(), update)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
				t.Fatal("invalid team update was accepted")
			}
		})
	}
	for _, version := range []uint64{0, ^uint64(0)} {
		base := organizationCreateRequest(t, server)
		response, err := identitytest.IdentitytestOrganizationTeamUpdate(t, t.Context(), identitytest.OrganizationTeamUpdateRequest{Client: base.Client,
			Origin: base.Origin, Bearer: base.Bearer, OrganizationID: "Org-A", TeamID: "Team-A", OrganizationVersion: 1,
			TeamVersion: version, Name: "Team", RequestKey: "team-update"})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
			t.Fatal("unusable team update version was accepted")
		}
		for _, orgVersion := range []uint64{1, version} {
			response, err = identitytest.IdentitytestOrganizationTeamDelete(t, t.Context(), identitytest.OrganizationTeamDeleteRequest{Client: base.Client,
				Origin: base.Origin, Bearer: base.Bearer, OrganizationID: "Org-A", TeamID: "Team-A", OrganizationVersion: orgVersion, TeamVersion: version})
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
				t.Fatal("unusable terminal team version was accepted")
			}
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid team mutation reached the service")
	}
}

func TestIdentitytestOrganizationTeamMutationRequiresLifecycleAndCleansResponse(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	for operation, invoke := range teamMutationCalls(t, server) {
		t.Run(operation, func(t *testing.T) {
			var absent *testing.T
			for _, owner := range []testing.TB{nil, absent} {
				response, err := invoke(owner, t.Context())
				if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
					t.Fatal("team mutation accepted absent lifecycle ownership")
				}
			}
			response, err := invoke(t, nil)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
				t.Fatal("team mutation accepted absent context")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if response, err := invoke(t, ctx); response != nil || !errors.Is(err, context.Canceled) {
				t.Fatal("team mutation did not retain original cancellation")
			}
			t.Run("response owner", func(t *testing.T) {
				response, err = invoke(t, context.Background())
				if err != nil || response == nil || response.Request.Context().Err() != nil {
					t.Fatal("team mutation canceled the body before caller ownership")
				}
			})
			if response == nil || response.Request.Context().Err() == nil {
				t.Fatal("test cleanup did not cancel team response IO")
			}
			if _, err := response.Body.Read(make([]byte, 1)); err == nil {
				t.Fatal("test cleanup did not close the team response")
			}
		})
	}
}

func TestIdentitytestOrganizationTeamMutationRequestsRedactCustody(t *testing.T) {
	for _, request := range []any{
		identitytest.OrganizationTeamCreateRequest{Bearer: "private-bearer", RequestKey: "private-key", Name: "private-name"},
		identitytest.OrganizationTeamUpdateRequest{Bearer: "private-bearer", RequestKey: "private-key", Name: "private-name"},
		identitytest.OrganizationTeamDeleteRequest{Bearer: "private-bearer", TeamID: "private-team"},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if strings.Contains(fmt.Sprintf(verb, request), "private-") {
				t.Fatal("request formatting disclosed borrowed custody")
			}
		}
		if _, err := json.Marshal(request); err == nil {
			t.Fatal("request serialization disclosed borrowed custody")
		}
		if _, err := request.(interface{ MarshalText() ([]byte, error) }).MarshalText(); err == nil {
			t.Fatal("text serialization disclosed borrowed custody")
		}
	}
}
