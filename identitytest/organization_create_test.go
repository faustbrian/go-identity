package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const organizationCreateBearer = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"

func TestIdentitytestOrganizationCreatePreservesBearerAndNativeResponse(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict, http.StatusServiceUnavailable, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprintf("status-%d", status), func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/v1/organization/create" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Authorization")) != 1 || r.Header.Get("Authorization") != "Bearer "+organizationCreateBearer || r.Header.Get("Idempotency-Key") != "original-organization-create-key" || len(r.Header.Values("Idempotency-Key")) != 1 {
					t.Error("organization create changed the selected native request")
				}
				if len(r.Cookies()) != 0 || len(r.Header.Values("X-CSRF-Token")) != 0 || len(r.Header.Values("Origin")) != 0 {
					t.Error("organization create introduced browser or alternate authority")
				}
				var body map[string]string
				if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 2 || body["name"] != "Original Örganization & Co." || body["slug"] != "original-organization" {
					t.Error("organization create changed native name or slug")
				}
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "synthetic-private-cookie", Path: "/", Secure: true})
				w.WriteHeader(status)
				io.WriteString(w, "unchanged-native-organization-outcome")
			}))
			t.Cleanup(server.Close)
			request := organizationCreateRequest(t, server)
			jar := &organizationCreateObservedJar{}
			request.Client.Jar = jar
			transport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestOrganizationCreate(t, context.Background(), request)
			if err != nil || response == nil {
				t.Fatal("finite organization create failed")
			}
			defer response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			body, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(body) != "unchanged-native-organization-outcome" || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 || response.Request.URL.String() != server.URL+"/v1/organization/create" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("organization create consumed, reconstructed or reclassified the native response")
			}
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || response.Request.GetBody != nil || calls.Load() != 1 {
				t.Fatal("organization create lost its bound or made a sent body replayable")
			}
			if jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.Client.Jar != jar || request.Client.Transport != transport || request.Client.Timeout != 0 {
				t.Fatal("organization create accessed cookie custody or mutated caller configuration")
			}
		})
	}
}

func TestIdentitytestOrganizationCreateRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.OrganizationCreateRequest)
	}{
		{"no client", func(r *identitytest.OrganizationCreateRequest) { r.Client = nil }},
		{"default transport", func(r *identitytest.OrganizationCreateRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *identitytest.OrganizationCreateRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.OrganizationCreateRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"proxy", func(r *identitytest.OrganizationCreateRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *identitytest.OrganizationCreateRequest) { r.Origin = "https://example.invalid:8443" }},
		{"origin path", func(r *identitytest.OrganizationCreateRequest) { r.Origin += "/" }},
		{"no bearer", func(r *identitytest.OrganizationCreateRequest) { r.Bearer = "" }},
		{"bearer header injection", func(r *identitytest.OrganizationCreateRequest) { r.Bearer += "\r\nprivate" }},
		{"prefixed bearer", func(r *identitytest.OrganizationCreateRequest) { r.Bearer = "Bearer " + r.Bearer }},
		{"no name", func(r *identitytest.OrganizationCreateRequest) { r.Name = "" }},
		{"oversized name", func(r *identitytest.OrganizationCreateRequest) { r.Name = strings.Repeat("n", 257) }},
		{"invalid UTF-8 name", func(r *identitytest.OrganizationCreateRequest) { r.Name = "\xff" }},
		{"padded name", func(r *identitytest.OrganizationCreateRequest) { r.Name = " name " }},
		{"control name", func(r *identitytest.OrganizationCreateRequest) { r.Name = "name\nline" }},
		{"no slug", func(r *identitytest.OrganizationCreateRequest) { r.Slug = "" }},
		{"oversized slug", func(r *identitytest.OrganizationCreateRequest) { r.Slug = strings.Repeat("s", 64) }},
		{"uppercase slug", func(r *identitytest.OrganizationCreateRequest) { r.Slug = "Original" }},
		{"leading separator", func(r *identitytest.OrganizationCreateRequest) { r.Slug = "-original" }},
		{"trailing separator", func(r *identitytest.OrganizationCreateRequest) { r.Slug = "original-" }},
		{"no request key", func(r *identitytest.OrganizationCreateRequest) { r.RequestKey = "" }},
		{"invalid request key", func(r *identitytest.OrganizationCreateRequest) { r.RequestKey = "private\r\nheader" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := organizationCreateRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestOrganizationCreate(t, context.Background(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid organization create was not safely rejected")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid organization create reached the network")
	}
}

func TestIdentitytestOrganizationCreateCancellationAndCleanup(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestOrganizationCreate(owner, context.Background(), identitytest.OrganizationCreateRequest{})
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("organization create accepted absent test ownership")
		}
	}
	response, err := identitytest.IdentitytestOrganizationCreate(t, nil, identitytest.OrganizationCreateRequest{})
	var invalid identity.InvalidInputError
	if response != nil || !errors.As(err, &invalid) {
		t.Fatal("organization create accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	response, err = identitytest.IdentitytestOrganizationCreate(t, ctx, identitytest.OrganizationCreateRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("organization create lost original cancellation")
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	t.Run("final body lifetime without a browser jar", func(t *testing.T) {
		request := organizationCreateRequest(t, server)
		request.Client.Jar = nil
		response, err = identitytest.IdentitytestOrganizationCreate(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("organization create canceled the response before caller ownership")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel organization response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the credential-bearing response")
	}
}

func TestIdentitytestOrganizationCreateDoesNotReplayUncertainSubmission(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not exercise uncertain HTTP submission")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	request := organizationCreateRequest(t, server)
	response, err := identitytest.IdentitytestOrganizationCreate(t, context.Background(), request)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || calls.Load() != 1 || strings.Contains(err.Error(), organizationCreateBearer) || request.RequestKey != "original-organization-create-key" {
		t.Fatal("uncertain organization create was retried, leaked custody or lost its original key")
	}
}

func TestOrganizationCreateRequestRedactsFormattingAndSerialization(t *testing.T) {
	request := identitytest.OrganizationCreateRequest{Origin: "https://private.invalid:8443", Bearer: "synthetic-private-bearer", Name: "private-name", Slug: "private-slug", RequestKey: "private-key"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("organization-create formatting disclosed private inputs")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("organization-create request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("organization-create request allowed implicit text export")
	}
}

func organizationCreateRequest(t testing.TB, server *httptest.Server) identitytest.OrganizationCreateRequest {
	t.Helper()
	login := passwordLoginRequest(t, server)
	return identitytest.OrganizationCreateRequest{Client: login.Client, Origin: server.URL, Bearer: organizationCreateBearer, Name: "Original Örganization & Co.", Slug: "original-organization", RequestKey: "original-organization-create-key"}
}

type organizationCreateObservedJar struct{ reads, writes atomic.Int32 }

func (j *organizationCreateObservedJar) Cookies(*url.URL) []*http.Cookie {
	j.reads.Add(1)
	return []*http.Cookie{{Name: "__Host-session", Value: "synthetic-private-ambient-session"}}
}

func (j *organizationCreateObservedJar) SetCookies(*url.URL, []*http.Cookie) {
	j.writes.Add(1)
}
