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

const apiKeyCreateBearer = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"

func TestIdentitytestAPIKeyCreatePreservesPersonalIntentAndNativeResponse(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict, http.StatusServiceUnavailable, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(fmt.Sprintf("status-%d", status), func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			responseBody := `{"committed":true,"secret":"synthetic-reveal-once-secret","opaque":"` + strings.Repeat("x", 20000) + `"}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/v1/apikey/create" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Authorization")) != 1 || r.Header.Get("Authorization") != "Bearer "+apiKeyCreateBearer || r.Header.Get("Idempotency-Key") != "original-personal-apikey-create-key" || len(r.Header.Values("Idempotency-Key")) != 1 {
					t.Error("API-key create changed the selected native request")
				}
				if len(r.Cookies()) != 0 || len(r.Header.Values("X-CSRF-Token")) != 0 || len(r.Header.Values("Origin")) != 0 {
					t.Error("API-key create introduced browser or alternate authority")
				}
				var body map[string]json.RawMessage
				if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 3 || string(body["name"]) != `" Original\tÜser\nintegration "` || string(body["permissions"]) != `["invoice.read","invoice.write"]` || string(body["expiresAt"]) != `"2027-01-02T03:04:05.123456+02:00"` {
					t.Error("API-key create changed personal name, permission or absolute-expiry semantics")
				}
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "synthetic-private-cookie", Path: "/", Secure: true})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, responseBody)
			}))
			t.Cleanup(server.Close)
			request := apiKeyCreateRequest(t, server)
			jar := &organizationCreateObservedJar{}
			request.Client.Jar = jar
			transport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestAPIKeyCreate(t, context.Background(), request)
			if err != nil || response == nil {
				t.Fatal("finite personal API-key create failed")
			}
			defer response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			body, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(body) != responseBody || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 || response.Request.URL.String() != server.URL+"/v1/apikey/create" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("API-key create consumed, reconstructed or reclassified the native response")
			}
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || response.Request.GetBody != nil || calls.Load() != 1 {
				t.Fatal("API-key create lost its bound or made a sent body replayable")
			}
			if jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.Client.Jar != jar || request.Client.Transport != transport || request.Client.Timeout != 0 || request.RequestKey != "original-personal-apikey-create-key" {
				t.Fatal("API-key create accessed cookie custody or mutated caller configuration or key")
			}
		})
	}
}

func TestIdentitytestAPIKeyCreateReturnsBeforeReadingRevealOnceBody(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-release:
			_, _ = io.WriteString(w, "synthetic-reveal-once-secret")
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	response, err := identitytest.IdentitytestAPIKeyCreate(t, ctx, apiKeyCreateRequest(t, server))
	close(release)
	if err != nil || response == nil {
		t.Fatal("API-key create waited for the reveal-once response body")
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "synthetic-reveal-once-secret" {
		t.Fatal("API-key create did not leave the original secret stream to its caller")
	}
}

func TestIdentitytestAPIKeyCreatePreservesExplicitEmptyPermissions(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body map[string]json.RawMessage
		if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 3 || string(body["permissions"]) != "[]" {
			t.Error("explicit empty requested ceiling was changed to null or omitted")
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	request := apiKeyCreateRequest(t, server)
	request.Permissions = []string{}
	request.Client.Jar = nil
	response, err := identitytest.IdentitytestAPIKeyCreate(t, context.Background(), request)
	if err != nil || response == nil || response.StatusCode != http.StatusForbidden || calls.Load() != 1 {
		t.Fatal("API-key create preempted the server's empty-ceiling policy decision")
	}
	_ = response.Body.Close()
}

func TestIdentitytestAPIKeyCreatePreservesNativeMaximumShape(t *testing.T) {
	permissions := make([]string, 64)
	for i := range permissions {
		permissions[i] = fmt.Sprintf("%02d", i) + strings.Repeat("&", 126)
	}
	name := strings.Repeat("\x00", 128)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire, err := io.ReadAll(r.Body)
		var body struct {
			Name        string   `json:"name"`
			Permissions []string `json:"permissions"`
		}
		if err != nil || len(wire) <= 16384 || len(wire) > 65536 || json.Unmarshal(wire, &body) != nil || body.Name != name || len(body.Permissions) != len(permissions) {
			t.Error("API-key create imposed a login body cap or changed native maximum fields")
			return
		}
		for i := range permissions {
			if body.Permissions[i] != permissions[i] {
				t.Error("API-key create changed a maximum-length permission")
			}
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	request := apiKeyCreateRequest(t, server)
	request.Name, request.Permissions = name, permissions
	response, err := identitytest.IdentitytestAPIKeyCreate(t, context.Background(), request)
	if err != nil || response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatal("API-key create rejected valid native maximum-shape inputs before server policy")
	}
	_ = response.Body.Close()
}

func TestIdentitytestAPIKeyCreateRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.APIKeyCreateRequest)
	}{
		{"no client", func(r *identitytest.APIKeyCreateRequest) { r.Client = nil }},
		{"default transport", func(r *identitytest.APIKeyCreateRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *identitytest.APIKeyCreateRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.APIKeyCreateRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"proxy", func(r *identitytest.APIKeyCreateRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *identitytest.APIKeyCreateRequest) { r.Origin = "https://example.invalid:8443" }},
		{"HTTP origin", func(r *identitytest.APIKeyCreateRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"origin path", func(r *identitytest.APIKeyCreateRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.APIKeyCreateRequest) { r.Origin += "?private=1" }},
		{"no bearer", func(r *identitytest.APIKeyCreateRequest) { r.Bearer = "" }},
		{"bearer header injection", func(r *identitytest.APIKeyCreateRequest) { r.Bearer += "\r\nprivate" }},
		{"prefixed bearer", func(r *identitytest.APIKeyCreateRequest) { r.Bearer = "Bearer " + r.Bearer }},
		{"no name", func(r *identitytest.APIKeyCreateRequest) { r.Name = "" }},
		{"oversized name", func(r *identitytest.APIKeyCreateRequest) { r.Name = strings.Repeat("n", 129) }},
		{"invalid UTF-8 name", func(r *identitytest.APIKeyCreateRequest) { r.Name = "\xff" }},
		{"null permissions", func(r *identitytest.APIKeyCreateRequest) { r.Permissions = nil }},
		{"oversized permissions", func(r *identitytest.APIKeyCreateRequest) { r.Permissions = make([]string, 65) }},
		{"empty permission", func(r *identitytest.APIKeyCreateRequest) { r.Permissions = []string{""} }},
		{"oversized permission", func(r *identitytest.APIKeyCreateRequest) { r.Permissions = []string{strings.Repeat("p", 129)} }},
		{"invalid UTF-8 permission", func(r *identitytest.APIKeyCreateRequest) { r.Permissions = []string{"\xff"} }},
		{"space permission", func(r *identitytest.APIKeyCreateRequest) { r.Permissions = []string{"invoice read"} }},
		{"control permission", func(r *identitytest.APIKeyCreateRequest) { r.Permissions = []string{"invoice\tread"} }},
		{"DEL permission", func(r *identitytest.APIKeyCreateRequest) { r.Permissions = []string{"invoice\x7fread"} }},
		{"duplicate permissions", func(r *identitytest.APIKeyCreateRequest) { r.Permissions = []string{"invoice.read", "invoice.read"} }},
		{"unsorted permissions", func(r *identitytest.APIKeyCreateRequest) { r.Permissions = []string{"invoice.write", "invoice.read"} }},
		{"no expiry", func(r *identitytest.APIKeyCreateRequest) { r.ExpiresAt = time.Time{} }},
		{"unrepresentable expiry", func(r *identitytest.APIKeyCreateRequest) { r.ExpiresAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }},
		{"submicrosecond expiry", func(r *identitytest.APIKeyCreateRequest) { r.ExpiresAt = r.ExpiresAt.Add(time.Nanosecond) }},
		{"subminute expiry offset", func(r *identitytest.APIKeyCreateRequest) { r.ExpiresAt = r.ExpiresAt.In(time.FixedZone("private", 30)) }},
		{"no request key", func(r *identitytest.APIKeyCreateRequest) { r.RequestKey = "" }},
		{"invalid request key", func(r *identitytest.APIKeyCreateRequest) { r.RequestKey = "private\r\nheader" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := apiKeyCreateRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestAPIKeyCreate(t, context.Background(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid personal API-key create was not safely rejected")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid personal API-key create reached the network")
	}
}

func TestIdentitytestAPIKeyCreateCancellationAndCleanup(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestAPIKeyCreate(owner, context.Background(), identitytest.APIKeyCreateRequest{})
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("API-key create accepted absent test ownership")
		}
	}
	response, err := identitytest.IdentitytestAPIKeyCreate(t, nil, identitytest.APIKeyCreateRequest{})
	var invalid identity.InvalidInputError
	if response != nil || !errors.As(err, &invalid) {
		t.Fatal("API-key create accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	response, err = identitytest.IdentitytestAPIKeyCreate(t, ctx, identitytest.APIKeyCreateRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("API-key create lost original cancellation")
	}
	ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	response, err = identitytest.IdentitytestAPIKeyCreate(t, ctx, identitytest.APIKeyCreateRequest{})
	if response != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("API-key create lost original deadline expiry")
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	t.Run("final body lifetime without a browser jar", func(t *testing.T) {
		request := apiKeyCreateRequest(t, server)
		request.Client.Jar = nil
		response, err = identitytest.IdentitytestAPIKeyCreate(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("API-key create canceled the response before caller ownership")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel API-key response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the credential-bearing response")
	}
}

func TestIdentitytestAPIKeyCreatePreservesInFlightCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		cancel()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	response, err := identitytest.IdentitytestAPIKeyCreate(t, ctx, apiKeyCreateRequest(t, server))
	if response != nil || !errors.Is(err, context.Canceled) || calls.Load() != 1 {
		t.Fatal("API-key create lost cancellation after the original request reached the server")
	}
}

func TestIdentitytestAPIKeyCreateDoesNotReplayUncertainSubmission(t *testing.T) {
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
	request := apiKeyCreateRequest(t, server)
	response, err := identitytest.IdentitytestAPIKeyCreate(t, context.Background(), request)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || calls.Load() != 1 || strings.Contains(err.Error(), apiKeyCreateBearer) || strings.Contains(err.Error(), "127.0.0.1") || request.RequestKey != "original-personal-apikey-create-key" {
		t.Fatal("uncertain API-key create was retried, leaked custody or lost its original key")
	}
}

func TestAPIKeyCreateRequestRedactsFormattingAndSerialization(t *testing.T) {
	request := identitytest.APIKeyCreateRequest{Origin: "https://private.invalid:8443", Bearer: "synthetic-private-bearer", Name: "private-name", Permissions: []string{"private.permission"}, RequestKey: "private-key"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("API-key-create formatting disclosed private inputs")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("API-key-create request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("API-key-create request allowed implicit text export")
	}
}

func apiKeyCreateRequest(t testing.TB, server *httptest.Server) identitytest.APIKeyCreateRequest {
	t.Helper()
	login := passwordLoginRequest(t, server)
	return identitytest.APIKeyCreateRequest{
		Client: login.Client, Origin: server.URL, Bearer: apiKeyCreateBearer,
		Name: " Original\tÜser\nintegration ", Permissions: []string{"invoice.read", "invoice.write"},
		ExpiresAt:  time.Date(2027, 1, 2, 3, 4, 5, 123456000, time.FixedZone("fixture", 2*60*60)),
		RequestKey: "original-personal-apikey-create-key",
	}
}
