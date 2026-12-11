package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestAPIKeyUpdatePreservesPersonalIntentAndUnreadResponse(t *testing.T) {
	for _, status := range []int{200, 401, 403, 409, 429, 503, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			t.Parallel()
			release := make(chan struct{})
			var calls atomic.Int32
			const keyID = "Original/Key?Ü&=+%"
			const version = uint64(9007199254740993)
			const name = " Original\tÜser\nrenamed "
			const requestKey = "original-personal-apikey-update-key"
			body := `{"native":"` + strings.Repeat("x", 20000) + `"}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/v1/apikey/update" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Idempotency-Key") != requestKey || len(r.Header.Values("Idempotency-Key")) != 1 || r.Header.Get("Authorization") != "Bearer "+apiKeyCreateBearer || len(r.Header.Values("Authorization")) != 1 {
					t.Error("API-key update changed the selected native request or original authority")
				}
				if len(r.Cookies()) != 0 || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("X-CSRF-Token")) != 0 {
					t.Error("API-key update introduced browser or alternate authority")
				}
				var wire map[string]json.RawMessage
				if json.NewDecoder(r.Body).Decode(&wire) != nil || len(wire) != 4 || string(wire["keyID"]) != `"Original/Key?Ü\u0026=+%"` || string(wire["expectedVersion"]) != "9007199254740993" || string(wire["name"]) != `" Original\tÜser\nrenamed "` || string(wire["permissions"]) != `["invoice.read","invoice.write"]` {
					t.Error("API-key update changed the exact native metadata replacement")
				}
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "synthetic-private-cookie", Secure: true})
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, body)
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(server.Close)
			request := apiKeyUpdateRequest(t, server)
			request.KeyID, request.ExpectedVersion, request.Name = keyID, version, name
			jar := &organizationCreateObservedJar{}
			request.Client.Jar = jar
			transport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestAPIKeyUpdate(t, t.Context(), request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("API-key update consumed the body or rejected a native response")
			}
			defer response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			read, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(read) != body || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 || response.Request.URL.String() != server.URL+"/v1/apikey/update" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("API-key update changed original response custody")
			}
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || response.Request.GetBody != nil || calls.Load() != 1 {
				t.Fatal("API-key update lost its bound or made a sent body replayable")
			}
			if jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.Client.Jar != jar || request.Client.Transport != transport || request.Client.Timeout != 0 || request.RequestKey != requestKey || !slices.Equal(request.Permissions, []string{"invoice.read", "invoice.write"}) {
				t.Fatal("API-key update accessed cookie custody or mutated original configuration or intent")
			}
		})
	}
}

func TestIdentitytestAPIKeyUpdatePreservesExplicitEmptyPermissions(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body map[string]json.RawMessage
		if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 4 || string(body["permissions"]) != "[]" {
			t.Error("empty permission replacement was changed to null or omitted")
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	request := apiKeyUpdateRequest(t, server)
	request.Permissions = []string{}
	request.Client.Jar = nil
	response, err := identitytest.IdentitytestAPIKeyUpdate(t, t.Context(), request)
	if err != nil || response == nil || response.StatusCode != http.StatusForbidden || calls.Load() != 1 {
		t.Fatal("API-key update preempted the server's empty-ceiling decision")
	}
	_ = response.Body.Close()
}

func TestIdentitytestAPIKeyUpdatePreservesNativeMaximumShape(t *testing.T) {
	permissions := make([]string, 64)
	for i := range permissions {
		permissions[i] = fmt.Sprintf("%02d", i) + strings.Repeat("&", 126)
	}
	keyID, name, requestKey := strings.Repeat("&", 128), strings.Repeat("\x00", 128), strings.Repeat("!", 256)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		wire, err := io.ReadAll(r.Body)
		var body struct {
			KeyID           string
			ExpectedVersion uint64
			Name            string
			Permissions     []string
		}
		if err != nil || len(wire) <= 16384 || len(wire) > 65536 || json.Unmarshal(wire, &body) != nil || body.KeyID != keyID || body.ExpectedVersion != ^uint64(0)-1 || body.Name != name || !slices.Equal(body.Permissions, permissions) || r.Header.Get("Idempotency-Key") != requestKey {
			t.Error("API-key update changed valid native maximum fields or imposed a login body cap")
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	request := apiKeyUpdateRequest(t, server)
	request.KeyID, request.ExpectedVersion = keyID, ^uint64(0)-1
	request.Name, request.Permissions, request.RequestKey = name, permissions, requestKey
	response, err := identitytest.IdentitytestAPIKeyUpdate(t, t.Context(), request)
	if err != nil || response == nil || response.StatusCode != http.StatusForbidden || calls.Load() != 1 {
		t.Fatal("API-key update rejected valid maximum native shape before server policy")
	}
	_ = response.Body.Close()
}

func TestIdentitytestAPIKeyUpdateRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.APIKeyUpdateRequest)
	}{
		{"no client", func(r *identitytest.APIKeyUpdateRequest) { r.Client = nil }},
		{"default transport", func(r *identitytest.APIKeyUpdateRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *identitytest.APIKeyUpdateRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.APIKeyUpdateRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"proxy", func(r *identitytest.APIKeyUpdateRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *identitytest.APIKeyUpdateRequest) { r.Origin = "https://private.invalid:8443" }},
		{"HTTP origin", func(r *identitytest.APIKeyUpdateRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"origin path", func(r *identitytest.APIKeyUpdateRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.APIKeyUpdateRequest) { r.Origin += "?private=1" }},
		{"no bearer", func(r *identitytest.APIKeyUpdateRequest) { r.Bearer = "" }},
		{"prefixed bearer", func(r *identitytest.APIKeyUpdateRequest) { r.Bearer = "Bearer " + r.Bearer }},
		{"bearer injection", func(r *identitytest.APIKeyUpdateRequest) { r.Bearer += "\r\nprivate" }},
		{"no key ID", func(r *identitytest.APIKeyUpdateRequest) { r.KeyID = "" }},
		{"oversized key ID", func(r *identitytest.APIKeyUpdateRequest) { r.KeyID = strings.Repeat("k", 129) }},
		{"invalid UTF-8 key ID", func(r *identitytest.APIKeyUpdateRequest) { r.KeyID = "private\xff" }},
		{"whitespace key ID", func(r *identitytest.APIKeyUpdateRequest) { r.KeyID = "private key" }},
		{"control key ID", func(r *identitytest.APIKeyUpdateRequest) { r.KeyID = "private\tkey" }},
		{"DEL key ID", func(r *identitytest.APIKeyUpdateRequest) { r.KeyID = "private\x7fkey" }},
		{"zero version", func(r *identitytest.APIKeyUpdateRequest) { r.ExpectedVersion = 0 }},
		{"nonadvanceable version", func(r *identitytest.APIKeyUpdateRequest) { r.ExpectedVersion = ^uint64(0) }},
		{"no name", func(r *identitytest.APIKeyUpdateRequest) { r.Name = "" }},
		{"oversized name", func(r *identitytest.APIKeyUpdateRequest) { r.Name = strings.Repeat("n", 129) }},
		{"multibyte oversized name", func(r *identitytest.APIKeyUpdateRequest) { r.Name = strings.Repeat("Ü", 65) }},
		{"invalid UTF-8 name", func(r *identitytest.APIKeyUpdateRequest) { r.Name = "private\xff" }},
		{"null permissions", func(r *identitytest.APIKeyUpdateRequest) { r.Permissions = nil }},
		{"oversized permission list", func(r *identitytest.APIKeyUpdateRequest) { r.Permissions = make([]string, 65) }},
		{"empty permission", func(r *identitytest.APIKeyUpdateRequest) { r.Permissions = []string{""} }},
		{"oversized permission", func(r *identitytest.APIKeyUpdateRequest) { r.Permissions = []string{strings.Repeat("p", 129)} }},
		{"invalid UTF-8 permission", func(r *identitytest.APIKeyUpdateRequest) { r.Permissions = []string{"private\xff"} }},
		{"space permission", func(r *identitytest.APIKeyUpdateRequest) { r.Permissions = []string{"invoice read"} }},
		{"control permission", func(r *identitytest.APIKeyUpdateRequest) { r.Permissions = []string{"invoice\tread"} }},
		{"DEL permission", func(r *identitytest.APIKeyUpdateRequest) { r.Permissions = []string{"invoice\x7fread"} }},
		{"duplicate permissions", func(r *identitytest.APIKeyUpdateRequest) { r.Permissions = []string{"invoice.read", "invoice.read"} }},
		{"unsorted permissions", func(r *identitytest.APIKeyUpdateRequest) { r.Permissions = []string{"invoice.write", "invoice.read"} }},
		{"no request key", func(r *identitytest.APIKeyUpdateRequest) { r.RequestKey = "" }},
		{"oversized request key", func(r *identitytest.APIKeyUpdateRequest) { r.RequestKey = strings.Repeat("k", 257) }},
		{"request key injection", func(r *identitytest.APIKeyUpdateRequest) { r.RequestKey = "private\r\nheader" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := apiKeyUpdateRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestAPIKeyUpdate(t, t.Context(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid personal API-key update was not safely rejected")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid personal API-key update reached the network")
	}
}

func TestIdentitytestAPIKeyUpdateRequiresLifecycleAndPreservesCancellation(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestAPIKeyUpdate(owner, context.Background(), identitytest.APIKeyUpdateRequest{})
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("API-key update accepted absent test ownership")
		}
	}
	response, err := identitytest.IdentitytestAPIKeyUpdate(t, nil, identitytest.APIKeyUpdateRequest{})
	var invalid identity.InvalidInputError
	if response != nil || !errors.As(err, &invalid) {
		t.Fatal("API-key update accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	response, err = identitytest.IdentitytestAPIKeyUpdate(t, ctx, identitytest.APIKeyUpdateRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("API-key update lost original cancellation")
	}
	ctx, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	response, err = identitytest.IdentitytestAPIKeyUpdate(t, ctx, identitytest.APIKeyUpdateRequest{})
	if response != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("API-key update lost original expired deadline")
	}
}

func TestIdentitytestAPIKeyUpdateResponseCleanup(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("caller owns body until cleanup", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestAPIKeyUpdate(t, context.Background(), apiKeyUpdateRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("API-key update canceled caller-owned body early")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel update response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the update response body")
	}
}

func TestIdentitytestAPIKeyUpdatePreservesEarlierContextDeadline(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	response, err := identitytest.IdentitytestAPIKeyUpdate(t, ctx, apiKeyUpdateRequest(t, server))
	if err != nil || response == nil {
		t.Fatal("API-key update did not return the bounded native response")
	}
	defer response.Body.Close()
	expected, _ := ctx.Deadline()
	actual, bounded := response.Request.Context().Deadline()
	if !bounded || !actual.Equal(expected) {
		t.Fatal("API-key update extended the original caller deadline")
	}
}

func TestIdentitytestAPIKeyUpdatePreservesInFlightCancellation(t *testing.T) {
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
	response, err := identitytest.IdentitytestAPIKeyUpdate(t, ctx, apiKeyUpdateRequest(t, server))
	if response != nil || !errors.Is(err, context.Canceled) || calls.Load() != 1 {
		t.Fatal("API-key update lost cancellation after the original request reached the server")
	}
}

func TestIdentitytestAPIKeyUpdateDoesNotReplayUncertainSubmission(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not exercise uncertain API-key update")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	request := apiKeyUpdateRequest(t, server)
	response, err := identitytest.IdentitytestAPIKeyUpdate(t, t.Context(), request)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || calls.Load() != 1 || strings.Contains(err.Error(), apiKeyCreateBearer) || strings.Contains(err.Error(), request.RequestKey) || strings.Contains(err.Error(), server.URL) || request.RequestKey != "original-personal-apikey-update-key" {
		t.Fatal("uncertain API-key update was repeated, disclosed custody or changed its original key")
	}
}

func TestAPIKeyUpdateRequestRedactsFormattingAndSerialization(t *testing.T) {
	request := identitytest.APIKeyUpdateRequest{Origin: "https://private.invalid:8443", Bearer: "private-bearer", KeyID: "private-key", Name: "private-name", Permissions: []string{"private.permission"}, RequestKey: "private-request-key"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("API-key update formatting disclosed private inputs")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("API-key update request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("API-key update request allowed implicit text export")
	}
}

func apiKeyUpdateRequest(t testing.TB, server *httptest.Server) identitytest.APIKeyUpdateRequest {
	t.Helper()
	base := apiKeyCreateRequest(t, server)
	return identitytest.APIKeyUpdateRequest{
		Client: base.Client, Origin: base.Origin, Bearer: base.Bearer,
		KeyID: "Original-Key", ExpectedVersion: 3, Name: base.Name, Permissions: base.Permissions,
		RequestKey: "original-personal-apikey-update-key",
	}
}
