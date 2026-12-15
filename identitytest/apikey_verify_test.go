package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const apiKeyVerifyBearer = "idk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"

func TestIdentitytestAPIKeyVerifyPreservesOriginalIntentAndUnreadResponse(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 429, 503, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			t.Parallel()
			release := make(chan struct{})
			var calls atomic.Int32
			body := `{"valid":false,"error":"verification_outcome_unknown","attemptID":"original-server-attempt","opaque":"` + strings.Repeat("x", 20000) + `"}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/v1/apikey/verify" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer "+apiKeyVerifyBearer || len(r.Header.Values("Authorization")) != 1 {
					t.Error("API-key verification changed the canonical route or original key authority")
				}
				if len(r.Cookies()) != 0 || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("X-CSRF-Token")) != 0 || len(r.Header.Values("Idempotency-Key")) != 0 {
					t.Error("API-key verification introduced browser authority or an idempotency key")
				}
				var input map[string]json.RawMessage
				if json.NewDecoder(r.Body).Decode(&input) != nil || len(input) != 1 || string(input["requiredPermissions"]) != `["invoice.write","invoice.read","invoice.read"]` {
					t.Error("API-key verification changed required permissions or introduced credential/attempt overrides")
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
			request := apiKeyVerifyRequest(t, server)
			request.RequiredPermissions = []string{"invoice.write", "invoice.read", "invoice.read"}
			jar := &organizationCreateObservedJar{}
			request.Client.Jar = jar
			transport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestAPIKeyVerify(t, t.Context(), request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("API-key verification read the response body or rejected a native outcome")
			}
			defer response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			read, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(read) != body || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 || response.Request.URL.String() != server.URL+"/v1/apikey/verify" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("API-key verification parsed, reconstructed or reclassified the native response")
			}
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || response.Request.GetBody != nil || calls.Load() != 1 || jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.Client.Jar != jar || request.Client.Transport != transport || request.Client.Timeout != 0 {
				t.Fatal("API-key verification lost bounded single-submission IO or accessed caller custody")
			}
			if !reflect.DeepEqual(request.RequiredPermissions, []string{"invoice.write", "invoice.read", "invoice.read"}) || request.Bearer != apiKeyVerifyBearer {
				t.Fatal("API-key verification mutated the original credential or permission intent")
			}
		})
	}
}

func TestIdentitytestAPIKeyVerifyPreservesExplicitEmptyAndMaximumPermissions(t *testing.T) {
	maximum := make([]string, 64)
	for i := range maximum {
		maximum[i] = fmt.Sprintf("%02d", i) + strings.Repeat("&", 126)
	}
	for _, required := range [][]string{{}, maximum} {
		t.Run(fmt.Sprintf("permissions-%d", len(required)), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				wire, err := io.ReadAll(r.Body)
				var input map[string]json.RawMessage
				var permissions []string
				if err != nil || len(wire) > 65536 || json.Unmarshal(wire, &input) != nil || len(input) != 1 || json.Unmarshal(input["requiredPermissions"], &permissions) != nil || !reflect.DeepEqual(permissions, required) {
					t.Error("API-key verification changed explicit empty or maximum native permissions")
				}
				w.WriteHeader(http.StatusForbidden)
			}))
			t.Cleanup(server.Close)
			request := apiKeyVerifyRequest(t, server)
			request.RequiredPermissions = required
			response, err := identitytest.IdentitytestAPIKeyVerify(t, t.Context(), request)
			if err != nil || response == nil || response.StatusCode != http.StatusForbidden || calls.Load() != 1 {
				t.Fatal("API-key verification preempted the native permission decision")
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestAPIKeyVerifyRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.APIKeyVerifyRequest)
	}{
		{"no client", func(r *identitytest.APIKeyVerifyRequest) { r.Client = nil }},
		{"default transport", func(r *identitytest.APIKeyVerifyRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *identitytest.APIKeyVerifyRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.APIKeyVerifyRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"proxy", func(r *identitytest.APIKeyVerifyRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *identitytest.APIKeyVerifyRequest) { r.Origin = "https://private.invalid:8443" }},
		{"HTTP origin", func(r *identitytest.APIKeyVerifyRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"origin path", func(r *identitytest.APIKeyVerifyRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.APIKeyVerifyRequest) { r.Origin += "?private=1" }},
		{"no bearer", func(r *identitytest.APIKeyVerifyRequest) { r.Bearer = "" }},
		{"session bearer", func(r *identitytest.APIKeyVerifyRequest) { r.Bearer = apiKeyCreateBearer }},
		{"prefixed bearer", func(r *identitytest.APIKeyVerifyRequest) { r.Bearer = "Bearer " + r.Bearer }},
		{"bearer injection", func(r *identitytest.APIKeyVerifyRequest) { r.Bearer += "\r\nprivate" }},
		{"legacy bearer", func(r *identitytest.APIKeyVerifyRequest) { r.Bearer = strings.Repeat("a", 64) }},
		{"padded bearer", func(r *identitytest.APIKeyVerifyRequest) { r.Bearer += "=" }},
		{"noncanonical bearer", func(r *identitytest.APIKeyVerifyRequest) { r.Bearer = "idk_" + strings.Repeat("A", 42) + "B" }},
		{"long modern bearer", func(r *identitytest.APIKeyVerifyRequest) { r.Bearer = "idk_" + strings.Repeat("A", 86) }},
		{"null permissions", func(r *identitytest.APIKeyVerifyRequest) { r.RequiredPermissions = nil }},
		{"too many permissions", func(r *identitytest.APIKeyVerifyRequest) { r.RequiredPermissions = make([]string, 65) }},
		{"empty permission", func(r *identitytest.APIKeyVerifyRequest) { r.RequiredPermissions = []string{""} }},
		{"long permission", func(r *identitytest.APIKeyVerifyRequest) { r.RequiredPermissions = []string{strings.Repeat("p", 129)} }},
		{"invalid UTF-8 permission", func(r *identitytest.APIKeyVerifyRequest) { r.RequiredPermissions = []string{"private\xff"} }},
		{"whitespace permission", func(r *identitytest.APIKeyVerifyRequest) { r.RequiredPermissions = []string{"private permission"} }},
		{"control permission", func(r *identitytest.APIKeyVerifyRequest) { r.RequiredPermissions = []string{"private\tpermission"} }},
		{"DEL permission", func(r *identitytest.APIKeyVerifyRequest) { r.RequiredPermissions = []string{"private\x7fpermission"} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := apiKeyVerifyRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestAPIKeyVerify(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid API-key verification input was not safely rejected")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid API-key verification reached the network")
	}
}

func TestIdentitytestAPIKeyVerifyRequiresLifecycleAndPreservesCancellation(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestAPIKeyVerify(owner, context.Background(), identitytest.APIKeyVerifyRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
			t.Fatal("API-key verification accepted absent test ownership")
		}
	}
	response, err := identitytest.IdentitytestAPIKeyVerify(t, nil, identitytest.APIKeyVerifyRequest{})
	if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
		t.Fatal("API-key verification accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	response, err = identitytest.IdentitytestAPIKeyVerify(t, ctx, identitytest.APIKeyVerifyRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("API-key verification lost original cancellation")
	}
	ctx, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	response, err = identitytest.IdentitytestAPIKeyVerify(t, ctx, identitytest.APIKeyVerifyRequest{})
	if response != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("API-key verification lost original deadline expiry")
	}
}

func TestIdentitytestAPIKeyVerifyBoundsResponseLifetimeAndCleanup(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("caller-owned response until test cleanup", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestAPIKeyVerify(t, context.Background(), apiKeyVerifyRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("API-key verification canceled caller-owned body early")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel verification response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the verification response body")
	}
}

func TestIdentitytestAPIKeyVerifyPreservesEarlierContextAndClientBounds(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	t.Run("context deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		response, err := identitytest.IdentitytestAPIKeyVerify(t, ctx, apiKeyVerifyRequest(t, server))
		if err != nil || response == nil {
			t.Fatal("API-key verification did not return the bounded native response")
		}
		defer response.Body.Close()
		expected, _ := ctx.Deadline()
		actual, bounded := response.Request.Context().Deadline()
		if !bounded || !actual.Equal(expected) {
			t.Fatal("API-key verification extended the original caller deadline")
		}
	})
	t.Run("client timeout", func(t *testing.T) {
		request := apiKeyVerifyRequest(t, server)
		request.Client.Timeout = 100 * time.Millisecond
		response, err := identitytest.IdentitytestAPIKeyVerify(t, t.Context(), request)
		if err != nil || response == nil {
			t.Fatal("API-key verification did not return before the native response body")
		}
		defer response.Body.Close()
		_, err = response.Body.Read(make([]byte, 1))
		if err == nil || !errors.Is(err, context.DeadlineExceeded) || request.Client.Timeout != 100*time.Millisecond {
			t.Fatal("API-key verification extended the earlier client response-read timeout")
		}
	})
}

func TestIdentitytestAPIKeyVerifyDoesNotRetryUncertainSubmission(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not exercise uncertain verification submission")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	request := apiKeyVerifyRequest(t, server)
	response, err := identitytest.IdentitytestAPIKeyVerify(t, t.Context(), request)
	if _, unavailable := errors.AsType[identity.UnavailableError](err); response != nil || !unavailable || calls.Load() != 1 || strings.Contains(err.Error(), apiKeyVerifyBearer) || strings.Contains(err.Error(), server.URL) {
		t.Fatal("uncertain API-key verification was retried or disclosed original custody")
	}
}

func TestIdentitytestAPIKeyVerifyPreservesInFlightCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		cancel()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	response, err := identitytest.IdentitytestAPIKeyVerify(t, ctx, apiKeyVerifyRequest(t, server))
	if response != nil || !errors.Is(err, context.Canceled) || calls.Load() != 1 {
		t.Fatal("API-key verification lost cancellation after the original request reached the server")
	}
}

func TestAPIKeyVerifyRequestRedactsFormattingAndSerialization(t *testing.T) {
	request := identitytest.APIKeyVerifyRequest{Origin: "https://private.invalid:8443", Bearer: "private-key", RequiredPermissions: []string{"private.permission"}}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("API-key verification formatting disclosed private inputs")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("API-key verification request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("API-key verification request allowed implicit text export")
	}
}

func apiKeyVerifyRequest(t testing.TB, server *httptest.Server) identitytest.APIKeyVerifyRequest {
	t.Helper()
	login := passwordLoginRequest(t, server)
	return identitytest.APIKeyVerifyRequest{Client: login.Client, Origin: server.URL, Bearer: apiKeyVerifyBearer, RequiredPermissions: []string{"invoice.read"}}
}
