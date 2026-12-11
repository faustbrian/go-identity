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

func TestIdentitytestAPIKeyRotatePreservesPersonalIntentAndUnreadResponse(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 409, 429, 503, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			t.Parallel()
			release := make(chan struct{})
			var calls atomic.Int32
			body := `{"committed":true,"secret":"synthetic-reveal-once-material","opaque":"` + strings.Repeat("x", 20000) + `"}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/v1/apikey/rotate" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "Bearer "+apiKeyCreateBearer || len(r.Header.Values("Authorization")) != 1 || r.Header.Get("Idempotency-Key") != "original-personal-apikey-rotate-key" || len(r.Header.Values("Idempotency-Key")) != 1 {
					t.Error("API-key rotation changed the native route or original authority")
				}
				if len(r.Cookies()) != 0 || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("X-CSRF-Token")) != 0 {
					t.Error("API-key rotation introduced browser or alternate authority")
				}
				var input map[string]json.RawMessage
				if json.NewDecoder(r.Body).Decode(&input) != nil || len(input) != 2 || string(input["keyID"]) != `"Original/Key?Ü\u0026=+%"` || string(input["expectedVersion"]) != "9007199254740993" {
					t.Error("API-key rotation changed the exact original key or unsigned native version")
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
			request := apiKeyRotateRequest(t, server)
			request.KeyID, request.ExpectedVersion = "Original/Key?Ü&=+%", 9007199254740993
			jar := &organizationCreateObservedJar{}
			request.Client.Jar = jar
			transport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestAPIKeyRotate(t, t.Context(), request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("API-key rotation consumed the response body or rejected a native outcome")
			}
			defer response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			read, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(read) != body || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 || response.Request.URL.String() != server.URL+"/v1/apikey/rotate" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("API-key rotation consumed or reconstructed native response custody")
			}
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || response.Request.GetBody != nil || calls.Load() != 1 || jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.Client.Jar != jar || request.Client.Transport != transport || request.Client.Timeout != 0 || request.RequestKey != "original-personal-apikey-rotate-key" {
				t.Fatal("API-key rotation lost bounded independent IO or accessed caller cookie/client custody")
			}
		})
	}
}

func TestIdentitytestAPIKeyRotatePreservesNativeMaximumShape(t *testing.T) {
	keyID, requestKey := strings.Repeat("&", 128), strings.Repeat("!", 256)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var body map[string]json.RawMessage
		if json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 2 || string(body["keyID"]) != `"`+strings.Repeat(`\u0026`, 128)+`"` || string(body["expectedVersion"]) != "18446744073709551614" || r.Header.Get("Idempotency-Key") != requestKey {
			t.Error("API-key rotation changed valid maximum native fields")
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	request := apiKeyRotateRequest(t, server)
	request.KeyID, request.ExpectedVersion, request.RequestKey = keyID, ^uint64(0)-1, requestKey
	response, err := identitytest.IdentitytestAPIKeyRotate(t, t.Context(), request)
	if err != nil || response == nil || response.StatusCode != http.StatusForbidden || calls.Load() != 1 {
		t.Fatal("API-key rotation rejected valid maximum native shape before server policy")
	}
	_ = response.Body.Close()
}

func TestIdentitytestAPIKeyRotateRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.APIKeyRotateRequest)
	}{
		{"no client", func(r *identitytest.APIKeyRotateRequest) { r.Client = nil }},
		{"default transport", func(r *identitytest.APIKeyRotateRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *identitytest.APIKeyRotateRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.APIKeyRotateRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"proxy", func(r *identitytest.APIKeyRotateRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *identitytest.APIKeyRotateRequest) { r.Origin = "https://private.invalid:8443" }},
		{"HTTP origin", func(r *identitytest.APIKeyRotateRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"origin path", func(r *identitytest.APIKeyRotateRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.APIKeyRotateRequest) { r.Origin += "?private=1" }},
		{"no bearer", func(r *identitytest.APIKeyRotateRequest) { r.Bearer = "" }},
		{"prefixed bearer", func(r *identitytest.APIKeyRotateRequest) { r.Bearer = "Bearer " + r.Bearer }},
		{"bearer injection", func(r *identitytest.APIKeyRotateRequest) { r.Bearer += "\r\nprivate" }},
		{"no key ID", func(r *identitytest.APIKeyRotateRequest) { r.KeyID = "" }},
		{"oversized key ID", func(r *identitytest.APIKeyRotateRequest) { r.KeyID = strings.Repeat("k", 129) }},
		{"multibyte oversized key ID", func(r *identitytest.APIKeyRotateRequest) { r.KeyID = strings.Repeat("Ü", 65) }},
		{"invalid UTF-8 key ID", func(r *identitytest.APIKeyRotateRequest) { r.KeyID = "private\xff" }},
		{"whitespace key ID", func(r *identitytest.APIKeyRotateRequest) { r.KeyID = "private key" }},
		{"control key ID", func(r *identitytest.APIKeyRotateRequest) { r.KeyID = "private\tkey" }},
		{"DEL key ID", func(r *identitytest.APIKeyRotateRequest) { r.KeyID = "private\x7fkey" }},
		{"zero version", func(r *identitytest.APIKeyRotateRequest) { r.ExpectedVersion = 0 }},
		{"nonadvanceable version", func(r *identitytest.APIKeyRotateRequest) { r.ExpectedVersion = ^uint64(0) }},
		{"no request key", func(r *identitytest.APIKeyRotateRequest) { r.RequestKey = "" }},
		{"oversized request key", func(r *identitytest.APIKeyRotateRequest) { r.RequestKey = strings.Repeat("k", 257) }},
		{"request key injection", func(r *identitytest.APIKeyRotateRequest) { r.RequestKey = "private\r\nheader" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := apiKeyRotateRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestAPIKeyRotate(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid personal API-key rotation was not safely rejected")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid personal API-key rotation reached the network")
	}
}

func TestIdentitytestAPIKeyRotateRequiresLifecycleAndPreservesCancellation(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestAPIKeyRotate(owner, context.Background(), identitytest.APIKeyRotateRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
			t.Fatal("API-key rotation accepted absent test ownership")
		}
	}
	response, err := identitytest.IdentitytestAPIKeyRotate(t, nil, identitytest.APIKeyRotateRequest{})
	if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
		t.Fatal("API-key rotation accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	response, err = identitytest.IdentitytestAPIKeyRotate(t, ctx, identitytest.APIKeyRotateRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("API-key rotation lost original cancellation")
	}
	ctx, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	response, err = identitytest.IdentitytestAPIKeyRotate(t, ctx, identitytest.APIKeyRotateRequest{})
	if response != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("API-key rotation lost original expired deadline")
	}
}

func TestIdentitytestAPIKeyRotateResponseCleanup(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("caller owns body until cleanup", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestAPIKeyRotate(t, context.Background(), apiKeyRotateRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("API-key rotation canceled caller-owned body early")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel rotation response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the rotation response body")
	}
}

func TestIdentitytestAPIKeyRotatePreservesEarlierContextDeadline(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	response, err := identitytest.IdentitytestAPIKeyRotate(t, ctx, apiKeyRotateRequest(t, server))
	if err != nil || response == nil {
		t.Fatal("API-key rotation did not return the bounded native response")
	}
	defer response.Body.Close()
	expected, _ := ctx.Deadline()
	actual, bounded := response.Request.Context().Deadline()
	if !bounded || !actual.Equal(expected) {
		t.Fatal("API-key rotation extended the original caller deadline")
	}
}

func TestIdentitytestAPIKeyRotatePreservesInFlightCancellation(t *testing.T) {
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
	response, err := identitytest.IdentitytestAPIKeyRotate(t, ctx, apiKeyRotateRequest(t, server))
	if response != nil || !errors.Is(err, context.Canceled) || calls.Load() != 1 {
		t.Fatal("API-key rotation lost cancellation after the original request reached the server")
	}
}

func TestIdentitytestAPIKeyRotateDoesNotReplayUncertainSubmission(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not exercise uncertain API-key rotation")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	request := apiKeyRotateRequest(t, server)
	response, err := identitytest.IdentitytestAPIKeyRotate(t, t.Context(), request)
	if _, unavailable := errors.AsType[identity.UnavailableError](err); response != nil || !unavailable || calls.Load() != 1 || strings.Contains(err.Error(), apiKeyCreateBearer) || strings.Contains(err.Error(), request.RequestKey) || strings.Contains(err.Error(), server.URL) || request.RequestKey != "original-personal-apikey-rotate-key" || request.KeyID != "Original-Key" || request.ExpectedVersion != 3 {
		t.Fatal("uncertain API-key rotation was repeated, disclosed custody or changed original intent")
	}
}

func TestAPIKeyRotateRequestRedactsFormattingAndSerialization(t *testing.T) {
	request := identitytest.APIKeyRotateRequest{Origin: "https://private.invalid:8443", Bearer: "private-bearer", KeyID: "private-key", RequestKey: "private-request-key"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("API-key rotation formatting disclosed private inputs")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("API-key rotation request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("API-key rotation request allowed implicit text export")
	}
}

func apiKeyRotateRequest(t testing.TB, server *httptest.Server) identitytest.APIKeyRotateRequest {
	t.Helper()
	base := apiKeyCreateRequest(t, server)
	return identitytest.APIKeyRotateRequest{
		Client: base.Client, Origin: base.Origin, Bearer: base.Bearer,
		KeyID: "Original-Key", ExpectedVersion: 3,
		RequestKey: "original-personal-apikey-rotate-key",
	}
}
