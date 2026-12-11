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

func TestIdentitytestAPIKeyGetRevokePreservesPersonalNativeIntent(t *testing.T) {
	const keyID = "Original/Key?Ü&=+%"
	const version = uint64(9007199254740993)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+apiKeyCreateBearer || len(r.Header.Values("Authorization")) != 1 || len(r.Cookies()) != 0 || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("X-CSRF-Token")) != 0 {
			t.Error("API-key metadata/revocation changed original native bearer authority")
		}
		if call == 2 {
			var body map[string]json.RawMessage
			if r.Method != http.MethodPost || r.URL.Path != "/v1/apikey/delete" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Idempotency-Key") != "original-personal-apikey-revoke-key" || len(r.Header.Values("Idempotency-Key")) != 1 || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 2 || string(body["keyID"]) != `"Original/Key?Ü\u0026=+%"` || string(body["expectedVersion"]) != "9007199254740993" {
				t.Error("API-key revoke changed the original native key, version or idempotency key")
			}
			_, _ = io.WriteString(w, `{"committed":true,"commitOutcome":"committed"}`)
			return
		}
		body, err := io.ReadAll(r.Body)
		if r.Method != http.MethodGet || r.URL.Path != "/v1/apikey/get" || r.URL.RawQuery != "keyID="+url.QueryEscape(keyID) || len(r.URL.Query()) != 1 || err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Type")) != 0 || len(r.Header.Values("Idempotency-Key")) != 0 {
			t.Error("API-key metadata changed the exact bodyless personal key selection")
		}
		status := "active"
		if call == 3 {
			status = "revoked"
		}
		_, _ = fmt.Fprintf(w, `{"key":{"status":%q,"version":%d}}`, status, version)
	}))
	t.Cleanup(server.Close)
	request := apiKeyRevokeRequest(t, server)
	request.KeyID, request.ExpectedVersion = keyID, version
	get := identitytest.APIKeyGetRequest{Client: request.Client, Origin: request.Origin, Bearer: request.Bearer, KeyID: request.KeyID}
	for _, expected := range []string{"active", "revoked"} {
		response, err := identitytest.IdentitytestAPIKeyGet(t, t.Context(), get)
		if err != nil || response == nil {
			t.Fatal("finite personal API-key metadata request failed")
		}
		var result struct {
			Key struct {
				Status  string
				Version uint64
			}
		}
		decodeErr := json.NewDecoder(response.Body).Decode(&result)
		_ = response.Body.Close()
		if decodeErr != nil || result.Key.Status != expected || result.Key.Version != version {
			t.Fatal("metadata helper changed the original native metadata response")
		}
		if expected == "active" {
			response, err = identitytest.IdentitytestAPIKeyRevoke(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("finite personal API-key revocation failed")
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != `{"committed":true,"commitOutcome":"committed"}` {
				t.Fatal("revocation helper changed the native durable result")
			}
		}
	}
	if calls.Load() != 3 || request.RequestKey != "original-personal-apikey-revoke-key" {
		t.Fatal("API-key metadata/revocation repeated or changed original intent")
	}
}

func TestIdentitytestAPIKeyGetRevokePreservesUnreadNativeResponses(t *testing.T) {
	for _, operation := range apiKeyReadRevokeOperations() {
		t.Run(operation.name, func(t *testing.T) {
			for _, status := range []int{200, 401, 403, 409, 429, 503, 307, 308} {
				t.Run(fmt.Sprint(status), func(t *testing.T) {
					t.Parallel()
					release := make(chan struct{})
					var calls atomic.Int32
					body := `{"native":"` + strings.Repeat("x", 20000) + `"}`
					server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						calls.Add(1)
						_, _ = io.Copy(io.Discard, r.Body)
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
					request := apiKeyRevokeRequest(t, server)
					jar := &organizationCreateObservedJar{}
					request.Client.Jar = jar
					transport := request.Client.Transport
					request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
					response, err := operation.send(t, t.Context(), request)
					close(release)
					if err != nil || response == nil {
						t.Fatal("helper consumed the response body or rejected a native outcome")
					}
					defer response.Body.Close()
					deadline, bounded := response.Request.Context().Deadline()
					read, readErr := io.ReadAll(response.Body)
					if readErr != nil || string(read) != body || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 || response.Request.URL.Host != strings.TrimPrefix(server.URL, "https://") || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
						t.Fatal("helper consumed or reconstructed native response custody")
					}
					if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || response.Request.GetBody != nil || calls.Load() != 1 || jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.Client.Jar != jar || request.Client.Transport != transport || request.Client.Timeout != 0 {
						t.Fatal("helper lost bounded independent IO or accessed caller cookie/client custody")
					}
				})
			}
		})
	}
}

func TestIdentitytestAPIKeyGetRevokeRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, operation := range apiKeyReadRevokeOperations() {
		t.Run(operation.name, func(t *testing.T) {
			for _, test := range []struct {
				name   string
				change func(*identitytest.APIKeyRevokeRequest)
			}{
				{"no client", func(r *identitytest.APIKeyRevokeRequest) { r.Client = nil }},
				{"default transport", func(r *identitytest.APIKeyRevokeRequest) { r.Client.Transport = nil }},
				{"custom transport", func(r *identitytest.APIKeyRevokeRequest) { r.Client.Transport = loginUnsafeTransport{} }},
				{"unverified TLS", func(r *identitytest.APIKeyRevokeRequest) {
					r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
				}},
				{"proxy", func(r *identitytest.APIKeyRevokeRequest) {
					r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
				}},
				{"foreign origin", func(r *identitytest.APIKeyRevokeRequest) { r.Origin = "https://private.invalid:8443" }},
				{"HTTP origin", func(r *identitytest.APIKeyRevokeRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
				{"origin path", func(r *identitytest.APIKeyRevokeRequest) { r.Origin += "/" }},
				{"origin query", func(r *identitytest.APIKeyRevokeRequest) { r.Origin += "?private=1" }},
				{"no bearer", func(r *identitytest.APIKeyRevokeRequest) { r.Bearer = "" }},
				{"prefixed bearer", func(r *identitytest.APIKeyRevokeRequest) { r.Bearer = "Bearer " + r.Bearer }},
				{"no key ID", func(r *identitytest.APIKeyRevokeRequest) { r.KeyID = "" }},
				{"oversized key ID", func(r *identitytest.APIKeyRevokeRequest) { r.KeyID = strings.Repeat("k", 129) }},
				{"invalid UTF-8 key ID", func(r *identitytest.APIKeyRevokeRequest) { r.KeyID = "private\xff" }},
				{"whitespace key ID", func(r *identitytest.APIKeyRevokeRequest) { r.KeyID = "private key" }},
				{"control key ID", func(r *identitytest.APIKeyRevokeRequest) { r.KeyID = "private\x7fkey" }},
			} {
				t.Run(test.name, func(t *testing.T) {
					request := apiKeyRevokeRequest(t, server)
					test.change(&request)
					response, err := operation.send(t, t.Context(), request)
					var invalid identity.InvalidInputError
					if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "private") {
						t.Fatal("invalid API-key request was not safely rejected")
					}
				})
			}
		})
	}
	for _, change := range []func(*identitytest.APIKeyRevokeRequest){
		func(r *identitytest.APIKeyRevokeRequest) { r.ExpectedVersion = 0 },
		func(r *identitytest.APIKeyRevokeRequest) { r.ExpectedVersion = ^uint64(0) },
		func(r *identitytest.APIKeyRevokeRequest) { r.RequestKey = "" },
		func(r *identitytest.APIKeyRevokeRequest) { r.RequestKey = "private\r\nheader" },
	} {
		request := apiKeyRevokeRequest(t, server)
		change(&request)
		response, err := identitytest.IdentitytestAPIKeyRevoke(t, t.Context(), request)
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "private") {
			t.Fatal("invalid exact-version keyed revocation was not safely rejected")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid API-key request reached the network")
	}
}

func TestIdentitytestAPIKeyGetRevokeRequiresLifecycleAndPreservesCancellation(t *testing.T) {
	for _, operation := range apiKeyReadRevokeOperations() {
		t.Run(operation.name, func(t *testing.T) {
			var absent *testing.T
			for _, owner := range []testing.TB{nil, absent} {
				response, err := operation.send(owner, context.Background(), identitytest.APIKeyRevokeRequest{})
				var invalid identity.InvalidInputError
				if response != nil || !errors.As(err, &invalid) {
					t.Fatal("helper accepted absent test ownership")
				}
			}
			response, err := operation.send(t, nil, identitytest.APIKeyRevokeRequest{})
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) {
				t.Fatal("helper accepted absent context ownership")
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			response, err = operation.send(t, ctx, identitytest.APIKeyRevokeRequest{})
			if response != nil || !errors.Is(err, context.Canceled) {
				t.Fatal("helper lost original cancellation")
			}
			ctx, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			defer stop()
			response, err = operation.send(t, ctx, identitytest.APIKeyRevokeRequest{})
			if response != nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("helper lost original expired deadline")
			}
		})
	}
}

func TestIdentitytestAPIKeyGetRevokeResponseCleanup(t *testing.T) {
	for _, operation := range apiKeyReadRevokeOperations() {
		t.Run(operation.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			t.Cleanup(server.Close)
			var response *http.Response
			t.Run("caller owns body until cleanup", func(t *testing.T) {
				var err error
				response, err = operation.send(t, context.Background(), apiKeyRevokeRequest(t, server))
				if err != nil || response == nil || response.Request.Context().Err() != nil {
					t.Fatal("helper canceled caller-owned body early")
				}
			})
			if response == nil || response.Request.Context().Err() == nil {
				t.Fatal("test cleanup did not cancel response IO")
			}
			if _, err := response.Body.Read(make([]byte, 1)); err == nil {
				t.Fatal("test cleanup did not close the response body")
			}
		})
	}
}

func TestIdentitytestAPIKeyGetRevokePreservesInFlightCancellation(t *testing.T) {
	for _, operation := range apiKeyReadRevokeOperations() {
		t.Run(operation.name, func(t *testing.T) {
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
			response, err := operation.send(t, ctx, apiKeyRevokeRequest(t, server))
			if response != nil || !errors.Is(err, context.Canceled) || calls.Load() != 1 {
				t.Fatal("helper lost cancellation after the original request reached the server")
			}
		})
	}
}

func TestIdentitytestAPIKeyGetRevokePreservesNativeShapeBoundary(t *testing.T) {
	for _, operation := range apiKeyReadRevokeOperations() {
		t.Run(operation.name, func(t *testing.T) {
			keyID := strings.Repeat("&", 128)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if operation.name == "get" {
					if r.URL.Query().Get("keyID") != keyID {
						t.Error("metadata changed the maximum native key ID")
					}
				} else {
					var body struct {
						KeyID           string
						ExpectedVersion uint64
					}
					if json.NewDecoder(r.Body).Decode(&body) != nil || body.KeyID != keyID || body.ExpectedVersion != ^uint64(0)-1 {
						t.Error("revocation changed the maximum native key ID or incrementable version")
					}
				}
				w.WriteHeader(http.StatusForbidden)
			}))
			t.Cleanup(server.Close)
			request := apiKeyRevokeRequest(t, server)
			request.KeyID, request.ExpectedVersion = keyID, ^uint64(0)-1
			response, err := operation.send(t, t.Context(), request)
			if err != nil || response == nil || response.StatusCode != http.StatusForbidden || calls.Load() != 1 {
				t.Fatal("helper preempted the server's decision for valid native boundary inputs")
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestAPIKeyGetRevokeDoesNotReplayUncertainSubmission(t *testing.T) {
	for _, operation := range apiKeyReadRevokeOperations() {
		t.Run(operation.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				connection, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("could not exercise uncertain API-key submission")
					return
				}
				_ = connection.Close()
			}))
			t.Cleanup(server.Close)
			response, err := operation.send(t, t.Context(), apiKeyRevokeRequest(t, server))
			var unavailable identity.UnavailableError
			if response != nil || !errors.As(err, &unavailable) || calls.Load() != 1 || strings.Contains(err.Error(), apiKeyCreateBearer) || strings.Contains(err.Error(), server.URL) {
				t.Fatal("uncertain API-key request was repeated or disclosed custody")
			}
		})
	}
}

func TestAPIKeyGetRevokeRequestsRedactFormattingAndSerialization(t *testing.T) {
	get := identitytest.APIKeyGetRequest{Origin: "https://private.invalid:8443", Bearer: "private-bearer", KeyID: "private-key"}
	revoke := identitytest.APIKeyRevokeRequest{Origin: get.Origin, Bearer: get.Bearer, KeyID: get.KeyID, RequestKey: "private-request-key"}
	for _, request := range []interface{ MarshalText() ([]byte, error) }{get, revoke} {
		for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
			if strings.Contains(printed, "private") {
				t.Fatal("API-key request formatting disclosed private inputs")
			}
		}
		if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
			t.Fatal("API-key request allowed implicit JSON export")
		}
		if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
			t.Fatal("API-key request allowed implicit text export")
		}
	}
}

func apiKeyRevokeRequest(t testing.TB, server *httptest.Server) identitytest.APIKeyRevokeRequest {
	t.Helper()
	base := apiKeyCreateRequest(t, server)
	return identitytest.APIKeyRevokeRequest{Client: base.Client, Origin: base.Origin, Bearer: base.Bearer, KeyID: "Original-Key", ExpectedVersion: 3, RequestKey: "original-personal-apikey-revoke-key"}
}

func apiKeyReadRevokeOperations() []struct {
	name string
	send func(testing.TB, context.Context, identitytest.APIKeyRevokeRequest) (*http.Response, error)
} {
	return []struct {
		name string
		send func(testing.TB, context.Context, identitytest.APIKeyRevokeRequest) (*http.Response, error)
	}{
		{"get", func(owner testing.TB, ctx context.Context, r identitytest.APIKeyRevokeRequest) (*http.Response, error) {
			return identitytest.IdentitytestAPIKeyGet(owner, ctx, identitytest.APIKeyGetRequest{Client: r.Client, Origin: r.Origin, Bearer: r.Bearer, KeyID: r.KeyID})
		}},
		{"revoke", identitytest.IdentitytestAPIKeyRevoke},
	}
}
