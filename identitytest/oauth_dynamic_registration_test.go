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

func TestIdentitytestOAuthDynamicRegistrationPreservesExactWireAndNativeOutcome(t *testing.T) {
	for _, public := range []bool{true, false} {
		for _, status := range []int{201, 400, 401, 429, 503, 307} {
			t.Run(fmt.Sprintf("public=%t/status=%d", public, status), func(t *testing.T) {
				var calls atomic.Int32
				payload := `{"public":true,"client_id":"issued-client"}`
				method := "none"
				if !public {
					method = "client_secret_basic"
					payload = `{"public":false,"client_id":"issued-client","client_secret":"local-response-only","client_secret_expires_at":0}`
				}
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					var got map[string]any
					if json.NewDecoder(r.Body).Decode(&got) != nil || !reflect.DeepEqual(got, map[string]any{
						"public": public, "redirect_uris": []any{"https://rp.example/callback?x=1&y=2"},
						"grant_types": []any{"authorization_code", "refresh_token"}, "response_types": []any{"code"},
						"token_endpoint_auth_method": method, "scope": "identity:write identity:read", "client_name": "local consumer <&>",
					}) || r.Method != "POST" || r.URL.Path != "/oauth2/register" || r.URL.RawQuery != "" ||
						r.Header.Get("Authorization") != "Bearer local-initial-token" || r.Host != "127.0.0.1:12345" ||
						r.Header.Get("Origin") != "https://127.0.0.1:12345" || r.Header.Get("Content-Type") != "application/json" ||
						r.Header.Get("Idempotency-Key") != "" || r.Header.Get("X-CSRF-Token") != "" || len(r.Cookies()) != 0 || r.ProtoMajor != 1 {
						t.Error("registration changed caller-owned authority or exact seven metadata fields")
					}
					w.Header().Set("Location", "https://external.invalid/not-followed")
					w.Header().Set("Cache-Control", "no-store")
					http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "local-only"})
					w.WriteHeader(status)
					_, _ = io.WriteString(w, payload)
				}))
				t.Cleanup(server.Close)
				req := oauthDynamicRegistrationRequest(t, server)
				req.Public, req.AuthenticationMethod = public, method
				jar := &organizationCreateObservedJar{}
				req.Client.Jar = jar
				req.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("borrowed redirect policy used"); return nil }
				transport := req.Client.Transport
				response, err := identitytest.IdentitytestOAuthDynamicRegistration(t, t.Context(), req)
				if err != nil || response == nil {
					t.Fatal("registration did not return native response")
				}
				defer response.Body.Close()
				body, err := io.ReadAll(response.Body)
				deadline, bounded := response.Request.Context().Deadline()
				if err != nil || string(body) != payload || response.StatusCode != status || response.Header.Get("Cache-Control") != "no-store" ||
					len(response.Cookies()) != 1 || calls.Load() != 1 || response.Request.GetBody != nil || !bounded || time.Until(deadline) <= 0 ||
					time.Until(deadline) > 8*time.Second || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					t.Fatal("registration consumed, translated, replayed or unbounded native result")
				}
				if jar.reads.Load() != 0 || jar.writes.Load() != 0 || req.Client.Jar != jar || req.Client.Transport != transport || req.Client.Timeout != 0 {
					t.Fatal("registration changed borrowed transport or browser custody")
				}
			})
		}
	}
}

func TestIdentitytestOAuthDynamicRegistrationRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name string
		edit func(*identitytest.OAuthDynamicRegistrationRequest)
	}{
		{"missing client", func(r *identitytest.OAuthDynamicRegistrationRequest) { r.Client = nil }},
		{"unverified TLS", func(r *identitytest.OAuthDynamicRegistrationRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"remote origin", func(r *identitytest.OAuthDynamicRegistrationRequest) { r.Origin = "https://external.invalid:443" }},
		{"remote issuer", func(r *identitytest.OAuthDynamicRegistrationRequest) {
			r.ReferenceOrigin = "https://external.invalid:443"
		}},
		{"HTTP2 selection", func(r *identitytest.OAuthDynamicRegistrationRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"missing token", func(r *identitytest.OAuthDynamicRegistrationRequest) { r.InitialAccessToken = "" }},
		{"oversized token", func(r *identitytest.OAuthDynamicRegistrationRequest) {
			r.InitialAccessToken = strings.Repeat("a", 8193)
		}},
		{"invalid token", func(r *identitytest.OAuthDynamicRegistrationRequest) { r.InitialAccessToken = "not a bearer" }},
		{"padding-only token", func(r *identitytest.OAuthDynamicRegistrationRequest) { r.InitialAccessToken = "=" }},
		{"mid-token padding", func(r *identitytest.OAuthDynamicRegistrationRequest) { r.InitialAccessToken = "a=b" }},
		{"invalid UTF8", func(r *identitytest.OAuthDynamicRegistrationRequest) { r.ClientName = string([]byte{0xff}) }},
		{"oversized body", func(r *identitytest.OAuthDynamicRegistrationRequest) { r.Scope = strings.Repeat("s", 16385) }},
		{"expanded body", func(r *identitytest.OAuthDynamicRegistrationRequest) { r.Scope = strings.Repeat("\x00", 3000) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := oauthDynamicRegistrationRequest(t, server)
			test.edit(&req)
			response, err := identitytest.IdentitytestOAuthDynamicRegistration(t, t.Context(), req)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
				t.Fatal("invalid local request not rejected safely")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid input reached network")
	}
}

func TestIdentitytestOAuthDynamicRegistrationLeavesMetadataValidationToNative(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var got map[string]any
		if json.NewDecoder(r.Body).Decode(&got) != nil || len(got) != 7 || got["scope"] != "identity:read  identity:read" ||
			got["client_name"] != "" || got["token_endpoint_auth_method"] != "client_secret_basic" || got["public"] != true ||
			!reflect.DeepEqual(got["redirect_uris"], []any{"https://rp.example/z", "https://rp.example/a", "https://rp.example/a"}) {
			t.Error("helper normalized metadata or invented compatible authority")
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_client_metadata"}`)
	}))
	t.Cleanup(server.Close)
	req := oauthDynamicRegistrationRequest(t, server)
	req.Scope, req.ClientName, req.AuthenticationMethod = "identity:read  identity:read", "", "client_secret_basic"
	req.RedirectURIs = []string{"https://rp.example/z", "https://rp.example/a", "https://rp.example/a"}
	response, err := identitytest.IdentitytestOAuthDynamicRegistration(t, t.Context(), req)
	if err != nil || response == nil || response.StatusCode != http.StatusBadRequest {
		t.Fatal("native metadata denial was replaced")
	}
	_ = response.Body.Close()
}

func TestIdentitytestOAuthDynamicRegistrationRejectsMissingLifecycleInputs(t *testing.T) {
	if response, err := identitytest.IdentitytestOAuthDynamicRegistration(nil, context.Background(), identitytest.OAuthDynamicRegistrationRequest{}); response != nil || err == nil {
		t.Fatal("missing owner accepted")
	}
	var owner *testing.T
	if response, err := identitytest.IdentitytestOAuthDynamicRegistration(owner, context.Background(), identitytest.OAuthDynamicRegistrationRequest{}); response != nil || err == nil {
		t.Fatal("typed nil owner accepted")
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if response, err := identitytest.IdentitytestOAuthDynamicRegistration(t, nil, identitytest.OAuthDynamicRegistrationRequest{}); response != nil || err == nil {
		t.Fatal("missing context accepted")
	}
}

func TestIdentitytestOAuthDynamicRegistrationDoesNotRetryUncertainCommit(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("local uncertainty fixture unavailable")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	req := oauthDynamicRegistrationRequest(t, server)
	response, err := identitytest.IdentitytestOAuthDynamicRegistration(t, t.Context(), req)
	if _, unavailable := errors.AsType[identity.UnavailableError](err); err == nil || !unavailable || response != nil || calls.Load() != 1 || strings.Contains(err.Error(), req.InitialAccessToken) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatal("uncertain registration retried or leaked custody")
	}
}

func TestIdentitytestOAuthDynamicRegistrationCancellationAndCleanup(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	req := oauthDynamicRegistrationRequest(t, server)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestOAuthDynamicRegistration(t, ctx, req); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("preexisting cancellation lost")
	}
	ctx, cancel = context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	response, err := identitytest.IdentitytestOAuthDynamicRegistration(t, ctx, req)
	if err != nil || response == nil {
		t.Fatal("native response unavailable before read deadline")
	}
	if _, err := io.ReadAll(response.Body); err == nil {
		t.Fatal("response read outlived caller deadline")
	}
	_ = response.Body.Close()
	t.Run("owner", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestOAuthDynamicRegistration(t, t.Context(), req)
		if err != nil || response == nil {
			t.Fatal("owner could not acquire response")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("owner cleanup left IO alive")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("owner cleanup left response open")
	}
}

func TestIdentitytestOAuthDynamicRegistrationRedactsCustody(t *testing.T) {
	req := identitytest.OAuthDynamicRegistrationRequest{InitialAccessToken: "private-token", Scope: "private:scope", ClientName: "private-name"}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(format, req), "private") {
			t.Fatal("request formatting disclosed custody")
		}
	}
	if _, err := json.Marshal(req); err == nil {
		t.Fatal("request JSON export allowed")
	}
	if _, err := req.MarshalText(); err == nil {
		t.Fatal("request textual export allowed")
	}
}

func oauthDynamicRegistrationRequest(t testing.TB, server *httptest.Server) identitytest.OAuthDynamicRegistrationRequest {
	t.Helper()
	login := passwordLoginRequest(t, server)
	login.Client.Jar = nil
	return identitytest.OAuthDynamicRegistrationRequest{Client: login.Client, Origin: server.URL, ReferenceOrigin: "https://127.0.0.1:12345",
		InitialAccessToken: "local-initial-token", Public: true, RedirectURIs: []string{"https://rp.example/callback?x=1&y=2"},
		GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"}, AuthenticationMethod: "none",
		Scope: "identity:write identity:read", ClientName: "local consumer <&>"}
}
