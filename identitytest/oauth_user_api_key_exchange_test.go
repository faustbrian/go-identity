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
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const userExchangeSecret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"
const userExchangeKey = "idk_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"

func TestIdentitytestOAuthUserAPIKeyExchangePreservesCallerProtocolCustody(t *testing.T) {
	for _, profile := range []struct {
		name, selection string
		denied          bool
	}{
		{"default HTTP1", "", false},
		{"explicit HTTP1", "http1", false},
		{"forced HTTP2", "force-http2", true},
		{"HTTP2 protocols", "http2", true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.ProtoMajor != 1 || r.ParseForm() != nil || r.PostForm.Get("subject_token") != userExchangeKey ||
					r.PostForm.Get("subject_token_type") != "urn:golib:params:oauth:token-type:api-key" ||
					r.PostForm.Get("scope") != "invoice.write invoice.read+&=%" || r.PostForm.Get("resource") != "https://resource.example:8443" ||
					r.Header.Get("Idempotency-Key") != "original-user-key-exchange" {
					t.Error("USER-key exchange changed original keyed intent or negotiated outside HTTP/1")
				}
				w.WriteHeader(http.StatusBadRequest)
			}))
			server.EnableHTTP2 = true
			server.StartTLS()
			t.Cleanup(server.Close)
			request := oauthUserAPIKeyExchangeRequest(t, server)
			original := request.Client.Transport.(*http.Transport)
			if profile.selection == "force-http2" {
				original.ForceAttemptHTTP2 = true
			}
			if profile.selection == "http1" || profile.selection == "http2" {
				original.Protocols = new(http.Protocols)
				original.Protocols.SetHTTP1(true)
				original.Protocols.SetHTTP2(profile.selection == "http2")
			}
			originalRequest := request
			protocols := original.Protocols
			tlsConfig, http2 := original.TLSClientConfig, original.HTTP2
			nextProtos := slices.Clone(tlsConfig.NextProtos)
			for range 2 {
				response, err := identitytest.IdentitytestOAuthUserAPIKeyExchange(t, t.Context(), request)
				if response != nil {
					_ = response.Body.Close()
				}
				if profile.denied {
					if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
						t.Fatal("USER-key exchange admitted HTTP/2 opt-in before cloning or network submission")
					}
				} else if err != nil || response == nil || response.StatusCode != http.StatusBadRequest || response.ProtoMajor != 1 {
					t.Fatal("USER-key exchange did not preserve repeated explicit HTTP/1 submissions")
				}
				if request != originalRequest || request.Client.Transport != original || original.Protocols != protocols || original.TLSClientConfig != tlsConfig || original.HTTP2 != http2 ||
					original.TLSNextProto != nil || !slices.Equal(tlsConfig.NextProtos, nextProtos) || original.ForceAttemptHTTP2 != (profile.selection == "force-http2") {
					t.Fatal("USER-key exchange initialized borrowed protocol configuration or changed original request custody")
				}
				if protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() != (profile.selection == "http2") || protocols.UnencryptedHTTP2()) {
					t.Fatal("USER-key exchange changed caller-owned protocol selection")
				}
			}
			if !profile.denied && calls.Load() != 2 {
				t.Fatal("USER-key exchange did not make exactly two caller-selected original-key submissions")
			}
		})
	}
}

func TestIdentitytestOAuthUserAPIKeyExchangePreservesNativeWireAndResponse(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 503, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			payload := `{"native":"` + strings.Repeat("x", 20000) + `"}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				id, secret, ok := r.BasicAuth()
				if !ok || id != "reference-user-client" || secret != userExchangeSecret || len(r.Header.Values("Authorization")) != 1 ||
					r.Method != http.MethodPost || r.URL.Path != "/oauth2/token" || r.URL.RawQuery != "" || r.Host != "127.0.0.1:12345" ||
					r.Header.Get("Origin") != "https://127.0.0.1:12345" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" ||
					r.Header.Get("Idempotency-Key") != "original-user-key-exchange" || len(r.Header.Values("Idempotency-Key")) != 1 ||
					len(r.Cookies()) != 0 || r.Header.Get("X-CSRF-Token") != "" || r.Header.Get("X-API-Key") != "" {
					t.Error("USER-key exchange changed original Basic-only authority or native keyed route")
				}
				wire, err := io.ReadAll(r.Body)
				form, parseErr := url.ParseQuery(string(wire))
				expected := url.Values{
					"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {userExchangeKey},
					"subject_token_type": {"urn:golib:params:oauth:token-type:api-key"}, "requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
					"scope": {"invoice.write invoice.read+&=%"}, "resource": {"https://resource.example:8443"},
				}
				if err != nil || parseErr != nil || !reflect.DeepEqual(form, expected) || string(wire) != expected.Encode() {
					t.Error("USER-key exchange changed exact original key, requested scope or resource")
				}
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "synthetic", Secure: true})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, payload)
			}))
			t.Cleanup(server.Close)
			request := oauthUserAPIKeyExchangeRequest(t, server)
			jar := &organizationCreateObservedJar{}
			request.Client.Jar = jar
			transport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy invoked"); return nil }
			response, err := identitytest.IdentitytestOAuthUserAPIKeyExchange(t, context.Background(), request)
			if err != nil || response == nil {
				t.Fatal("original USER-key exchange did not return its native response")
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			deadline, bounded := response.Request.Context().Deadline()
			if err != nil || string(body) != payload || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 ||
				response.Request.URL.String() != server.URL+"/oauth2/token" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || calls.Load() != 1 ||
				response.Request.GetBody != nil || !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
				t.Fatal("USER-key exchange consumed, reclassified, replayed or unbounded the native response")
			}
			if jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.Client.Jar != jar || request.Client.Transport != transport || request.Client.Timeout != 0 {
				t.Fatal("USER-key exchange accessed a cookie jar or mutated caller configuration")
			}
		})
	}
}

func TestIdentitytestOAuthUserAPIKeyExchangeRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.OAuthUserAPIKeyExchangeRequest)
	}{
		{"no client", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Client = nil }},
		{"default transport", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no roots", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil
		}},
		{"proxy", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign physical target", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Origin = "https://private.invalid:443" }},
		{"foreign issuer", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) {
			r.ReferenceOrigin = "https://private.invalid:443"
		}},
		{"missing issuer", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.ReferenceOrigin = "" }},
		{"HTTP issuer", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.ReferenceOrigin = "http://127.0.0.1:12345" }},
		{"issuer path", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.ReferenceOrigin += "/" }},
		{"issuer query", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.ReferenceOrigin += "?private=1" }},
		{"no ID", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.ClientID = "" }},
		{"unsafe ID", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.ClientID = "private:client" }},
		{"long ID", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.ClientID = strings.Repeat("c", 129) }},
		{"no Basic secret", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.ClientSecret = "" }},
		{"noncanonical Basic", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.ClientSecret = strings.Repeat("A", 42) + "B" }},
		{"no key", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.APIKey = "" }},
		{"opaque access is not key", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.APIKey = userExchangeKey[4:] }},
		{"bearer is not key", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.APIKey = "Bearer " + userExchangeKey }},
		{"noncanonical key", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) {
			r.APIKey = "idk_" + strings.Repeat("A", 42) + "B"
		}},
		{"padded key", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.APIKey += "=" }},
		{"no request key", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.RequestKey = "" }},
		{"long request key", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.RequestKey = strings.Repeat("k", 257) }},
		{"unsafe request key", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.RequestKey = "private,key" }},
		{"no scope", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Scope = "" }},
		{"duplicate scope", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Scope = "invoice.read invoice.read" }},
		{"noncanonical scope", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Scope = " invoice.read" }},
		{"unsafe scope", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Scope = `invoice:\read` }},
		{"long scope token", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Scope = strings.Repeat("s", 129) }},
		{"too many scopes", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Scope = "a b c d e f g h i j k l m n o p q" }},
		{"long scope", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Scope = strings.Repeat("s", 1025) }},
		{"no resource", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Resource = "" }},
		{"HTTP resource", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Resource = "http://private.invalid" }},
		{"resource userinfo", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Resource = "https://private@resource.example" }},
		{"resource path", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Resource += "/" }},
		{"resource query", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Resource += "?private=1" }},
		{"resource fragment", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Resource += "#private" }},
		{"wildcard resource", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) { r.Resource = "https://*.private.invalid" }},
		{"long resource", func(r *identitytest.OAuthUserAPIKeyExchangeRequest) {
			r.Resource = "https://" + strings.Repeat("r", 2041)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := oauthUserAPIKeyExchangeRequest(t, server)
			test.change(&r)
			response, err := identitytest.IdentitytestOAuthUserAPIKeyExchange(t, context.Background(), r)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid USER-key exchange was not safely rejected")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid USER-key exchange reached the network")
	}
}

func TestIdentitytestOAuthUserAPIKeyExchangeDoesNotReplayUncertainSubmission(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not exercise uncertain USER-key exchange")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	response, err := identitytest.IdentitytestOAuthUserAPIKeyExchange(t, context.Background(), oauthUserAPIKeyExchangeRequest(t, server))
	if _, unavailable := errors.AsType[identity.UnavailableError](err); response != nil || !unavailable || calls.Load() != 1 || strings.Contains(err.Error(), userExchangeKey) || strings.Contains(err.Error(), userExchangeSecret) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatal("uncertain keyed exchange was replayed or disclosed credential custody")
	}
}

func TestIdentitytestOAuthUserAPIKeyExchangePreservesMaximumNativeIntent(t *testing.T) {
	scopes := make([]string, 8)
	for i := range scopes {
		scopes[i] = fmt.Sprint(i) + strings.Repeat("&", 126)
	}
	scopes[0] += "&"
	scope := strings.Join(scopes, " ")
	resource := "https://" + strings.Repeat("r", 2040)
	clientID := strings.Repeat("c", 128)
	requestKey := strings.Repeat("k", 256)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _, basic := r.BasicAuth()
		if r.ParseForm() != nil || r.PostForm.Get("scope") != scope || r.PostForm.Get("resource") != resource ||
			!basic || id != clientID || r.Header.Get("Idempotency-Key") != requestKey {
			t.Error("USER-key exchange changed native maximum-length intent")
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	request := oauthUserAPIKeyExchangeRequest(t, server)
	request.Scope, request.Resource, request.ClientID, request.RequestKey = scope, resource, clientID, requestKey
	response, err := identitytest.IdentitytestOAuthUserAPIKeyExchange(t, context.Background(), request)
	if err != nil || response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatal("USER-key exchange preempted the native maximum-length intent decision")
	}
	_ = response.Body.Close()
}

func TestIdentitytestOAuthUserAPIKeyExchangePreservesInFlightCancellation(t *testing.T) {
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
	response, err := identitytest.IdentitytestOAuthUserAPIKeyExchange(t, ctx, oauthUserAPIKeyExchangeRequest(t, server))
	if response != nil || !errors.Is(err, context.Canceled) || calls.Load() != 1 {
		t.Fatal("USER-key exchange lost cancellation after the original request reached the server")
	}
}

func TestIdentitytestOAuthUserAPIKeyExchangeOwnershipAndCancellation(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestOAuthUserAPIKeyExchange(owner, context.Background(), identitytest.OAuthUserAPIKeyExchangeRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
			t.Fatal("absent test owner accepted")
		}
	}
	response, err := identitytest.IdentitytestOAuthUserAPIKeyExchange(t, nil, identitytest.OAuthUserAPIKeyExchangeRequest{})
	if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
		t.Fatal("absent context owner accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if response, err := identitytest.IdentitytestOAuthUserAPIKeyExchange(t, ctx, identitytest.OAuthUserAPIKeyExchangeRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("original cancellation lost")
	}
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	if response, err := identitytest.IdentitytestOAuthUserAPIKeyExchange(t, expired, identitytest.OAuthUserAPIKeyExchangeRequest{}); response != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("original deadline expiry lost")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	t.Run("test lifetime", func(t *testing.T) {
		response, err = identitytest.IdentitytestOAuthUserAPIKeyExchange(t, context.Background(), oauthUserAPIKeyExchangeRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("response was consumed or canceled before caller ownership")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the credential-bearing response")
	}
	for _, clientBound := range []bool{false, true} {
		r := oauthUserAPIKeyExchangeRequest(t, server)
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		if clientBound {
			cancel()
			ctx = context.Background()
			r.Client.Timeout = time.Second
		}
		response, err := identitytest.IdentitytestOAuthUserAPIKeyExchange(t, ctx, r)
		if err != nil || response == nil {
			cancel()
			t.Fatal("USER-key exchange did not leave response body unread")
		}
		_, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		cancel()
		if !errors.Is(readErr, context.DeadlineExceeded) {
			t.Fatal("earlier caller deadline did not bound response reads")
		}
	}
}

func TestOAuthUserAPIKeyExchangeRequestRedactsFormattingAndSerialization(t *testing.T) {
	r := identitytest.OAuthUserAPIKeyExchangeRequest{Origin: "https://private.invalid", ReferenceOrigin: "https://private.issuer", ClientID: "private-client", ClientSecret: "private-secret", APIKey: "private-key", RequestKey: "private-request", Scope: "private.scope", Resource: "https://private.resource"}
	for _, text := range []string{fmt.Sprint(r), fmt.Sprintf("%+v", r), fmt.Sprintf("%#v", r), fmt.Sprintf("%q", r), fmt.Sprintf("%+v", &r)} {
		if strings.Contains(text, "private") {
			t.Fatal("USER-key request diagnostics disclosed custody")
		}
	}
	if data, err := json.Marshal(r); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("USER-key request allowed JSON export")
	}
	if data, err := r.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("USER-key request allowed text export")
	}
}

func oauthUserAPIKeyExchangeRequest(t testing.TB, server *httptest.Server) identitytest.OAuthUserAPIKeyExchangeRequest {
	t.Helper()
	login := passwordLoginRequest(t, server)
	login.Client.Jar = nil
	return identitytest.OAuthUserAPIKeyExchangeRequest{
		Client: login.Client, Origin: server.URL, ReferenceOrigin: "https://127.0.0.1:12345",
		ClientID: "reference-user-client", ClientSecret: userExchangeSecret, APIKey: userExchangeKey,
		RequestKey: "original-user-key-exchange", Scope: "invoice.write invoice.read+&=%", Resource: "https://resource.example:8443",
	}
}
