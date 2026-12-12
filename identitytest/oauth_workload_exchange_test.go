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

const (
	workloadExchangeClientSecret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"
	workloadExchangeSubject      = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"
)

func TestIdentitytestOAuthWorkloadExchangePreservesCallerProtocolCustody(t *testing.T) {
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
				if r.ProtoMajor != 1 {
					t.Error("workload exchange negotiated outside the selected HTTP/1 profile")
				}
				w.WriteHeader(http.StatusBadRequest)
			}))
			server.EnableHTTP2 = true
			server.StartTLS()
			t.Cleanup(server.Close)
			request := oauthWorkloadExchangeRequest(t, server)
			original := request.Client.Transport.(*http.Transport)
			if profile.selection == "force-http2" {
				original.ForceAttemptHTTP2 = true
			}
			if profile.selection == "http1" || profile.selection == "http2" {
				original.Protocols = new(http.Protocols)
				original.Protocols.SetHTTP1(true)
				original.Protocols.SetHTTP2(profile.selection == "http2")
			}
			protocols := original.Protocols
			tlsConfig, http2 := original.TLSClientConfig, original.HTTP2
			nextProtos := slices.Clone(tlsConfig.NextProtos)
			for range 2 {
				response, err := identitytest.IdentitytestOAuthWorkloadExchange(t, t.Context(), request)
				if response != nil {
					_ = response.Body.Close()
				}
				if profile.denied {
					if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
						t.Fatal("workload exchange admitted a caller's HTTP/2 opt-in before cloning")
					}
				} else if err != nil || response == nil || response.StatusCode != http.StatusBadRequest || response.ProtoMajor != 1 {
					t.Fatal("workload exchange did not preserve repeated explicit HTTP/1 submissions")
				}
				if request.Client.Transport != original || original.Protocols != protocols || original.TLSClientConfig != tlsConfig || original.HTTP2 != http2 ||
					original.TLSNextProto != nil || !slices.Equal(tlsConfig.NextProtos, nextProtos) || original.ForceAttemptHTTP2 != (profile.selection == "force-http2") {
					t.Fatal("workload exchange initialized or changed caller-owned protocol configuration")
				}
				if protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() != (profile.selection == "http2") || protocols.UnencryptedHTTP2()) {
					t.Fatal("workload exchange changed caller-owned protocol selection")
				}
			}
			if !profile.denied && calls.Load() != 2 {
				t.Fatal("workload exchange did not make exactly two caller-selected submissions")
			}
		})
	}
}

func TestIdentitytestOAuthWorkloadExchangePreservesNativeWireAndResponse(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusServiceUnavailable, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(fmt.Sprintf("status-%d", status), func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			responseBody := `{"opaque":"` + strings.Repeat("x", 20000) + `","native":true}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/oauth2/token" || r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || len(r.Header.Values("Authorization")) != 1 {
					t.Error("workload exchange changed the selected native request")
				}
				clientID, secret, ok := r.BasicAuth()
				if !ok || clientID != url.QueryEscape("reference.machine_1-worker") || secret != url.QueryEscape(workloadExchangeClientSecret) {
					t.Error("workload exchange changed RFC6749 Basic credential custody")
				}
				if len(r.Cookies()) != 0 || r.Header.Get("Origin") != "" || r.Header.Get("X-CSRF-Token") != "" || r.Header.Get("Idempotency-Key") != "" {
					t.Error("workload exchange introduced cookie, CSRF or replay authority")
				}
				wire, err := io.ReadAll(r.Body)
				form, parseErr := url.ParseQuery(string(wire))
				expected := url.Values{
					"grant_type":           {"urn:ietf:params:oauth:grant-type:token-exchange"},
					"subject_token":        {workloadExchangeSubject},
					"subject_token_type":   {"urn:ietf:params:oauth:token-type:access_token"},
					"requested_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
					"resource":             {"https://resource.example:8443"},
					"scope":                {"workload:write workload:read+&=%"},
				}
				if err != nil || parseErr != nil || !reflect.DeepEqual(form, expected) || string(wire) != expected.Encode() {
					t.Error("workload exchange changed the original opaque source, explicit intent or standard grant")
				}
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "synthetic-private-cookie", Secure: true, Path: "/"})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, responseBody)
			}))
			t.Cleanup(server.Close)
			request := oauthWorkloadExchangeRequest(t, server)
			jar := &organizationCreateObservedJar{}
			request.Client.Jar = jar
			transport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestOAuthWorkloadExchange(t, context.Background(), request)
			if err != nil || response == nil {
				t.Fatal("finite standard workload exchange failed")
			}
			defer response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			body, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(body) != responseBody || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 || response.Request.URL.String() != server.URL+"/oauth2/token" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("workload exchange consumed, reconstructed or reclassified the native response")
			}
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || response.Request.GetBody != nil || calls.Load() != 1 {
				t.Fatal("workload exchange lost its bound or made a sent body replayable")
			}
			if jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.Client.Jar != jar || request.Client.Transport != transport || request.Client.Timeout != 0 {
				t.Fatal("workload exchange accessed cookie custody or mutated caller configuration")
			}
		})
	}
}

func TestIdentitytestOAuthWorkloadExchangeLeavesResponseUnread(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		w.(http.Flusher).Flush()
		select {
		case <-release:
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	response, err := identitytest.IdentitytestOAuthWorkloadExchange(t, ctx, oauthWorkloadExchangeRequest(t, server))
	close(release)
	if err != nil || response == nil {
		t.Fatal("workload exchange waited for the final native response body")
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != `{"error":"invalid_grant"}` {
		t.Fatal("workload exchange did not leave the original denial stream to its caller")
	}
}

func TestIdentitytestOAuthWorkloadExchangePreservesNativeMaximumFields(t *testing.T) {
	scopes := make([]string, 8)
	for i := range scopes {
		scopes[i] = fmt.Sprintf("%d", i) + strings.Repeat("&", 126)
	}
	scopes[0] += "&"
	scope := strings.Join(scopes, " ")
	resource := "https://" + strings.Repeat("r", 2040)
	clientID := strings.Repeat("c", 128)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() != nil || r.PostForm.Get("scope") != scope || r.PostForm.Get("resource") != resource {
			t.Error("workload exchange changed native maximum-length intent")
		}
		id, _, ok := r.BasicAuth()
		if !ok || id != clientID {
			t.Error("workload exchange changed a maximum-length configured client ID")
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(server.Close)
	request := oauthWorkloadExchangeRequest(t, server)
	request.ClientID, request.Scope, request.Resource = clientID, scope, resource
	response, err := identitytest.IdentitytestOAuthWorkloadExchange(t, context.Background(), request)
	if err != nil || response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatal("workload exchange preempted the server's maximum-length intent decision")
	}
	_ = response.Body.Close()
}

func TestIdentitytestOAuthWorkloadExchangeRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.OAuthWorkloadExchangeRequest)
	}{
		{"no client", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Client = nil }},
		{"default transport", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.OAuthWorkloadExchangeRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no roots", func(r *identitytest.OAuthWorkloadExchangeRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil
		}},
		{"foreign TLS name", func(r *identitytest.OAuthWorkloadExchangeRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.ServerName = "private.invalid"
		}},
		{"proxy", func(r *identitytest.OAuthWorkloadExchangeRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Origin = "https://private.invalid:8443" }},
		{"HTTP origin", func(r *identitytest.OAuthWorkloadExchangeRequest) {
			r.Origin = strings.Replace(r.Origin, "https:", "http:", 1)
		}},
		{"origin path", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Origin += "?private=1" }},
		{"no ID", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.ClientID = "" }},
		{"oversized ID", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.ClientID = strings.Repeat("c", 129) }},
		{"unsafe ID", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.ClientID = "private:client" }},
		{"no secret", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.ClientSecret = "" }},
		{"noncanonical secret", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.ClientSecret = strings.Repeat("A", 42) + "B" }},
		{"padded secret", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.ClientSecret += "=" }},
		{"no source", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.SubjectToken = "" }},
		{"noncanonical source", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.SubjectToken = strings.Repeat("A", 42) + "B" }},
		{"prefixed source", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.SubjectToken = "Bearer " + r.SubjectToken }},
		{"private key source", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.SubjectToken = "idk_" + r.SubjectToken }},
		{"no explicit scope", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Scope = "" }},
		{"oversized scope", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Scope = strings.Repeat("s", 1025) }},
		{"oversized scope token", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Scope = strings.Repeat("s", 129) }},
		{"too many scope tokens", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Scope = "a b c d e f g h i j k l m n o p q" }},
		{"duplicate scope tokens", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Scope = "workload:read workload:read" }},
		{"leading space", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Scope = " workload:read" }},
		{"repeated space", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Scope = "workload:write  workload:read" }},
		{"scope quote", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Scope = `workload:"read` }},
		{"scope backslash", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Scope = `workload:\read` }},
		{"scope control", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Scope = "workload:\tread" }},
		{"no resource", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Resource = "" }},
		{"oversized resource", func(r *identitytest.OAuthWorkloadExchangeRequest) {
			r.Resource = "https://" + strings.Repeat("r", 2041)
		}},
		{"HTTP resource", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Resource = "http://private.invalid" }},
		{"resource userinfo", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Resource = "https://private@resource.example" }},
		{"resource path", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Resource += "/" }},
		{"resource query", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Resource += "?private=1" }},
		{"resource fragment", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Resource += "#private" }},
		{"resource wildcard", func(r *identitytest.OAuthWorkloadExchangeRequest) { r.Resource = "https://*.private.invalid" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := oauthWorkloadExchangeRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestOAuthWorkloadExchange(t, context.Background(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid workload exchange was not safely rejected")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid workload exchange reached the network")
	}
}

func TestIdentitytestOAuthWorkloadExchangeCancellationAndCleanup(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestOAuthWorkloadExchange(owner, context.Background(), identitytest.OAuthWorkloadExchangeRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
			t.Fatal("workload exchange accepted absent test ownership")
		}
	}
	response, err := identitytest.IdentitytestOAuthWorkloadExchange(t, nil, identitytest.OAuthWorkloadExchangeRequest{})
	if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
		t.Fatal("workload exchange accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	response, err = identitytest.IdentitytestOAuthWorkloadExchange(t, ctx, identitytest.OAuthWorkloadExchangeRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("workload exchange lost original cancellation")
	}
	ctx, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	response, err = identitytest.IdentitytestOAuthWorkloadExchange(t, ctx, identitytest.OAuthWorkloadExchangeRequest{})
	if response != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("workload exchange lost original deadline expiry")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	t.Run("test lifetime owns response IO", func(t *testing.T) {
		response, err = identitytest.IdentitytestOAuthWorkloadExchange(t, context.Background(), oauthWorkloadExchangeRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("workload exchange canceled the response before caller ownership")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel workload exchange response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the credential-bearing response")
	}
}

func TestIdentitytestOAuthWorkloadExchangeBoundsResponseReads(t *testing.T) {
	for _, clientBound := range []bool{false, true} {
		t.Run(fmt.Sprintf("client-bound-%t", clientBound), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			t.Cleanup(server.Close)
			request := oauthWorkloadExchangeRequest(t, server)
			ctx := context.Background()
			if clientBound {
				request.Client.Timeout = time.Second
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, time.Second)
				defer cancel()
			}
			response, err := identitytest.IdentitytestOAuthWorkloadExchange(t, ctx, request)
			if err != nil || response == nil {
				t.Fatal("workload exchange did not return the response before its body")
			}
			defer response.Body.Close()
			if _, err := io.ReadAll(response.Body); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("earlier caller deadline did not bound workload exchange response reads")
			}
		})
	}
}

func TestIdentitytestOAuthWorkloadExchangeDoesNotReplayUncertainSubmission(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not exercise uncertain exchange submission")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	response, err := identitytest.IdentitytestOAuthWorkloadExchange(t, context.Background(), oauthWorkloadExchangeRequest(t, server))
	if _, unavailable := errors.AsType[identity.UnavailableError](err); response != nil || !unavailable || calls.Load() != 1 || strings.Contains(err.Error(), workloadExchangeClientSecret) || strings.Contains(err.Error(), workloadExchangeSubject) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatal("uncertain workload exchange was retried or leaked credential custody")
	}
}

func TestIdentitytestOAuthWorkloadExchangePreservesInFlightCancellation(t *testing.T) {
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
	response, err := identitytest.IdentitytestOAuthWorkloadExchange(t, ctx, oauthWorkloadExchangeRequest(t, server))
	if response != nil || !errors.Is(err, context.Canceled) || calls.Load() != 1 {
		t.Fatal("workload exchange lost cancellation after the original request reached the server")
	}
}

func TestOAuthWorkloadExchangeRequestRedactsFormattingAndSerialization(t *testing.T) {
	request := identitytest.OAuthWorkloadExchangeRequest{Origin: "https://private.invalid:8443", ClientID: "private-client", ClientSecret: "private-secret", SubjectToken: "private-source", Scope: "private:scope", Resource: "https://private.resource"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request), fmt.Sprintf("%q", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("workload-exchange formatting disclosed private inputs")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("workload-exchange request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("workload-exchange request allowed implicit text export")
	}
}

func oauthWorkloadExchangeRequest(t testing.TB, server *httptest.Server) identitytest.OAuthWorkloadExchangeRequest {
	t.Helper()
	login := passwordLoginRequest(t, server)
	login.Client.Jar = nil
	return identitytest.OAuthWorkloadExchangeRequest{
		Client: login.Client, Origin: server.URL,
		ClientID: "reference.machine_1-worker", ClientSecret: workloadExchangeClientSecret,
		SubjectToken: workloadExchangeSubject, Scope: "workload:write workload:read+&=%", Resource: "https://resource.example:8443",
	}
}
