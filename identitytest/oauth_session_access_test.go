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
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const (
	sessionAccessCSRF    = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"
	sessionAccessCommand = "AQEBAQEBAQEBAQEBAQEBAQ"
	sessionAccessGrant   = "AgICAgICAgICAgICAgICAg"
	// This is opaque syntax-only input to a wire server, never a signed proof.
	sessionAccessProof = "original.opaque-capability.custody"
)

func TestIdentitytestOAuthSessionAccessPreservesOriginalBrowserAndNativeResponse(t *testing.T) {
	for _, operation := range []string{"prepare", "exchange"} {
		for _, status := range []int{200, 400, 401, 403, 503, 307, 308} {
			t.Run(operation+"/"+fmt.Sprint(status), func(t *testing.T) {
				var calls atomic.Int32
				payload := `{"native":"` + strings.Repeat("x", 40000) + `"}`
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					path, body := "/v1/oauth-server/session-token-prepare", "{}"
					if operation == "exchange" {
						path = "/v1/oauth-server/session-token"
						body = `{"proof":"` + sessionAccessProof + `","proof_command_id":"` + sessionAccessCommand + `","grant_id":"` + sessionAccessGrant + `"}`
					}
					wire, err := io.ReadAll(r.Body)
					cookies := r.Cookies()
					if err != nil || string(wire) != body || r.ProtoMajor != 1 || r.Method != http.MethodPost || r.URL.Path != path || r.URL.RawQuery != "" ||
						r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" ||
						r.Header.Get("Idempotency-Key") != "original-"+operation || len(r.Header.Values("Idempotency-Key")) != 1 ||
						r.Header.Get("X-CSRF-Token") != sessionAccessCSRF || len(r.Header.Values("X-CSRF-Token")) != 1 ||
						r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" || len(cookies) != 1 ||
						cookies[0].Name != "__Host-session" || cookies[0].Value != "original-browser-custody" {
						t.Error("private session access changed the exact native keyed browser operation")
					}
					http.SetCookie(w, &http.Cookie{Name: "__Host-session", Value: "unexpected-replacement", Path: "/", Secure: true})
					w.Header().Set("Location", "https://foreign.invalid/private")
					w.Header().Set("X-Native-Outcome", "retained")
					w.WriteHeader(status)
					_, _ = io.WriteString(w, payload)
				}))
				t.Cleanup(server.Close)
				prepare, exchange := oauthSessionAccessRequests(t, server)
				client := prepare.Client
				transport, jar := client.Transport, client.Jar
				client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy invoked"); return nil }
				var response *http.Response
				var err error
				if operation == "prepare" {
					response, err = identitytest.IdentitytestOAuthSessionAccessPrepare(t, t.Context(), prepare)
				} else {
					response, err = identitytest.IdentitytestOAuthSessionAccessExchange(t, t.Context(), exchange)
				}
				if err != nil || response == nil {
					t.Fatal("private session access did not return the original native response")
				}
				body, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				deadline, bounded := response.Request.Context().Deadline()
				origin, _ := url.Parse(server.URL)
				retained := jar.Cookies(origin)
				if readErr != nil || string(body) != payload || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" ||
					len(response.Cookies()) != 1 || response.Request.GetBody != nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
					!bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || calls.Load() != 1 ||
					client.Transport != transport || client.Jar != jar || client.Timeout != 0 || len(retained) != 1 || retained[0].Value != "original-browser-custody" {
					t.Fatal("private session access consumed, replayed or reclassified a native response or replaced original browser custody")
				}
			})
		}
	}
}

func TestIdentitytestOAuthSessionAccessKeepsOriginalProtocolConfigurationForExplicitRepeats(t *testing.T) {
	for _, operation := range []string{"prepare", "exchange"} {
		t.Run(operation, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.ProtoMajor != 1 {
					t.Error("private session access negotiated outside the selected HTTP/1 profile")
				}
				w.WriteHeader(http.StatusForbidden)
			}))
			server.EnableHTTP2 = true
			server.StartTLS()
			t.Cleanup(server.Close)
			prepare, exchange := oauthSessionAccessRequests(t, server)
			original := prepare.Client.Transport.(*http.Transport)
			protocols := new(http.Protocols)
			protocols.SetHTTP1(true)
			original.Protocols = protocols
			tlsConfig, http2 := original.TLSClientConfig, original.HTTP2
			nextProtos := slices.Clone(tlsConfig.NextProtos)
			for range 2 {
				var response *http.Response
				var err error
				if operation == "prepare" {
					response, err = identitytest.IdentitytestOAuthSessionAccessPrepare(t, t.Context(), prepare)
				} else {
					response, err = identitytest.IdentitytestOAuthSessionAccessExchange(t, t.Context(), exchange)
				}
				if err != nil || response == nil || response.StatusCode != http.StatusForbidden || response.ProtoMajor != 1 {
					t.Fatal("explicit original private session access repeat did not preserve native refusal")
				}
				_ = response.Body.Close()
				if prepare.Client.Transport != original || original.Protocols != protocols || original.TLSClientConfig != tlsConfig || original.HTTP2 != http2 ||
					original.ForceAttemptHTTP2 || original.TLSNextProto != nil || !slices.Equal(tlsConfig.NextProtos, nextProtos) || !protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2() {
					t.Fatal("private session access initialized or mutated the borrowed browser transport")
				}
			}
			if calls.Load() != 2 {
				t.Fatal("private session access did not preserve exactly the two caller-selected original submissions")
			}
		})
	}
}

func TestIdentitytestOAuthSessionAccessRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.OAuthSessionAccessPrepareRequest)
	}{
		{"no client", func(r *identitytest.OAuthSessionAccessPrepareRequest) { r.Client = nil }},
		{"no jar", func(r *identitytest.OAuthSessionAccessPrepareRequest) { r.Client.Jar = nil }},
		{"foreign jar", func(r *identitytest.OAuthSessionAccessPrepareRequest) {
			r.Client.Jar = &organizationCreateObservedJar{}
		}},
		{"no transport", func(r *identitytest.OAuthSessionAccessPrepareRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *identitytest.OAuthSessionAccessPrepareRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.OAuthSessionAccessPrepareRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"missing roots", func(r *identitytest.OAuthSessionAccessPrepareRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil
		}},
		{"proxy", func(r *identitytest.OAuthSessionAccessPrepareRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"forced HTTP2", func(r *identitytest.OAuthSessionAccessPrepareRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"HTTP2 protocols", func(r *identitytest.OAuthSessionAccessPrepareRequest) {
			p := new(http.Protocols)
			p.SetHTTP1(true)
			p.SetHTTP2(true)
			r.Client.Transport.(*http.Transport).Protocols = p
		}},
		{"foreign origin", func(r *identitytest.OAuthSessionAccessPrepareRequest) { r.Origin = "https://private.invalid:443" }},
		{"origin path", func(r *identitytest.OAuthSessionAccessPrepareRequest) { r.Origin += "/" }},
		{"missing CSRF", func(r *identitytest.OAuthSessionAccessPrepareRequest) { r.CSRF = "" }},
		{"padded CSRF", func(r *identitytest.OAuthSessionAccessPrepareRequest) { r.CSRF += "=" }},
		{"missing key", func(r *identitytest.OAuthSessionAccessPrepareRequest) { r.RequestKey = "" }},
		{"long key", func(r *identitytest.OAuthSessionAccessPrepareRequest) { r.RequestKey = strings.Repeat("k", 257) }},
		{"unsafe key", func(r *identitytest.OAuthSessionAccessPrepareRequest) { r.RequestKey = "private,key" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			prepare, _ := oauthSessionAccessRequests(t, server)
			test.change(&prepare)
			response, err := identitytest.IdentitytestOAuthSessionAccessPrepare(t, t.Context(), prepare)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid private session preparation was not rejected safely")
			}
			exchange := identitytest.OAuthSessionAccessExchangeRequest{Client: prepare.Client, Origin: prepare.Origin, CSRF: prepare.CSRF, RequestKey: prepare.RequestKey,
				Proof: sessionAccessProof, ProofCommandID: sessionAccessCommand, GrantID: sessionAccessGrant}
			response, err = identitytest.IdentitytestOAuthSessionAccessExchange(t, t.Context(), exchange)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
				t.Fatal("invalid browser configuration reached private session exchange")
			}
		})
	}
	for _, test := range []struct {
		name   string
		change func(*identitytest.OAuthSessionAccessExchangeRequest)
	}{
		{"missing proof", func(r *identitytest.OAuthSessionAccessExchangeRequest) { r.Proof = "" }},
		{"long proof", func(r *identitytest.OAuthSessionAccessExchangeRequest) { r.Proof = strings.Repeat("a", 16385) }},
		{"newline proof", func(r *identitytest.OAuthSessionAccessExchangeRequest) { r.Proof += "\n" }},
		{"padded proof", func(r *identitytest.OAuthSessionAccessExchangeRequest) { r.Proof += "=" }},
		{"JSON expansion", func(r *identitytest.OAuthSessionAccessExchangeRequest) { r.Proof = `"private"` }},
		{"missing proof command", func(r *identitytest.OAuthSessionAccessExchangeRequest) { r.ProofCommandID = "" }},
		{"noncanonical proof command", func(r *identitytest.OAuthSessionAccessExchangeRequest) { r.ProofCommandID += "=" }},
		{"missing grant", func(r *identitytest.OAuthSessionAccessExchangeRequest) { r.GrantID = "" }},
		{"zero grant", func(r *identitytest.OAuthSessionAccessExchangeRequest) { r.GrantID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"encoded body exceeds native bound", func(r *identitytest.OAuthSessionAccessExchangeRequest) { r.Proof = strings.Repeat("a", 16384) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, exchange := oauthSessionAccessRequests(t, server)
			test.change(&exchange)
			response, err := identitytest.IdentitytestOAuthSessionAccessExchange(t, t.Context(), exchange)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
				t.Fatal("invalid private exchange tuple reached the network")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid private session access reached the network")
	}
}

func TestIdentitytestOAuthSessionAccessPreservesOwnerAndCancellation(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestOAuthSessionAccessPrepare(owner, context.Background(), identitytest.OAuthSessionAccessPrepareRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("missing test owner accepted")
		}
	}
	if response, err := identitytest.IdentitytestOAuthSessionAccessPrepare(t, nil, identitytest.OAuthSessionAccessPrepareRequest{}); err == nil || response != nil {
		t.Fatal("missing context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if response, err := identitytest.IdentitytestOAuthSessionAccessPrepare(t, ctx, identitytest.OAuthSessionAccessPrepareRequest{}); !errors.Is(err, context.Canceled) || response != nil {
		t.Fatal("original cancellation lost")
	}
	if response, err := identitytest.IdentitytestOAuthSessionAccessExchange(t, ctx, identitytest.OAuthSessionAccessExchangeRequest{}); !errors.Is(err, context.Canceled) || response != nil {
		t.Fatal("exchange lost original cancellation")
	}
}

func TestIdentitytestOAuthSessionAccessDoesNotReplayUncertainSubmission(t *testing.T) {
	for _, operation := range []string{"prepare", "exchange"} {
		t.Run(operation, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				connection, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("could not exercise uncertain private session access")
					return
				}
				_ = connection.Close()
			}))
			t.Cleanup(server.Close)
			prepare, exchange := oauthSessionAccessRequests(t, server)
			var response *http.Response
			var err error
			if operation == "prepare" {
				response, err = identitytest.IdentitytestOAuthSessionAccessPrepare(t, t.Context(), prepare)
			} else {
				response, err = identitytest.IdentitytestOAuthSessionAccessExchange(t, t.Context(), exchange)
			}
			if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable || response != nil || calls.Load() != 1 ||
				strings.Contains(err.Error(), sessionAccessProof) || strings.Contains(err.Error(), "127.0.0.1") {
				t.Fatal("uncertain private session access was replayed or disclosed borrowed custody")
			}
		})
	}
}

func TestIdentitytestOAuthSessionAccessBoundsResponseLifetimeAndCleansUp(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("owner lifetime", func(t *testing.T) {
		prepare, _ := oauthSessionAccessRequests(t, server)
		var err error
		response, err = identitytest.IdentitytestOAuthSessionAccessPrepare(t, t.Context(), prepare)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("response was consumed or canceled before caller ownership")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("owner cleanup did not cancel private response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("owner cleanup did not close the private response body")
	}
	for _, clientDeadline := range []bool{false, true} {
		prepare, _ := oauthSessionAccessRequests(t, server)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		if clientDeadline {
			cancel()
			ctx = t.Context()
			prepare.Client.Timeout = time.Second
		}
		response, err := identitytest.IdentitytestOAuthSessionAccessPrepare(t, ctx, prepare)
		if err != nil || response == nil {
			cancel()
			t.Fatal("private session access did not return unread native response")
		}
		_, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		cancel()
		if !errors.Is(readErr, context.DeadlineExceeded) {
			t.Fatal("earlier caller deadline did not bound private response reads")
		}
	}
}

func TestOAuthSessionAccessRequestsDenyImplicitDisclosure(t *testing.T) {
	prepare := identitytest.OAuthSessionAccessPrepareRequest{Origin: "private", CSRF: "private", RequestKey: "private"}
	exchange := identitytest.OAuthSessionAccessExchangeRequest{Origin: "private", CSRF: "private", RequestKey: "private", Proof: "private", ProofCommandID: "private", GrantID: "private"}
	for _, value := range []any{prepare, &prepare, exchange, &exchange} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(verb, value), "private") {
				t.Fatal("private session access request leaked through formatting")
			}
		}
		if wire, err := json.Marshal(value); err == nil || len(wire) != 0 {
			t.Fatal("private session access request implicitly serialized")
		}
		if wire, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); err == nil || len(wire) != 0 {
			t.Fatal("private session access request implicitly serialized as text")
		}
	}
}

func oauthSessionAccessRequests(t testing.TB, server *httptest.Server) (identitytest.OAuthSessionAccessPrepareRequest, identitytest.OAuthSessionAccessExchangeRequest) {
	t.Helper()
	login := passwordLoginRequest(t, server)
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal("invalid test origin")
	}
	login.Client.Jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-session", Value: "original-browser-custody", Path: "/", Secure: true, HttpOnly: true}})
	prepare := identitytest.OAuthSessionAccessPrepareRequest{Client: login.Client, Origin: server.URL, CSRF: sessionAccessCSRF, RequestKey: "original-prepare"}
	exchange := identitytest.OAuthSessionAccessExchangeRequest{Client: login.Client, Origin: server.URL, CSRF: sessionAccessCSRF, RequestKey: "original-exchange",
		Proof: sessionAccessProof, ProofCommandID: sessionAccessCommand, GrantID: sessionAccessGrant}
	return prepare, exchange
}
