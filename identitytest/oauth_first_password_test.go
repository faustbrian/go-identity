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

func TestIdentitytestOAuthFirstPasswordPreservesOriginalCookieWireAndNativeResponse(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 409, 429, 503, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			payload := `{"native":"` + strings.Repeat("x", 20000) + `"}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				cookies := r.Cookies()
				if r.Method != http.MethodPost || r.URL.Path != "/v1/password/set" || r.URL.RawQuery != "" || r.ProtoMajor != 1 ||
					r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Origin") != "https://"+r.Host ||
					r.Header.Get("X-CSRF-Token") != sessionAccessCSRF || len(r.Header.Values("X-CSRF-Token")) != 1 ||
					r.Header.Get("Idempotency-Key") != "original-oauth-first-password" || len(r.Header.Values("Idempotency-Key")) != 1 ||
					r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" || len(cookies) != 1 ||
					cookies[0].Name != "__Host-session" || cookies[0].Value != "original-browser-custody" {
					t.Error("OAuth first password changed the original cookie, synchronizer, key or canonical route")
				}
				var fields map[string]string
				decoder := json.NewDecoder(r.Body)
				if decoder.Decode(&fields) != nil || decoder.Decode(new(any)) != io.EOF || len(fields) != 2 ||
					fields["proofID"] != "original-opaque-proof.handle" || fields["newPassword"] != " synthetic\npässword🔒 " {
					t.Error("OAuth first password changed the exact closed proof and password tuple")
				}
				http.SetCookie(w, &http.Cookie{Name: "__Host-session", Value: "unexpected-replacement", Path: "/", Secure: true})
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("X-Native-Outcome", "retained")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, payload)
			}))
			t.Cleanup(server.Close)
			request := oauthFirstPasswordRequest(t, server)
			client := request.Client
			transport, jar := client.Transport, client.Jar
			client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy invoked"); return nil }
			response, err := identitytest.IdentitytestOAuthFirstPassword(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("OAuth first password did not return the original native response")
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			origin, _ := url.Parse(server.URL)
			retained := jar.Cookies(origin)
			if readErr != nil || string(body) != payload || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" ||
				len(response.Cookies()) != 1 || response.Request.GetBody != nil || response.Request.URL.String() != server.URL+"/v1/password/set" ||
				response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || calls.Load() != 1 ||
				client.Transport != transport || client.Jar != jar || client.Timeout != 0 || len(retained) != 1 || retained[0].Value != "original-browser-custody" {
				t.Fatal("OAuth first password consumed, replayed or reclassified a native response or replaced original browser custody")
			}
		})
	}
}

func TestIdentitytestOAuthFirstPasswordRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.OAuthFirstPasswordRequest)
	}{
		{"no client", func(r *identitytest.OAuthFirstPasswordRequest) { r.Client = nil }},
		{"no jar", func(r *identitytest.OAuthFirstPasswordRequest) { r.Client.Jar = nil }},
		{"foreign jar", func(r *identitytest.OAuthFirstPasswordRequest) { r.Client.Jar = &organizationCreateObservedJar{} }},
		{"no transport", func(r *identitytest.OAuthFirstPasswordRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *identitytest.OAuthFirstPasswordRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.OAuthFirstPasswordRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"missing roots", func(r *identitytest.OAuthFirstPasswordRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil
		}},
		{"proxy", func(r *identitytest.OAuthFirstPasswordRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *identitytest.OAuthFirstPasswordRequest) { r.Origin = "https://private.invalid:443" }},
		{"origin path", func(r *identitytest.OAuthFirstPasswordRequest) { r.Origin += "/" }},
		{"missing CSRF", func(r *identitytest.OAuthFirstPasswordRequest) { r.CSRF = "" }},
		{"padded CSRF", func(r *identitytest.OAuthFirstPasswordRequest) { r.CSRF += "=" }},
		{"missing proof", func(r *identitytest.OAuthFirstPasswordRequest) { r.ProofID = "" }},
		{"short proof", func(r *identitytest.OAuthFirstPasswordRequest) { r.ProofID = strings.Repeat("p", 21) }},
		{"long proof", func(r *identitytest.OAuthFirstPasswordRequest) { r.ProofID = strings.Repeat("p", 129) }},
		{"space proof", func(r *identitytest.OAuthFirstPasswordRequest) { r.ProofID += " " }},
		{"newline proof", func(r *identitytest.OAuthFirstPasswordRequest) { r.ProofID += "\n" }},
		{"DEL proof", func(r *identitytest.OAuthFirstPasswordRequest) { r.ProofID += "\x7f" }},
		{"Unicode proof", func(r *identitytest.OAuthFirstPasswordRequest) { r.ProofID += "ö" }},
		{"missing password", func(r *identitytest.OAuthFirstPasswordRequest) { r.NewPassword = "" }},
		{"long password", func(r *identitytest.OAuthFirstPasswordRequest) { r.NewPassword = strings.Repeat("p", 16385) }},
		{"invalid UTF8 password", func(r *identitytest.OAuthFirstPasswordRequest) { r.NewPassword = "private\xff" }},
		{"encoded overflow", func(r *identitytest.OAuthFirstPasswordRequest) { r.NewPassword = strings.Repeat("\x00", 3000) }},
		{"combined overflow", func(r *identitytest.OAuthFirstPasswordRequest) {
			r.ProofID = strings.Repeat(`\`, 128)
			r.NewPassword = strings.Repeat("p", 16200)
		}},
		{"missing key", func(r *identitytest.OAuthFirstPasswordRequest) { r.RequestKey = "" }},
		{"long key", func(r *identitytest.OAuthFirstPasswordRequest) { r.RequestKey = strings.Repeat("k", 257) }},
		{"unsafe key", func(r *identitytest.OAuthFirstPasswordRequest) { r.RequestKey = "private,key" }},
		{"forced HTTP2", func(r *identitytest.OAuthFirstPasswordRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"HTTP2 protocols", func(r *identitytest.OAuthFirstPasswordRequest) {
			p := new(http.Protocols)
			p.SetHTTP1(true)
			p.SetHTTP2(true)
			r.Client.Transport.(*http.Transport).Protocols = p
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := oauthFirstPasswordRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestOAuthFirstPassword(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid OAuth first-password request was not safely rejected")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid OAuth first-password request reached the network")
	}
}

func TestIdentitytestOAuthFirstPasswordPreservesMaximumOpaqueInputAndExplicitRepeat(t *testing.T) {
	var calls atomic.Int32
	var expectedPassword string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		var fields map[string]string
		if err != nil || len(body) != 16384 || json.Unmarshal(body, &fields) != nil || len(fields) != 2 ||
			fields["proofID"] != strings.Repeat(`"\`, 64) || fields["newPassword"] != expectedPassword ||
			r.Header.Get("Idempotency-Key") != strings.Repeat("k", 256) || r.ProtoMajor != 1 {
			t.Error("OAuth first password changed maximum native opaque input or original keyed intent")
		}
		w.WriteHeader(http.StatusConflict)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	request := oauthFirstPasswordRequest(t, server)
	request.ProofID, request.NewPassword, request.RequestKey = strings.Repeat(`"\`, 64), "", strings.Repeat("k", 256)
	empty, _ := json.Marshal(map[string]string{"proofID": request.ProofID, "newPassword": ""})
	expectedPassword = strings.Repeat("p", 16384-len(empty))
	request.NewPassword = expectedPassword
	original := request.Client.Transport.(*http.Transport)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	original.Protocols = protocols
	tlsConfig, http2 := original.TLSClientConfig, original.HTTP2
	nextProtos := slices.Clone(tlsConfig.NextProtos)
	for range 2 {
		response, err := identitytest.IdentitytestOAuthFirstPassword(t, t.Context(), request)
		if err != nil || response == nil || response.StatusCode != http.StatusConflict || response.ProtoMajor != 1 {
			t.Fatal("OAuth first password preempted the original maximum input or native refusal")
		}
		_ = response.Body.Close()
		if request.Client.Transport != original || original.Protocols != protocols || original.TLSClientConfig != tlsConfig || original.HTTP2 != http2 ||
			original.ForceAttemptHTTP2 || original.TLSNextProto != nil || !slices.Equal(tlsConfig.NextProtos, nextProtos) || !protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2() {
			t.Fatal("OAuth first password initialized or mutated the borrowed browser transport")
		}
	}
	if calls.Load() != 2 {
		t.Fatal("OAuth first password did not preserve exactly two explicit original submissions")
	}
}

func TestIdentitytestOAuthFirstPasswordDoesNotReplayUncertainSubmission(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not exercise uncertain OAuth first-password submission")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	response, err := identitytest.IdentitytestOAuthFirstPassword(t, t.Context(), oauthFirstPasswordRequest(t, server))
	if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable || response != nil || calls.Load() != 1 || strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "password") {
		t.Fatal("uncertain OAuth first-password submission was retried or disclosed original custody")
	}
}

func TestIdentitytestOAuthFirstPasswordRequiresLifetimeOwnership(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestOAuthFirstPassword(owner, context.Background(), identitytest.OAuthFirstPasswordRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("OAuth first password accepted absent owner")
		}
	}
	if response, err := identitytest.IdentitytestOAuthFirstPassword(t, nil, identitytest.OAuthFirstPasswordRequest{}); err == nil || response != nil {
		t.Fatal("OAuth first password accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestOAuthFirstPassword(t, ctx, identitytest.OAuthFirstPasswordRequest{}); !errors.Is(err, context.Canceled) || response != nil {
		t.Fatal("OAuth first password lost original cancellation")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("cleanup", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestOAuthFirstPassword(t, t.Context(), oauthFirstPasswordRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("OAuth first password consumed or canceled the response before caller ownership")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("owner cleanup did not cancel OAuth first-password response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("owner cleanup did not close OAuth first-password response")
	}
	for _, clientBound := range []bool{false, true} {
		request := oauthFirstPasswordRequest(t, server)
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		if clientBound {
			cancel()
			ctx = t.Context()
			request.Client.Timeout = 100 * time.Millisecond
		}
		response, err := identitytest.IdentitytestOAuthFirstPassword(t, ctx, request)
		if err != nil || response == nil {
			cancel()
			t.Fatal("OAuth first password did not return the unread native response")
		}
		_, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		cancel()
		if !errors.Is(readErr, context.DeadlineExceeded) {
			t.Fatal("earlier caller deadline did not bound OAuth first-password response reads")
		}
	}
}

func TestOAuthFirstPasswordRequestWithholdsFormattingAndSerialization(t *testing.T) {
	request := identitytest.OAuthFirstPasswordRequest{Origin: "private", CSRF: "private", ProofID: "private", NewPassword: "private", RequestKey: "private"}
	for _, value := range []any{request, &request} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			if strings.Contains(fmt.Sprintf(verb, value), "private") {
				t.Fatal("OAuth first-password request leaked original custody through formatting")
			}
		}
		if wire, err := json.Marshal(value); err == nil || len(wire) != 0 {
			t.Fatal("OAuth first-password request implicitly serialized")
		}
		if wire, err := value.(interface{ MarshalText() ([]byte, error) }).MarshalText(); err == nil || len(wire) != 0 {
			t.Fatal("OAuth first-password request implicitly serialized as text")
		}
	}
}

func oauthFirstPasswordRequest(t testing.TB, server *httptest.Server) identitytest.OAuthFirstPasswordRequest {
	t.Helper()
	prepare, _ := oauthSessionAccessRequests(t, server)
	return identitytest.OAuthFirstPasswordRequest{Client: prepare.Client, Origin: prepare.Origin, CSRF: prepare.CSRF,
		ProofID: "original-opaque-proof.handle", NewPassword: " synthetic\npässword🔒 ", RequestKey: "original-oauth-first-password"}
}
