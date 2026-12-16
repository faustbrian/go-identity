package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func oauthRotationRequest() OAuthClientSecretRotationRequest {
	r := scimRotateTestRequest()
	return OAuthClientSecretRotationRequest{Client: r.Client, Origin: r.Origin, ReferenceOrigin: "https://127.0.0.1:12345", CSRF: r.CSRF,
		IdempotencyKey: "original-rotation-key", ClientID: "managed.AAAAAAAAAAAAAAAAAAAAAQ", Version: 7, OverlapMicroseconds: 60000000}
}

func TestOAuthClientSecretRotationPreservesExactIntentAndUnreadResponse(t *testing.T) {
	r := oauthRotationRequest()
	r.Version = ^uint64(0) - 1
	origin, _ := url.Parse(r.Origin)
	issuer, _ := url.Parse(r.ReferenceOrigin)
	r.Client.Jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-session", Value: "synthetic-original", Path: "/", Secure: true}})
	body := &scimRotateTestBody{Reader: strings.NewReader(`{"secret":"synthetic-only"}`)}
	calls := 0
	client := &http.Client{Transport: scimRotateTestTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		wire, err := io.ReadAll(req.Body)
		var got map[string]json.RawMessage
		if err != nil || json.Unmarshal(wire, &got) != nil || len(got) != 3 || string(got["clientID"]) != `"`+r.ClientID+`"` || string(got["version"]) != "18446744073709551614" || string(got["overlapMicroseconds"]) != "60000000" {
			t.Error("rotation changed exact native client/version/overlap wire")
		}
		cookie, err := req.Cookie("__Host-session")
		if err != nil || cookie.Value != "synthetic-original" || len(req.Cookies()) != 1 || req.Method != http.MethodPost || req.URL.String() != r.Origin+"/v1/oauth-server/client-rotate-secret" || req.Host != issuer.Host || req.GetBody != nil || req.ContentLength != int64(len(wire)) || req.Header.Get("Origin") != r.ReferenceOrigin || req.Header.Get("Content-Type") != "application/json" || req.Header.Get("X-CSRF-Token") != r.CSRF || req.Header.Get("Idempotency-Key") != r.IdempotencyKey || len(req.Header.Values("Idempotency-Key")) != 1 || req.Header.Get("Authorization") != "" {
			t.Error("rotation changed original browser, command, authority or replay custody")
		}
		return &http.Response{StatusCode: 409, Header: make(http.Header), Body: body, Request: req}, nil
	})}
	wire, err := oauthClientSecretRotationBody(r)
	if err != nil {
		t.Fatal("valid native rotation selection rejected")
	}
	response, err := sendOAuthClientSecretRotation(t, t.Context(), client, origin, issuer, r, wire)
	if err != nil || response == nil || response.Body != body || response.StatusCode != 409 || body.reads != 0 || body.closes != 0 || calls != 1 {
		t.Fatal("rotation consumed, translated or repeated native response")
	}
}

func TestOAuthClientSecretRotationNativeHTTPSAndCookies(t *testing.T) {
	for _, status := range []int{200, 400, 403, 409, 429, 503, 302, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, req.Body)
				cookie, err := req.Cookie("__Host-session")
				if err != nil || cookie.Value != "synthetic-original" || req.Host != "127.0.0.1:12345" || req.Header.Get("Origin") != "https://127.0.0.1:12345" || req.ProtoMajor != 1 {
					t.Error("lost split issuer or original browser")
				}
				w.Header().Set("Location", "https://"+req.Host+"/never")
				w.Header().Set("X-CSRF-Token", "not-adopted")
				http.SetCookie(w, &http.Cookie{Name: "native-result", Value: "synthetic-only", Path: "/", Secure: true})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"native":"synthetic-only"}`)
			}))
			t.Cleanup(server.Close)
			r := oauthRotationRequest()
			sibling := scimRotateServerRequest(t, server)
			r.Client, r.Origin = sibling.Client, sibling.Origin
			transport, jar := r.Client.Transport, r.Client.Jar
			r.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("followed redirect"); return errors.New("stop") }
			response, err := IdentitytestOAuthClientSecretRotation(t, t.Context(), r)
			if err != nil || response == nil || response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Request.GetBody != nil {
				t.Fatal("lost native verified response")
			}
			wire, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || string(wire) != `{"native":"synthetic-only"}` || calls.Load() != 1 || r.Client.Transport != transport || r.Client.Jar != jar || r.CSRF != sibling.CSRF || r.Client.Timeout != 0 {
				t.Fatal("rotation changed browser or response custody")
			}
			physical, _ := url.Parse(r.Origin)
			if len(jar.Cookies(physical)) != 2 {
				t.Fatal("native cookie processing did not use physical browser jar")
			}
		})
	}
}

func TestOAuthClientSecretRotationRejectsInvalidInputs(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*OAuthClientSecretRotationRequest)
	}{
		{"no browser", func(r *OAuthClientSecretRotationRequest) { r.Client.Jar = nil }},
		{"foreign jar", func(r *OAuthClientSecretRotationRequest) { r.Client.Jar = oauthRotationForeignJar{} }},
		{"http", func(r *OAuthClientSecretRotationRequest) { r.Origin = "http://127.0.0.1:8443" }},
		{"external issuer", func(r *OAuthClientSecretRotationRequest) { r.ReferenceOrigin = "https://external.invalid:443" }},
		{"unverified TLS", func(r *OAuthClientSecretRotationRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2", func(r *OAuthClientSecretRotationRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"no csrf", func(r *OAuthClientSecretRotationRequest) { r.CSRF = "" }},
		{"no original key", func(r *OAuthClientSecretRotationRequest) { r.IdempotencyKey = "" }},
		{"header key", func(r *OAuthClientSecretRotationRequest) { r.IdempotencyKey = "bad\r\nkey" }},
		{"no client", func(r *OAuthClientSecretRotationRequest) { r.ClientID = "" }},
		{"nonmanaged client", func(r *OAuthClientSecretRotationRequest) { r.ClientID = "AAAAAAAAAAAAAAAAAAAAAQ" }},
		{"zero version", func(r *OAuthClientSecretRotationRequest) { r.Version = 0 }},
		{"overflow version", func(r *OAuthClientSecretRotationRequest) { r.Version = ^uint64(0) }},
		{"overlap too long", func(r *OAuthClientSecretRotationRequest) { r.OverlapMicroseconds = 86400000001 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := oauthRotationRequest()
			tc.change(&r)
			response, err := IdentitytestOAuthClientSecretRotation(t, t.Context(), r)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) {
				t.Fatal("invalid custody or native wire accepted")
			}
		})
	}
	for _, overlap := range []uint64{0, 86400000000} {
		r := oauthRotationRequest()
		r.OverlapMicroseconds = overlap
		if _, err := oauthClientSecretRotationBody(r); err != nil {
			t.Fatal("native inclusive overlap boundary rejected")
		}
	}
}

func TestOAuthClientSecretRotationLifetimeAndSanitizedFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestOAuthClientSecretRotation(t, ctx, oauthRotationRequest()); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("lost original cancellation")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	r := oauthRotationRequest()
	sibling := scimRotateServerRequest(t, server)
	r.Client, r.Origin = sibling.Client, sibling.Origin
	var response *http.Response
	t.Run("cleanup", func(t *testing.T) {
		var err error
		response, err = IdentitytestOAuthClientSecretRotation(t, context.Background(), r)
		if err != nil || response == nil {
			t.Fatal("response not handed off")
		}
		deadline, ok := response.Request.Context().Deadline()
		if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("unbounded response lifetime")
		}
	})
	if response.Request.Context().Err() == nil {
		t.Fatal("cleanup did not cancel IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("cleanup left response open")
	}
	origin, _ := url.Parse(r.Origin)
	issuer, _ := url.Parse(r.ReferenceOrigin)
	calls := 0
	client := &http.Client{Transport: scimRotateTestTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("synthetic-private-transport")
	})}
	response, err := sendOAuthClientSecretRotation(t, t.Context(), client, origin, issuer, r, []byte(`{}`))
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") || calls != 1 {
		t.Fatal("uncertain IO leaked or retried")
	}
}

func TestOAuthClientSecretRotationRedactsInputs(t *testing.T) {
	r := oauthRotationRequest()
	r.CSRF = "synthetic-private-proof"
	r.IdempotencyKey = "synthetic-private-key"
	for _, value := range []any{r, &r} {
		for _, wire := range []string{fmt.Sprint(value), fmt.Sprintf("%#v", value), fmt.Sprintf("%+v", value)} {
			if strings.Contains(wire, "synthetic-private") {
				t.Fatal("format disclosed custody")
			}
		}
		if wire, err := json.Marshal(value); err == nil || len(wire) != 0 {
			t.Fatal("JSON exported custody")
		}
	}
	if wire, err := r.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("text exported custody")
	}
}

type oauthRotationForeignJar struct{}

func (oauthRotationForeignJar) Cookies(*url.URL) []*http.Cookie     { return nil }
func (oauthRotationForeignJar) SetCookies(*url.URL, []*http.Cookie) {}
