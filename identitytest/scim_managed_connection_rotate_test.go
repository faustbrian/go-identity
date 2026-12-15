package identitytest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestIdentitytestSCIMManagedConnectionRotateSendsKeylessIntentAndReturnsUnread(t *testing.T) {
	request := scimRotateTestRequest()
	request.ExpectedVersion = ^uint64(0) - 1
	origin, _ := url.Parse(request.Origin)
	request.Client.Jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-session", Value: "synthetic-original", Path: "/", Secure: true, HttpOnly: true}})
	body := &scimRotateTestBody{Reader: strings.NewReader(`{"bearer":"synthetic-only"}`)}
	var calls int
	client := &http.Client{Jar: request.Client.Jar, Transport: scimRotateTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		wire, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || r.URL.String() != request.Origin+"/v1/scim/connection-rotate" || r.GetBody != nil || r.ContentLength != int64(len(wire)) {
			t.Error("rotation changed native route or made issuance replayable")
		}
		var got map[string]json.RawMessage
		if json.Unmarshal(wire, &got) != nil || len(got) != 2 || string(got["connectionID"]) != `"`+request.ConnectionID+`"` || string(got["expectedVersion"]) != "18446744073709551614" {
			t.Error("rotation changed the closed connection/version intent")
		}
		cookie, err := r.Cookie("__Host-session")
		if err != nil || cookie.Value != "synthetic-original" || len(r.Cookies()) != 1 || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" || r.Header.Get("Origin") != request.Origin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != request.CSRF || len(r.Header.Values("X-CSRF-Token")) != 1 || len(r.Header.Values("Idempotency-Key")) != 0 {
			t.Error("rotation replaced browser custody or added key/alternate authority")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"X-Csrf-Token": {"synthetic-not-adopted"}}, Body: body, Request: r}, nil
	})}
	wire, err := scimManagedConnectionRotateBody(request)
	if err != nil {
		t.Fatal("valid rotation rejected", err)
	}
	response, err := sendSCIMManagedConnectionRotate(t, t.Context(), client, origin, request, wire)
	if err != nil || response == nil || response.Body != body || response.StatusCode != 200 || body.reads != 0 || body.closes != 0 || calls != 1 || request.CSRF != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
		t.Fatal("rotation consumed the reveal-once response, adopted proof or repeated issuance")
	}
	_ = response.Body.Close()
}

func TestIdentitytestSCIMManagedConnectionRotatePreservesNativeResponsesAndBrowser(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 409, 429, 503, 302, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				cookie, err := r.Cookie("__Host-session")
				if err != nil || cookie.Value != "synthetic-original" || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("X-CSRF-Token") != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" || len(r.Header.Values("Idempotency-Key")) != 0 || r.ProtoMajor != 1 {
					t.Error("rotation changed the original verified browser request")
				}
				w.Header().Set("Location", "https://"+r.Host+"/never")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-CSRF-Token", "synthetic-not-adopted")
				http.SetCookie(w, &http.Cookie{Name: "native-result", Value: "synthetic-only", Path: "/", Secure: true})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"native":"synthetic-only"}`)
			}))
			t.Cleanup(server.Close)
			request := scimRotateServerRequest(t, server)
			var redirects int
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			originalTransport, originalJar := request.Client.Transport, request.Client.Jar
			response, err := IdentitytestSCIMManagedConnectionRotate(t, t.Context(), request)
			if err != nil || response == nil || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || response.Header.Get("X-CSRF-Token") != "synthetic-not-adopted" || response.Request.GetBody != nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("rotation changed native response or verified TLS custody", err)
			}
			wire, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || string(wire) != `{"native":"synthetic-only"}` {
				t.Fatal("rotation translated native response")
			}
			origin, _ := url.Parse(request.Origin)
			var resultCookie bool
			for _, cookie := range originalJar.Cookies(origin) {
				resultCookie = resultCookie || cookie.Name == "native-result"
			}
			if calls.Load() != 1 || redirects != 0 || request.Client.Transport != originalTransport || request.Client.Jar != originalJar || request.Client.Timeout != 0 || !resultCookie {
				t.Fatal("rotation retried, followed redirect or replaced borrowed browser ownership")
			}
		})
	}
}

func TestIdentitytestSCIMManagedConnectionRotateRejectsInvalidInputsBeforeIO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*SCIMManagedConnectionRotateRequest)
	}{
		{"missing client", func(r *SCIMManagedConnectionRotateRequest) { r.Client = nil }},
		{"missing jar", func(r *SCIMManagedConnectionRotateRequest) { r.Client.Jar = nil }},
		{"typed nil jar", func(r *SCIMManagedConnectionRotateRequest) { var jar *cookiejar.Jar; r.Client.Jar = jar }},
		{"missing transport", func(r *SCIMManagedConnectionRotateRequest) { r.Client.Transport = nil }},
		{"unverified TLS", func(r *SCIMManagedConnectionRotateRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *SCIMManagedConnectionRotateRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"foreign origin", func(r *SCIMManagedConnectionRotateRequest) { r.Origin = "https://foreign.invalid:8443" }},
		{"origin path", func(r *SCIMManagedConnectionRotateRequest) { r.Origin += "/" }},
		{"missing CSRF", func(r *SCIMManagedConnectionRotateRequest) { r.CSRF = "" }},
		{"invalid CSRF", func(r *SCIMManagedConnectionRotateRequest) { r.CSRF = "synthetic-invalid" }},
		{"missing connection", func(r *SCIMManagedConnectionRotateRequest) { r.ConnectionID = "" }},
		{"zero connection", func(r *SCIMManagedConnectionRotateRequest) { r.ConnectionID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"noncanonical connection", func(r *SCIMManagedConnectionRotateRequest) { r.ConnectionID = "AAAAAAAAAAAAAAAAAAAAAR" }},
		{"zero version", func(r *SCIMManagedConnectionRotateRequest) { r.ExpectedVersion = 0 }},
		{"exhausted version", func(r *SCIMManagedConnectionRotateRequest) { r.ExpectedVersion = ^uint64(0) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := scimRotateServerRequest(t, server)
			test.change(&request)
			response, err := IdentitytestSCIMManagedConnectionRotate(t, t.Context(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || calls.Load() != 0 {
				t.Fatal("invalid rotation was not rejected before HTTP")
			}
		})
	}
}

func TestIdentitytestSCIMManagedConnectionRotateLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := IdentitytestSCIMManagedConnectionRotate(owner, context.Background(), SCIMManagedConnectionRotateRequest{}); response != nil || err == nil {
			t.Fatal("rotation accepted absent owner")
		}
	}
	if response, err := IdentitytestSCIMManagedConnectionRotate(t, nil, SCIMManagedConnectionRotateRequest{}); response != nil || err == nil {
		t.Fatal("rotation accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestSCIMManagedConnectionRotate(t, ctx, SCIMManagedConnectionRotateRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("rotation lost original cancellation")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	request := scimRotateServerRequest(t, server)
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = IdentitytestSCIMManagedConnectionRotate(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("rotation ended response lifetime before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("rotation did not bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("rotation cleanup did not cancel response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("rotation cleanup did not close the response body")
	}
	ctx, cancel = context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	response, err := IdentitytestSCIMManagedConnectionRotate(t, ctx, request)
	if err != nil || response == nil {
		t.Fatal("rotation did not return native headers", err)
	}
	_ = response.Body.Close()
	want, _ := ctx.Deadline()
	got, bounded := response.Request.Context().Deadline()
	if !bounded || !got.Equal(want) {
		t.Fatal("rotation extended the earlier context deadline")
	}
	request.Client.Timeout = 30 * time.Millisecond
	response, err = IdentitytestSCIMManagedConnectionRotate(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("rotation did not return native headers", err)
	}
	defer response.Body.Close()
	if _, err := io.ReadAll(response.Body); err == nil {
		t.Fatal("rotation exceeded earlier client timeout")
	}
}

func TestIdentitytestSCIMManagedConnectionRotateSanitizesUncertainIOWithoutRetry(t *testing.T) {
	request := scimRotateTestRequest()
	origin, _ := url.Parse(request.Origin)
	wire, err := scimManagedConnectionRotateBody(request)
	if err != nil {
		t.Fatal("valid rotation rejected", err)
	}
	var calls int
	client := &http.Client{Transport: scimRotateTestTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("synthetic-private-transport")
	})}
	response, err := sendSCIMManagedConnectionRotate(t, t.Context(), client, origin, request, wire)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") || calls != 1 {
		t.Fatal("rotation accepted, replayed or disclosed uncertain IO")
	}
}

func TestSCIMManagedConnectionRotateRequestRedactsCustody(t *testing.T) {
	request := SCIMManagedConnectionRotateRequest{Origin: "synthetic-private-origin", CSRF: "synthetic-private-proof", ConnectionID: "synthetic-private-connection"}
	for _, value := range []any{request, &request} {
		for _, wire := range []string{fmt.Sprint(value), fmt.Sprintf("%#v", value), fmt.Sprintf("%+v", value)} {
			if strings.Contains(wire, "synthetic-private") {
				t.Fatal("rotation formatting disclosed borrowed custody")
			}
		}
		if wire, err := json.Marshal(value); err == nil || len(wire) != 0 {
			t.Fatal("rotation implicitly serialized JSON custody")
		}
	}
	if wire, err := request.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("rotation implicitly serialized text custody")
	}
}

func scimRotateTestRequest() SCIMManagedConnectionRotateRequest {
	jar, _ := cookiejar.New(nil)
	return SCIMManagedConnectionRotateRequest{Client: &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}, Origin: "https://127.0.0.1:8443", CSRF: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", ConnectionID: "AAAAAAAAAAAAAAAAAAAAAQ", ExpectedVersion: 7}
}

func scimRotateServerRequest(t testing.TB, server *httptest.Server) SCIMManagedConnectionRotateRequest {
	t.Helper()
	request := scimRotateTestRequest()
	client := *server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	client.Jar = request.Client.Jar
	request.Client, request.Origin = &client, server.URL
	origin, _ := url.Parse(request.Origin)
	client.Jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-session", Value: "synthetic-original", Path: "/", Secure: true, HttpOnly: true}})
	return request
}

type scimRotateTestTransport func(*http.Request) (*http.Response, error)

func (f scimRotateTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type scimRotateTestBody struct {
	io.Reader
	reads, closes int
}

func (b *scimRotateTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *scimRotateTestBody) Close() error               { b.closes++; return nil }
