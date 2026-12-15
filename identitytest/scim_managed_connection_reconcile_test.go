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

func TestIdentitytestSCIMManagedConnectionReconcileSendsOriginalDryRun(t *testing.T) {
	for _, cursor := range []string{"", "opaque original/+?=&\"☃", strings.Repeat("x", 512)} {
		t.Run(strconv.Itoa(len(cursor)), func(t *testing.T) {
			request := scimReconcileTestRequest()
			request.ExpectedVersion = ^uint64(0)
			request.Limit, request.Cursor = 500, cursor
			request.RequestKey = "a!#$%&'*+-.^_`|~Z9"
			origin, _ := url.Parse(request.Origin)
			request.Client.Jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-session", Value: "synthetic-original", Path: "/", Secure: true, HttpOnly: true}})
			originalJar := request.Client.Jar
			body := &scimReconcileTestBody{Reader: strings.NewReader(`{"result":"synthetic-only"}`)}
			var calls int
			client := &http.Client{Jar: originalJar, Transport: scimReconcileTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				wire, err := io.ReadAll(r.Body)
				if err != nil || r.Method != http.MethodPost || r.URL.String() != request.Origin+"/v1/scim/connection-reconcile" || r.GetBody != nil || r.ContentLength != int64(len(wire)) {
					t.Error("dry-run changed native route or made original intent replayable")
				}
				var got map[string]json.RawMessage
				if json.Unmarshal(wire, &got) != nil || string(got["connectionID"]) != `"`+request.ConnectionID+`"` || string(got["expectedVersion"]) != "18446744073709551615" || string(got["mode"]) != `"dry-run"` || string(got["limit"]) != "500" {
					t.Error("dry-run changed connection, exact version, mode or limit")
				}
				if cursor == "" {
					if len(got) != 4 {
						t.Error("initial dry-run sent fields outside its closed shape")
					}
				} else {
					var decoded string
					if len(got) != 5 || json.Unmarshal(got["cursor"], &decoded) != nil || decoded != cursor {
						t.Error("dry-run changed opaque continuation")
					}
				}
				cookie, err := r.Cookie("__Host-session")
				if err != nil || cookie.Value != "synthetic-original" || len(r.Cookies()) != 1 || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" || r.Header.Get("Origin") != request.Origin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != request.CSRF || r.Header.Get("Idempotency-Key") != request.RequestKey || len(r.Header.Values("X-CSRF-Token")) != 1 || len(r.Header.Values("Idempotency-Key")) != 1 {
					t.Error("dry-run replaced original browser custody or added alternate authority")
				}
				return &http.Response{StatusCode: 503, Header: http.Header{"X-Csrf-Token": {"synthetic-native-proof"}}, Body: body, Request: r}, nil
			})}
			wire, err := scimManagedConnectionReconcileBody(request)
			if err != nil {
				t.Fatal("valid native dry-run rejected", err)
			}
			response, err := sendSCIMManagedConnectionReconcile(t, t.Context(), client, origin, request, wire)
			if err != nil || response == nil || response.StatusCode != 503 || response.Header.Get("X-CSRF-Token") != "synthetic-native-proof" || body.reads != 0 || body.closes != 0 || calls != 1 || client.Jar != originalJar {
				t.Fatal("dry-run consumed or interpreted the native response or retried")
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestSCIMManagedConnectionReconcilePreservesBrowserAndNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 409, 429, 503, 302, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				cookie, err := r.Cookie("__Host-session")
				if err != nil || cookie.Value != "synthetic-original" || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("X-CSRF-Token") != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" || r.ProtoMajor != 1 {
					t.Error("dry-run did not retain original verified browser request")
				}
				w.Header().Set("Location", "https://"+r.Host+"/never")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-CSRF-Token", "synthetic-not-adopted-proof")
				http.SetCookie(w, &http.Cookie{Name: "native-result", Value: "synthetic-only", Path: "/", Secure: true})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"native":"synthetic dry-run result"}`)
			}))
			t.Cleanup(server.Close)
			request := scimReconcileServerRequest(t, server)
			request.RequestKey = "a!#$%&'*+-.^_`|~Z9"
			if status == http.StatusOK {
				request.RequestKey = strings.Repeat("x", 256)
			}
			var redirects int
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			originalTransport, originalJar := request.Client.Transport, request.Client.Jar
			for range 2 {
				response, err := IdentitytestSCIMManagedConnectionReconcile(t, t.Context(), request)
				if err != nil || response == nil || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || response.Header.Get("X-CSRF-Token") != "synthetic-not-adopted-proof" || response.Request.GetBody != nil || response.Request.Header.Get("Idempotency-Key") != request.RequestKey || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					t.Fatal("dry-run changed native response or TLS custody", err)
				}
				wire, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if readErr != nil || string(wire) != `{"native":"synthetic dry-run result"}` {
					t.Fatal("dry-run translated native result")
				}
			}
			origin, _ := url.Parse(request.Origin)
			var resultCookie bool
			for _, cookie := range originalJar.Cookies(origin) {
				resultCookie = resultCookie || cookie.Name == "native-result"
			}
			if calls.Load() != 2 || redirects != 0 || request.Client.Transport != originalTransport || request.Client.Jar != originalJar || request.Client.Timeout != 0 || !resultCookie {
				t.Fatal("dry-run retried, followed redirect or replaced borrowed browser ownership")
			}
		})
	}
}

func TestIdentitytestSCIMManagedConnectionReconcileRejectsInvalidInputsBeforeIO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*SCIMManagedConnectionReconcileRequest)
	}{
		{"missing client", func(r *SCIMManagedConnectionReconcileRequest) { r.Client = nil }},
		{"missing jar", func(r *SCIMManagedConnectionReconcileRequest) { r.Client.Jar = nil }},
		{"typed nil jar", func(r *SCIMManagedConnectionReconcileRequest) { var jar *cookiejar.Jar; r.Client.Jar = jar }},
		{"missing transport", func(r *SCIMManagedConnectionReconcileRequest) { r.Client.Transport = nil }},
		{"unverified TLS", func(r *SCIMManagedConnectionReconcileRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *SCIMManagedConnectionReconcileRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"foreign origin", func(r *SCIMManagedConnectionReconcileRequest) { r.Origin = "https://foreign.invalid:8443" }},
		{"origin path", func(r *SCIMManagedConnectionReconcileRequest) { r.Origin += "/" }},
		{"missing CSRF", func(r *SCIMManagedConnectionReconcileRequest) { r.CSRF = "" }},
		{"invalid CSRF", func(r *SCIMManagedConnectionReconcileRequest) { r.CSRF = "synthetic-invalid" }},
		{"missing key", func(r *SCIMManagedConnectionReconcileRequest) { r.RequestKey = "" }},
		{"long key", func(r *SCIMManagedConnectionReconcileRequest) { r.RequestKey = strings.Repeat("x", 257) }},
		{"key separator", func(r *SCIMManagedConnectionReconcileRequest) { r.RequestKey = "original/key" }},
		{"missing connection", func(r *SCIMManagedConnectionReconcileRequest) { r.ConnectionID = "" }},
		{"zero connection", func(r *SCIMManagedConnectionReconcileRequest) { r.ConnectionID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"noncanonical connection", func(r *SCIMManagedConnectionReconcileRequest) { r.ConnectionID = "AAAAAAAAAAAAAAAAAAAAAR" }},
		{"zero version", func(r *SCIMManagedConnectionReconcileRequest) { r.ExpectedVersion = 0 }},
		{"zero limit", func(r *SCIMManagedConnectionReconcileRequest) { r.Limit = 0 }},
		{"excess limit", func(r *SCIMManagedConnectionReconcileRequest) { r.Limit = 501 }},
		{"long cursor", func(r *SCIMManagedConnectionReconcileRequest) { r.Cursor = strings.Repeat("x", 513) }},
		{"invalid UTF8 cursor", func(r *SCIMManagedConnectionReconcileRequest) { r.Cursor = string([]byte{0xff}) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := scimReconcileServerRequest(t, server)
			test.change(&request)
			response, err := IdentitytestSCIMManagedConnectionReconcile(t, t.Context(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || calls.Load() != 0 {
				t.Fatal("invalid dry-run input was not rejected before HTTP")
			}
		})
	}
}

func TestIdentitytestSCIMManagedConnectionReconcileLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := IdentitytestSCIMManagedConnectionReconcile(owner, context.Background(), SCIMManagedConnectionReconcileRequest{}); response != nil || err == nil {
			t.Fatal("dry-run accepted absent owner")
		}
	}
	if response, err := IdentitytestSCIMManagedConnectionReconcile(t, nil, SCIMManagedConnectionReconcileRequest{}); response != nil || err == nil {
		t.Fatal("dry-run accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestSCIMManagedConnectionReconcile(t, ctx, SCIMManagedConnectionReconcileRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("dry-run lost original cancellation")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	request := scimReconcileServerRequest(t, server)
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = IdentitytestSCIMManagedConnectionReconcile(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("dry-run ended response lifetime before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("dry-run did not bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("dry-run cleanup failed to cancel response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("dry-run cleanup failed to close response body")
	}
	ctx, cancel = context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	response, err := IdentitytestSCIMManagedConnectionReconcile(t, ctx, request)
	if err != nil || response == nil {
		t.Fatal("dry-run did not return native headers", err)
	}
	_ = response.Body.Close()
	want, _ := ctx.Deadline()
	got, bounded := response.Request.Context().Deadline()
	if !bounded || !got.Equal(want) {
		t.Fatal("dry-run extended earlier context deadline")
	}
	request.Client.Timeout = 30 * time.Millisecond
	response, err = IdentitytestSCIMManagedConnectionReconcile(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("dry-run did not return native headers", err)
	}
	defer response.Body.Close()
	if _, err := io.ReadAll(response.Body); err == nil {
		t.Fatal("dry-run exceeded earlier client timeout")
	}
}

func TestIdentitytestSCIMManagedConnectionReconcileSanitizesUncertainIOWithoutRetry(t *testing.T) {
	request := scimReconcileTestRequest()
	origin, _ := url.Parse(request.Origin)
	wire, err := scimManagedConnectionReconcileBody(request)
	if err != nil {
		t.Fatal("valid dry-run rejected", err)
	}
	var calls int
	client := &http.Client{Transport: scimReconcileTestTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("synthetic-private-transport")
	})}
	response, err := sendSCIMManagedConnectionReconcile(t, t.Context(), client, origin, request, wire)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") || calls != 1 {
		t.Fatal("dry-run accepted, replayed or disclosed uncertain IO")
	}
}

func TestSCIMManagedConnectionReconcileRequestRedactsCustody(t *testing.T) {
	request := SCIMManagedConnectionReconcileRequest{Origin: "synthetic-private-origin", CSRF: "synthetic-private-proof", RequestKey: "synthetic-private-key", ConnectionID: "synthetic-private-connection", Cursor: "synthetic-private-cursor"}
	for _, value := range []any{request, &request} {
		for _, wire := range []string{fmt.Sprint(value), fmt.Sprintf("%#v", value), fmt.Sprintf("%+v", value)} {
			if strings.Contains(wire, "synthetic-private") {
				t.Fatal("dry-run formatting disclosed borrowed custody")
			}
		}
		if wire, err := json.Marshal(value); err == nil || len(wire) != 0 {
			t.Fatal("dry-run implicitly serialized JSON custody")
		}
	}
	if wire, err := request.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("dry-run implicitly serialized text custody")
	}
}

func scimReconcileTestRequest() SCIMManagedConnectionReconcileRequest {
	jar, _ := cookiejar.New(nil)
	return SCIMManagedConnectionReconcileRequest{Client: &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}, Origin: "https://127.0.0.1:8443", CSRF: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", RequestKey: "original-scim-dry-run", ConnectionID: "AAAAAAAAAAAAAAAAAAAAAQ", ExpectedVersion: 7, Limit: 1}
}

func scimReconcileServerRequest(t testing.TB, server *httptest.Server) SCIMManagedConnectionReconcileRequest {
	t.Helper()
	request := scimReconcileTestRequest()
	client := *server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	client.Jar = request.Client.Jar
	request.Client, request.Origin = &client, server.URL
	origin, _ := url.Parse(request.Origin)
	client.Jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-session", Value: "synthetic-original", Path: "/", Secure: true, HttpOnly: true}})
	return request
}

type scimReconcileTestTransport func(*http.Request) (*http.Response, error)

func (f scimReconcileTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type scimReconcileTestBody struct {
	io.Reader
	reads, closes int
}

func (b *scimReconcileTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *scimReconcileTestBody) Close() error               { b.closes++; return nil }
