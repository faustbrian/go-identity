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
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const (
	cookieRefreshTestProof    = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
	cookieRefreshTestOriginal = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
)

func TestIdentitytestSessionCookieRefreshSendsOriginalCookieAndPreservesNativeResponses(t *testing.T) {
	for _, status := range []int{200, 403, 409, 429, 503, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			var redirects int
			successors := []string{
				"__Host-identity=synthetic-successor; Path=/; HttpOnly; Secure; SameSite=Lax",
				"__Host-identity_csrf=synthetic-successor-proof; Path=/; Secure; SameSite=Lax",
			}
			payload := `{"commitOutcome":"unknown","error":"synthetic-native-result"}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				wire, err := io.ReadAll(r.Body)
				var fields map[string]json.RawMessage
				var version uint64
				if err != nil || json.Unmarshal(wire, &fields) != nil || len(fields) != 1 || json.Unmarshal(fields["expectedVersion"], &version) != nil || version != 7 {
					t.Error("refresh changed the original version or added JSON fields")
				}
				if r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/session/refresh" || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != cookieRefreshTestProof || len(r.Header.Values("X-CSRF-Token")) != 1 || len(r.Header.Values("Origin")) != 1 {
					t.Error("refresh changed the native POST, origin or current synchronizer")
				}
				cookies := r.Cookies()
				if len(cookies) != 1 || cookies[0].Name != "__Host-identity" || cookies[0].Value != cookieRefreshTestOriginal || r.Header.Get("Idempotency-Key") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
					t.Error("refresh did not preserve exactly the original ordinary credential")
				}
				for _, cookie := range successors {
					w.Header().Add("Set-Cookie", cookie)
				}
				w.Header().Set("Location", "https://"+r.Host+"/other")
				w.Header().Set("X-CSRF-Token", "synthetic-response-proof")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, payload)
			}))
			t.Cleanup(server.Close)
			request := cookieRefreshServerRequest(t, server)
			result, err := IdentitytestCookies(t.Context(), IdentitytestCookiesRequest{Session: request.Session})
			if err != nil {
				t.Fatal("could not derive original isolated ordinary jar")
			}
			origin, _ := url.Parse(server.URL)
			current := *result.Jar.OriginalCookies()[0]
			current.Value = "synthetic-jar-current-not-original"
			result.Jar.SetCookies(origin, []*http.Cookie{&current})
			jar := &cookieRefreshTestJar{jar: result.Jar}
			request.Client.Jar = jar
			request.Client.Timeout = time.Second
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			originalTransport := request.Client.Transport
			response, err := IdentitytestSessionCookieRefresh(t, t.Context(), request)
			if err != nil || response == nil || response.StatusCode != status || !reflect.DeepEqual(response.Header.Values("Set-Cookie"), successors) || response.Header.Get("X-CSRF-Token") != "synthetic-response-proof" || response.Request.Context().Err() != nil {
				t.Fatal("refresh consumed or interpreted native status, proof or successor cookies")
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != payload || calls.Load() != 1 || redirects != 0 {
				t.Fatal("refresh consumed native body, retried or followed redirect")
			}
			if jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.Client.Jar != jar || request.Client.Transport != originalTransport || request.Client.Timeout != time.Second {
				t.Fatal("refresh consulted the jar or mutated caller configuration")
			}
			if cookies := result.Jar.Cookies(origin); len(cookies) != 1 || cookies[0].Value != current.Value || result.Jar.OriginalCookies()[0].Value != cookieRefreshTestOriginal {
				t.Fatal("two-cookie refresh response purged or updated the original single-cookie jar")
			}
		})
	}
}

func TestIdentitytestSessionCookieRefreshReturnsExactUnreadResponseAndUncertainIOWithoutRetry(t *testing.T) {
	origin, _ := url.Parse("https://127.0.0.1:8443")
	for _, uncertain := range []bool{false, true} {
		t.Run(fmt.Sprint(uncertain), func(t *testing.T) {
			var calls int
			body := &cookieRefreshTestBody{Reader: strings.NewReader(`{"commitOutcome":"unknown"}`)}
			original := &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{"Set-Cookie": {"synthetic-session=one", "synthetic-csrf=two"}}, Body: body}
			client := &http.Client{Transport: cookieRefreshTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.GetBody != nil || r.ContentLength != int64(len(`{"expectedVersion":7}`)) || r.Header.Get("Idempotency-Key") != "" {
					t.Error("refresh made the POST replayable or added request-key custody")
				}
				_ = r.Body.Close()
				if uncertain {
					return nil, errors.New("synthetic-private-transport")
				}
				original.Request = r
				return original, nil
			})}
			response, err := sendSessionCookieRefresh(t, t.Context(), client, origin, cookieRefreshTestProof, http.Cookie{Name: "__Host-identity", Value: cookieRefreshTestOriginal}, []byte(`{"expectedVersion":7}`))
			if calls != 1 {
				t.Fatal("refresh automatically retried after uncertain IO")
			}
			if uncertain {
				var unavailable identity.UnavailableError
				if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") {
					t.Fatal("uncertain refresh IO was accepted or disclosed")
				}
				return
			}
			if err != nil || response != original || body.reads != 0 || body.closes != 0 || len(response.Header.Values("Set-Cookie")) != 2 {
				t.Fatal("refresh transformed, read or closed the original response")
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestSessionCookieRefreshRejectsInvalidInputBeforeIO(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*SessionCookieRefreshRequest)
	}{
		{"no client", func(r *SessionCookieRefreshRequest) { r.Client = nil }},
		{"no transport", func(r *SessionCookieRefreshRequest) { r.Client.Transport = nil }},
		{"unverified TLS", func(r *SessionCookieRefreshRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no roots", func(r *SessionCookieRefreshRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil
		}},
		{"foreign origin", func(r *SessionCookieRefreshRequest) { r.Origin = "https://example.invalid:8443" }},
		{"different loopback port", func(r *SessionCookieRefreshRequest) { r.Origin = "https://127.0.0.1:8444" }},
		{"origin path", func(r *SessionCookieRefreshRequest) { r.Origin += "/" }},
		{"no fixture", func(r *SessionCookieRefreshRequest) { r.Session = SessionFixture{} }},
		{"no proof", func(r *SessionCookieRefreshRequest) { r.CSRF = "" }},
		{"invalid proof", func(r *SessionCookieRefreshRequest) { r.CSRF = "synthetic-private-invalid" }},
		{"zero version", func(r *SessionCookieRefreshRequest) { r.ExpectedVersion = 0 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := cookieRefreshTestRequest(t, "https://127.0.0.1:8443", false)
			test.change(&request)
			response, err := IdentitytestSessionCookieRefresh(t, t.Context(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "synthetic-private") {
				t.Fatal("invalid refresh input reached IO or disclosed custody")
			}
		})
	}
	expired := cookieRefreshTestRequest(t, "https://127.0.0.1:8443", true)
	var cleaned SessionCookieRefreshRequest
	t.Run("fixture lifetime", func(t *testing.T) {
		cleaned = cookieRefreshTestRequest(t, "https://127.0.0.1:8443", false)
	})
	for _, request := range []SessionCookieRefreshRequest{expired, cleaned} {
		response, err := IdentitytestSessionCookieRefresh(t, t.Context(), request)
		var conflict identity.ConflictError
		if response != nil || !errors.As(err, &conflict) {
			t.Fatal("refresh reused expired or cleaned original cookie custody")
		}
	}
}

func TestIdentitytestSessionCookieRefreshRequiresTestAndContextOwnership(t *testing.T) {
	request := cookieRefreshTestRequest(t, "https://127.0.0.1:8443", false)
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := IdentitytestSessionCookieRefresh(owner, t.Context(), request)
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("refresh accepted absent test ownership")
		}
	}
	response, err := IdentitytestSessionCookieRefresh(t, nil, request)
	var invalid identity.InvalidInputError
	if response != nil || !errors.As(err, &invalid) {
		t.Fatal("refresh accepted absent context ownership")
	}
	for _, deadline := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		want := context.Canceled
		if deadline {
			cancel()
			ctx, cancel = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			want = context.DeadlineExceeded
		}
		cancel()
		response, err := IdentitytestSessionCookieRefresh(t, ctx, request)
		if response != nil || !errors.Is(err, want) {
			t.Fatal("refresh lost original context failure")
		}
	}
}

func TestIdentitytestSessionCookieRefreshResponseCleanupAndDeadline(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("test lifetime", func(t *testing.T) {
		var err error
		response, err = IdentitytestSessionCookieRefresh(t, context.Background(), cookieRefreshServerRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("refresh response lifetime ended before caller access")
		}
		deadline, ok := response.Request.Context().Deadline()
		if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > maximumPasswordLoginTime {
			t.Fatal("refresh lost the shared IO bound")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel refresh response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close refresh response")
	}
	for _, clientDeadline := range []bool{false, true} {
		t.Run("earlier deadline "+fmt.Sprint(clientDeadline), func(t *testing.T) {
			request := cookieRefreshServerRequest(t, server)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if clientDeadline {
				request.Client.Timeout = time.Second
				ctx = t.Context()
			}
			start := time.Now()
			response, err := IdentitytestSessionCookieRefresh(t, ctx, request)
			if err != nil {
				t.Fatal("bounded refresh did not return headers")
			}
			defer response.Body.Close()
			got, ok := response.Request.Context().Deadline()
			if !ok {
				t.Fatal("refresh response lacks a deadline")
			}
			if !clientDeadline {
				want, _ := ctx.Deadline()
				if !got.Equal(want) {
					t.Fatal("refresh extended caller context deadline")
				}
			} else if !got.After(start) || got.After(time.Now().Add(time.Second)) {
				t.Fatal("refresh extended caller client deadline")
			}
		})
	}
}

func TestIdentitytestSessionCookieRefreshRequestRedactsCustody(t *testing.T) {
	request := cookieRefreshTestRequest(t, "https://127.0.0.1:8443", false)
	request.Origin, request.CSRF = "synthetic-private-origin", "synthetic-private-proof"
	for _, value := range []any{request, &request} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			formatted := fmt.Sprintf(format, value)
			if strings.Contains(formatted, "synthetic-private") || strings.Contains(formatted, cookieRefreshTestOriginal) {
				t.Fatal("refresh formatting disclosed borrowed custody")
			}
		}
		if data, err := json.Marshal(value); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("refresh JSON export disclosed borrowed custody")
		}
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
		t.Fatal("refresh text export disclosed borrowed custody")
	}
}

func cookieRefreshTestRequest(t testing.TB, origin string, expired bool) SessionCookieRefreshRequest {
	t.Helper()
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal("could not create ordinary fixture policy")
	}
	cookie, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("could not obtain ordinary fixture attributes")
	}
	cookie.Value, cookie.MaxAge, cookie.Expires = cookieRefreshTestOriginal, 0, time.Time{}
	if expired {
		cookie.MaxAge, cookie.Expires = 60, time.Now().Add(-time.Minute)
	}
	u, err := url.Parse(origin)
	if err != nil {
		t.Fatal("could not parse synthetic fixture origin")
	}
	// This synthetic response tests transport custody only. Genuine signin and
	// native rotation are exercised by the Reference integration consumer.
	fixture, err := NewSessionFixture(t, &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Set-Cookie": {cookie.String()}}, Request: &http.Request{URL: u}, TLS: &tls.ConnectionState{HandshakeComplete: true}}, policy)
	if err != nil {
		t.Fatal("could not adopt synthetic ordinary fixture")
	}
	return SessionCookieRefreshRequest{Client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}, Origin: origin, Session: fixture, CSRF: cookieRefreshTestProof, ExpectedVersion: 7}
}

func cookieRefreshServerRequest(t testing.TB, server *httptest.Server) SessionCookieRefreshRequest {
	t.Helper()
	request := cookieRefreshTestRequest(t, server.URL, false)
	client := *server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	request.Client = &client
	return request
}

type cookieRefreshTestTransport func(*http.Request) (*http.Response, error)

func (f cookieRefreshTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type cookieRefreshTestBody struct {
	io.Reader
	reads, closes int
}

func (b *cookieRefreshTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *cookieRefreshTestBody) Close() error               { b.closes++; return nil }

type cookieRefreshTestJar struct {
	jar           http.CookieJar
	reads, writes atomic.Int32
}

func (j *cookieRefreshTestJar) Cookies(u *url.URL) []*http.Cookie {
	j.reads.Add(1)
	return j.jar.Cookies(u)
}

func (j *cookieRefreshTestJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.writes.Add(1)
	j.jar.SetCookies(u, cookies)
}
