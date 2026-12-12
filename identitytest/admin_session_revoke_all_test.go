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
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const (
	adminRevokeAllTestProof  = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
	adminRevokeAllTestCookie = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"
)

func TestIdentitytestAdminSessionRevokeAllSendsExactIntentAndPreservesNativeResults(t *testing.T) {
	for _, test := range []struct {
		status int
		body   string
	}{
		{200, `{"revokedCount":0,"subjectVersion":23}`},
		{200, `{"revokedCount":2,"subjectVersion":24}`},
		{400, `{"error":"invalid_request"}`},
		{401, `{"error":"unauthorized"}`},
		{403, `{"error":"forbidden"}`},
		{409, `{"error":"conflict"}`},
		{429, `{"error":"rate_limited"}`},
		{503, `{"commitOutcome":"unknown","revokedCount":2,"subjectVersion":25}`},
		{302, `{"error":"synthetic-redirect"}`},
		{303, `{"error":"synthetic-redirect"}`},
		{307, `{"error":"synthetic-redirect"}`},
		{308, `{"error":"synthetic-redirect"}`},
	} {
		t.Run(fmt.Sprint(test.status, "-", test.body), func(t *testing.T) {
			const target identity.SubjectID = `target+with&query=?"`
			var calls atomic.Int32
			var redirects int
			successors := []string{
				"__Host-identity=synthetic-unselected-successor; Path=/; HttpOnly; Secure; SameSite=Lax",
				"__Host-identity_csrf=synthetic-unselected-proof; Path=/; Secure; SameSite=Lax",
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, err := io.ReadAll(r.Body)
				var fields map[string]json.RawMessage
				var gotTarget identity.SubjectID
				if err != nil || json.Unmarshal(body, &fields) != nil || len(fields) != 1 || json.Unmarshal(fields["userID"], &gotTarget) != nil || gotTarget != target {
					t.Error("revocation changed target intent or added JSON fields")
				}
				if r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/admin/session-revoke-all" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength != int64(len(body)) {
					t.Error("revocation changed the bounded query-free native POST")
				}
				if r.Header.Get("Origin") != "https://"+r.Host || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != adminRevokeAllTestProof || len(r.Header.Values("X-CSRF-Token")) != 1 {
					t.Error("revocation changed original origin or synchronizer")
				}
				cookies := r.Cookies()
				if len(cookies) != 1 || cookies[0].Name != "__Host-identity" || cookies[0].Value != adminRevokeAllTestCookie || r.Header.Get("Idempotency-Key") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
					t.Error("revocation changed original ordinary custody or widened credentials")
				}
				for _, cookie := range successors {
					w.Header().Add("Set-Cookie", cookie)
				}
				w.Header().Set("Location", "https://"+r.Host+"/other")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-CSRF-Token", "synthetic-response-proof")
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, test.body)
			}))
			t.Cleanup(server.Close)
			request := adminRevokeAllServerRequest(t, server)
			request.TargetSubjectID = target
			origin, _ := url.Parse(server.URL)
			standard, _ := cookiejar.New(nil)
			standard.SetCookies(origin, []*http.Cookie{
				{Name: "__Host-identity", Value: "synthetic-newer-jar-custody", Path: "/", Secure: true},
				{Name: "__Host-identity_impersonation", Value: "synthetic-child-custody", Path: "/", Secure: true},
			})
			jar := &adminRevokeAllTestJar{jar: standard}
			request.Client.Jar = jar
			request.Client.Timeout = time.Second
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			transport := request.Client.Transport
			response, err := IdentitytestAdminSessionRevokeAll(t, t.Context(), request)
			if err != nil || response == nil || response.StatusCode != test.status || !reflect.DeepEqual(response.Header.Values("Set-Cookie"), successors) || response.Header.Get("X-CSRF-Token") != "synthetic-response-proof" || response.Header.Get("Retry-After") != "7" || response.Request.Context().Err() != nil {
				t.Fatal("revocation interpreted or consumed native result headers")
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != test.body || calls.Load() != 1 || redirects != 0 {
				t.Fatal("revocation consumed the native result, retried or followed a redirect")
			}
			if jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.Client.Jar != jar || request.Client.Transport != transport || request.Client.Timeout != time.Second {
				t.Fatal("revocation consulted the caller jar or changed its client")
			}
			if cookies := standard.Cookies(origin); len(cookies) != 2 || cookies[0].Value != "synthetic-newer-jar-custody" {
				t.Fatal("native response changed caller-owned browser custody")
			}
		})
	}
}

func TestIdentitytestAdminSessionRevokeAllReturnsExactUnreadResponseAndUncertainIOWithoutRetry(t *testing.T) {
	origin, _ := url.Parse("https://127.0.0.1:8443")
	for _, uncertain := range []bool{false, true} {
		t.Run(fmt.Sprint(uncertain), func(t *testing.T) {
			var calls int
			body := &adminRevokeAllTestBody{Reader: strings.NewReader(`{"commitOutcome":"unknown"}`)}
			original := &http.Response{StatusCode: 503, Header: http.Header{"Set-Cookie": {"synthetic-private-response"}}, Body: body}
			client := &http.Client{Transport: adminRevokeAllTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.GetBody != nil || r.ContentLength != int64(len(`{"userID":"target"}`)) || r.Header.Get("Idempotency-Key") != "" {
					t.Error("revocation became replayable or gained a key")
				}
				_ = r.Body.Close()
				if uncertain {
					return nil, errors.New("synthetic-private-transport-detail")
				}
				original.Request = r
				return original, nil
			})}
			response, err := sendAdminSessionRevokeAll(t, t.Context(), client, origin, adminRevokeAllTestProof, http.Cookie{Name: "__Host-identity", Value: adminRevokeAllTestCookie}, []byte(`{"userID":"target"}`))
			if calls != 1 {
				t.Fatal("revocation retried an uncertain native repeat")
			}
			if uncertain {
				var unavailable identity.UnavailableError
				if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), origin.String()) {
					t.Fatal("uncertain revocation IO became success or disclosed private details")
				}
				return
			}
			if err != nil || response != original || body.reads != 0 || body.closes != 0 || response.Header.Get("Set-Cookie") != "synthetic-private-response" {
				t.Fatal("revocation transformed, consumed or closed the original native response")
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestAdminSessionRevokeAllRejectsInvalidInputsBeforeIO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(500)
	}))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*AdminSessionRevokeAllRequest)
	}{
		{"no client", func(r *AdminSessionRevokeAllRequest) { r.Client = nil }},
		{"no transport", func(r *AdminSessionRevokeAllRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *AdminSessionRevokeAllRequest) { r.Client.Transport = adminRevokeAllTestTransport(nil) }},
		{"unverified TLS", func(r *AdminSessionRevokeAllRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"no roots", func(r *AdminSessionRevokeAllRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil
		}},
		{"alternate TLS identity", func(r *AdminSessionRevokeAllRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.invalid"
		}},
		{"proxy", func(r *AdminSessionRevokeAllRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *AdminSessionRevokeAllRequest) { r.Origin = "https://example.invalid:8443" }},
		{"different loopback port", func(r *AdminSessionRevokeAllRequest) { r.Origin = "https://127.0.0.1:8444" }},
		{"origin path", func(r *AdminSessionRevokeAllRequest) { r.Origin += "/" }},
		{"origin query", func(r *AdminSessionRevokeAllRequest) { r.Origin += "?x=1" }},
		{"absent fixture", func(r *AdminSessionRevokeAllRequest) { r.Session = nil }},
		{"empty fixture", func(r *AdminSessionRevokeAllRequest) { r.Session = &SessionFixture{} }},
		{"missing target", func(r *AdminSessionRevokeAllRequest) { r.TargetSubjectID = "" }},
		{"long target", func(r *AdminSessionRevokeAllRequest) {
			r.TargetSubjectID = identity.SubjectID(strings.Repeat("a", 129))
		}},
		{"target space", func(r *AdminSessionRevokeAllRequest) { r.TargetSubjectID = "target user" }},
		{"target control", func(r *AdminSessionRevokeAllRequest) { r.TargetSubjectID = "target\n" }},
		{"target unicode", func(r *AdminSessionRevokeAllRequest) { r.TargetSubjectID = "tärget" }},
		{"missing proof", func(r *AdminSessionRevokeAllRequest) { r.CSRF = "" }},
		{"invalid proof", func(r *AdminSessionRevokeAllRequest) { r.CSRF = "synthetic-private-invalid-proof" }},
		{"impersonation child", func(r *AdminSessionRevokeAllRequest) {
			r.Session = adminRevokeAllTestFixture(t, server.URL, "__Host-identity_impersonation", false)
		}},
		{"impersonation proof cookie", func(r *AdminSessionRevokeAllRequest) {
			r.Session = adminRevokeAllTestFixture(t, server.URL, "__Host-identity_impersonation_csrf", false)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := adminRevokeAllServerRequest(t, server)
			test.change(&request)
			response, err := IdentitytestAdminSessionRevokeAll(t, t.Context(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || strings.Contains(err.Error(), "synthetic-private") || calls.Load() != 0 {
				t.Fatal("invalid revocation input reached IO or disclosed custody")
			}
		})
	}
	expired := adminRevokeAllServerRequest(t, server)
	expired.Session = adminRevokeAllTestFixture(t, server.URL, "__Host-identity", true)
	var cleaned AdminSessionRevokeAllRequest
	t.Run("fixture lifetime", func(t *testing.T) { cleaned = adminRevokeAllServerRequest(t, server) })
	for _, request := range []AdminSessionRevokeAllRequest{expired, cleaned} {
		response, err := IdentitytestAdminSessionRevokeAll(t, t.Context(), request)
		var conflict identity.ConflictError
		if response != nil || !errors.As(err, &conflict) || calls.Load() != 0 {
			t.Fatal("revocation reused expired or cleaned original custody")
		}
	}
}

func TestIdentitytestAdminSessionRevokeAllRequiresTestAndContextOwnership(t *testing.T) {
	request := adminRevokeAllTestRequest(t, "https://127.0.0.1:8443")
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := IdentitytestAdminSessionRevokeAll(owner, t.Context(), request)
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("revocation accepted absent test ownership")
		}
	}
	response, err := IdentitytestAdminSessionRevokeAll(t, nil, request)
	var invalid identity.InvalidInputError
	if response != nil || !errors.As(err, &invalid) {
		t.Fatal("revocation accepted absent context ownership")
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
		response, err := IdentitytestAdminSessionRevokeAll(t, ctx, request)
		if response != nil || !errors.Is(err, want) {
			t.Fatal("revocation lost the original context failure")
		}
	}
}

func TestIdentitytestAdminSessionRevokeAllCleanupPreservesBorrowedFixture(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	request := adminRevokeAllServerRequest(t, server)
	var response *http.Response
	t.Run("helper lifetime", func(t *testing.T) {
		var err error
		response, err = IdentitytestAdminSessionRevokeAll(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("revocation response lifetime ended before caller access")
		}
		deadline, ok := response.Request.Context().Deadline()
		if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > maximumPasswordLoginTime {
			t.Fatal("revocation lacks the shared IO bound")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel revocation response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the native response")
	}
	borrowed, err := IdentitytestCookies(t.Context(), IdentitytestCookiesRequest{Session: *request.Session})
	if err != nil || len(borrowed.Jar.OriginalCookies()) != 1 || borrowed.Jar.OriginalCookies()[0].Value != adminRevokeAllTestCookie {
		t.Fatal("helper cleanup invalidated the borrowed original fixture")
	}
}

func TestIdentitytestAdminSessionRevokeAllHonorsEarlierDeadlinesThroughBodyReads(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	for _, clientDeadline := range []bool{false, true} {
		t.Run(fmt.Sprint(clientDeadline), func(t *testing.T) {
			request := adminRevokeAllServerRequest(t, server)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if clientDeadline {
				request.Client.Timeout = time.Second
				ctx = t.Context()
			}
			start := time.Now()
			response, err := IdentitytestAdminSessionRevokeAll(t, ctx, request)
			if err != nil || response == nil {
				t.Fatal("bounded revocation did not return native headers")
			}
			defer response.Body.Close()
			deadline, ok := response.Request.Context().Deadline()
			if !ok {
				t.Fatal("revocation response lacks a deadline")
			}
			if !clientDeadline {
				want, _ := ctx.Deadline()
				if !deadline.Equal(want) {
					t.Fatal("revocation extended the caller context deadline")
				}
			} else if !deadline.After(start) || deadline.After(time.Now().Add(time.Second)) {
				t.Fatal("revocation extended the caller client deadline")
			}
			if _, err := response.Body.Read(make([]byte, 1)); err == nil {
				t.Fatal("native body read outlived its original bound")
			}
		})
	}
}

func TestIdentitytestAdminSessionRevokeAllRequestRedactsCustody(t *testing.T) {
	request := adminRevokeAllTestRequest(t, "https://127.0.0.1:8443")
	request.Origin, request.CSRF, request.TargetSubjectID = "synthetic-private-origin", "synthetic-private-proof", "synthetic-private-target"
	for _, value := range []any{request, &request} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			formatted := fmt.Sprintf(format, value)
			if strings.Contains(formatted, "synthetic-private") || strings.Contains(formatted, adminRevokeAllTestCookie) {
				t.Fatal("revocation formatting disclosed original custody or target")
			}
		}
		if data, err := json.Marshal(value); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
			t.Fatal("revocation JSON export disclosed private intent")
		}
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
		t.Fatal("revocation text export disclosed private intent")
	}
	if data, err := json.Marshal(map[AdminSessionRevokeAllRequest]int{request: 1}); err == nil || strings.Contains(string(data), "synthetic-private") || strings.Contains(err.Error(), "synthetic-private") {
		t.Fatal("revocation map-key export disclosed private intent")
	}
}

func adminRevokeAllTestRequest(t testing.TB, origin string) AdminSessionRevokeAllRequest {
	t.Helper()
	return AdminSessionRevokeAllRequest{
		Client: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}},
		Origin: origin, Session: adminRevokeAllTestFixture(t, origin, "__Host-identity", false), TargetSubjectID: "target", CSRF: adminRevokeAllTestProof,
	}
}

func adminRevokeAllTestFixture(t testing.TB, origin, name string, expired bool) *SessionFixture {
	t.Helper()
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: name, SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal("could not create fixture policy")
	}
	cookie, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal("could not obtain fixture attributes")
	}
	cookie.Value, cookie.MaxAge, cookie.Expires = adminRevokeAllTestCookie, 0, time.Time{}
	if expired {
		cookie.MaxAge, cookie.Expires = 60, time.Now().Add(-time.Minute)
	}
	u, err := url.Parse(origin)
	if err != nil {
		t.Fatal("could not parse synthetic fixture origin")
	}
	// This adoption tests wire custody only; the primary-owned Reference
	// consumer supplies genuine signin and native authorization/mutation proof.
	fixture, err := NewSessionFixture(t, &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": {cookie.String()}}, Request: &http.Request{URL: u}, TLS: &tls.ConnectionState{HandshakeComplete: true}}, policy)
	if err != nil {
		t.Fatal("could not adopt synthetic fixture")
	}
	return &fixture
}

func adminRevokeAllServerRequest(t testing.TB, server *httptest.Server) AdminSessionRevokeAllRequest {
	t.Helper()
	request := adminRevokeAllTestRequest(t, server.URL)
	client := *server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	request.Client = &client
	return request
}

type adminRevokeAllTestTransport func(*http.Request) (*http.Response, error)

func (f adminRevokeAllTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type adminRevokeAllTestBody struct {
	io.Reader
	reads, closes int
}

func (b *adminRevokeAllTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *adminRevokeAllTestBody) Close() error               { b.closes++; return nil }

type adminRevokeAllTestJar struct {
	jar           http.CookieJar
	reads, writes atomic.Int32
}

func (j *adminRevokeAllTestJar) Cookies(u *url.URL) []*http.Cookie {
	j.reads.Add(1)
	return j.jar.Cookies(u)
}

func (j *adminRevokeAllTestJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.writes.Add(1)
	j.jar.SetCookies(u, cookies)
}
