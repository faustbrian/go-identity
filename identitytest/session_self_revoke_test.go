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
)

func TestIdentitytestSessionSelfRevokeSendsExactUnreadNativeIntent(t *testing.T) {
	input := selfRevokeTestRequest(t, "https://127.0.0.1:8443")
	input.SessionID, input.ExpectedVersion = "selected+<&\\\"", ^uint64(0)-1
	cookies, err := IdentitytestCookies(t.Context(), IdentitytestCookiesRequest{Session: *input.Session})
	if err != nil {
		t.Fatal("cannot obtain synthetic original-cookie custody")
	}
	origin, _ := url.Parse(input.Origin)
	var calls int
	var retained []*adminRevokeTestBody
	client := &http.Client{Jar: passwordVerificationJar{original: cookies.Jar}, Transport: adminRevokeTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		wire, readErr := io.ReadAll(r.Body)
		if readErr != nil || r.Method != http.MethodPost || r.URL.String() != input.Origin+"/v1/session/revoke-one" || r.GetBody != nil || r.ContentLength != int64(len(wire)) || len(r.Trailer) != 0 {
			t.Error("selected self revoke changed the exact native POST or enabled sent-body replay")
		}
		var fields map[string]json.RawMessage
		var target struct{ SessionID, ExpectedVersion string }
		if json.Unmarshal(wire, &fields) != nil || len(fields) != 2 || fields["sessionID"] == nil || fields["expectedVersion"] == nil || json.Unmarshal(wire, &target) != nil || target.SessionID != input.SessionID || target.ExpectedVersion != strconv.FormatUint(input.ExpectedVersion, 10) {
			t.Error("selected self revoke lost the selected ID/version or invented command fields")
		}
		if r.Header.Get("Origin") != input.Origin || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != input.CSRF || len(r.Header.Values("X-CSRF-Token")) != 1 {
			t.Error("selected self revoke changed original Origin or stored-session synchronizer")
		}
		for _, header := range []string{"Authorization", "X-API-Key", "Idempotency-Key", "X-Tenant-ID", "X-Actor-ID"} {
			if len(r.Header.Values(header)) != 0 {
				t.Error("selected self revoke introduced alternate authority or a transport retry key")
			}
		}
		cookie, cookieErr := r.Cookie("__Host-identity")
		if cookieErr != nil || cookie.Value != adminInventoryTestCookie || len(r.Cookies()) != 1 {
			t.Error("selected self revoke lost original ordinary-cookie custody")
		}
		result := `{"disposition":"revoked","commitOutcome":"committed","commandID":"native-command"}`
		if calls == 2 {
			result = `{"disposition":"already-revoked","commitOutcome":"none"}`
		}
		body := &adminRevokeTestBody{Reader: strings.NewReader(result)}
		retained = append(retained, body)
		return &http.Response{StatusCode: 200, Header: http.Header{"Set-Cookie": {"__Host-identity=synthetic-unselected; Path=/; Secure; HttpOnly; SameSite=Lax"}}, Body: body, Request: r}, nil
	})}
	for range 2 {
		body, err := sessionSelfRevokeBody(input)
		if err != nil {
			t.Fatal("valid native ID/version was rejected")
		}
		response, err := sendSessionSelfRevoke(t, t.Context(), client, origin, input.CSRF, body)
		if err != nil || response == nil || response.Body != retained[len(retained)-1] || retained[len(retained)-1].reads != 0 || retained[len(retained)-1].closes != 0 {
			t.Fatal("selected self revoke read or closed the native result before returning")
		}
		payload, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		want := `{"disposition":"revoked","commitOutcome":"committed","commandID":"native-command"}`
		if calls == 2 {
			want = `{"disposition":"already-revoked","commitOutcome":"none"}`
		}
		if err != nil || string(payload) != want {
			t.Fatal("selected self revoke transformed the native disposition or recovery result")
		}
	}
	if calls != 2 {
		t.Fatal("selected self revoke sent more than the two caller-selected attempts")
	}
	if original := cookies.Jar.Cookies(origin); len(original) != 1 || original[0].Value != adminInventoryTestCookie {
		t.Fatal("selected self revoke adopted response cookie changes")
	}
}

func TestIdentitytestSessionSelfRevokePreservesNativeResultsAndOriginalCustody(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 409, 429, 503, 302, 303, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				cookie, err := r.Cookie("__Host-identity")
				if err != nil || cookie.Value != adminInventoryTestCookie || len(r.Cookies()) != 1 || r.Header.Get("X-CSRF-Token") != adminRevokeTestCSRF || r.URL.Path != "/v1/session/revoke-one" || r.Header.Get("Idempotency-Key") != "" {
					t.Error("selected self revoke changed original custody or native operation")
				}
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", "https://"+r.Host+"/not-selected")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-CSRF-Token", "synthetic-unselected-proof")
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-unselected", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"error":"native-result","commitOutcome":"unknown"}`)
			}))
			t.Cleanup(server.Close)
			input := selfRevokeTestServerRequest(t, server)
			input.Client.Timeout = time.Second
			var redirects int
			input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			transport, jar := input.Client.Transport, input.Client.Jar
			response, err := IdentitytestSessionSelfRevoke(t, t.Context(), input)
			if err != nil || response == nil || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || response.Header.Get("X-CSRF-Token") != "synthetic-unselected-proof" || len(response.Header.Values("Set-Cookie")) != 1 || response.Request.Context().Err() != nil {
				t.Fatal("selected self revoke transformed native headers/status or ended response lifetime")
			}
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || string(body) != `{"error":"native-result","commitOutcome":"unknown"}` || calls.Load() != 1 || redirects != 0 {
				t.Fatal("selected self revoke transformed the body, retried or followed a redirect")
			}
			if input.Client.Transport != transport || input.Client.Jar != jar || input.Client.Timeout != time.Second {
				t.Fatal("selected self revoke changed borrowed client configuration")
			}
			origin, _ := url.Parse(input.Origin)
			ambient := input.Client.Jar.Cookies(origin)
			if len(ambient) != 1 || ambient[0].Name != "ambient" || ambient[0].Value != "synthetic-must-not-send" {
				t.Fatal("selected self revoke changed the caller's ambient jar")
			}
			original, err := IdentitytestCookies(t.Context(), IdentitytestCookiesRequest{Session: *input.Session})
			if err != nil {
				t.Fatal("selected self revoke invalidated the original fixture")
			}
			if got := original.Jar.Cookies(origin); len(got) != 1 || got[0].Value != adminInventoryTestCookie {
				t.Fatal("selected self revoke adopted replacement credentials")
			}
		})
	}
}

func TestIdentitytestSessionSelfRevokeRejectsInvalidIntentBeforeIO(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*SessionSelfRevokeRequest)
	}{
		{"missing ID", func(r *SessionSelfRevokeRequest) { r.SessionID = "" }},
		{"whitespace ID", func(r *SessionSelfRevokeRequest) { r.SessionID = "selected session" }},
		{"non-ASCII ID", func(r *SessionSelfRevokeRequest) { r.SessionID = "session-é" }},
		{"oversized ID", func(r *SessionSelfRevokeRequest) { r.SessionID = strings.Repeat("a", 129) }},
		{"zero version", func(r *SessionSelfRevokeRequest) { r.ExpectedVersion = 0 }},
		{"exhausted version", func(r *SessionSelfRevokeRequest) { r.ExpectedVersion = ^uint64(0) }},
		{"missing synchronizer", func(r *SessionSelfRevokeRequest) { r.CSRF = "" }},
		{"noncanonical synchronizer", func(r *SessionSelfRevokeRequest) { r.CSRF += "=" }},
		{"missing original", func(r *SessionSelfRevokeRequest) { r.Session = nil }},
		{"empty original", func(r *SessionSelfRevokeRequest) { r.Session = new(SessionFixture) }},
		{"missing client", func(r *SessionSelfRevokeRequest) { r.Client = nil }},
		{"unverified TLS", func(r *SessionSelfRevokeRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"foreign origin", func(r *SessionSelfRevokeRequest) { r.Origin = "https://127.0.0.1:8444" }},
		{"noncanonical origin", func(r *SessionSelfRevokeRequest) { r.Origin += "/" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := selfRevokeTestRequest(t, "https://127.0.0.1:8443")
			test.change(&input)
			response, err := IdentitytestSessionSelfRevoke(t, t.Context(), input)
			if response != nil || err == nil {
				t.Fatal("selected self revoke accepted invalid original custody or ID/version")
			}
		})
	}
}

func TestIdentitytestSessionSelfRevokeRequiresOriginalCookieProfile(t *testing.T) {
	for _, name := range []string{"__Host-identity_impersonation", "__Host-identity_impersonation_csrf", "__Host-identity-account-set", "__Host-identity-account-slot-selected"} {
		t.Run(name, func(t *testing.T) {
			input := selfRevokeTestRequest(t, "https://127.0.0.1:8443")
			fixture := adminInventoryTestFixture(t, input.Origin, name)
			input.Session = &fixture
			if response, err := IdentitytestSessionSelfRevoke(t, t.Context(), input); response != nil || err == nil {
				t.Fatal("selected self revoke accepted a reserved non-original cookie profile")
			}
		})
	}
}

func TestIdentitytestSessionSelfRevokeRetainsCancellationAndCleanup(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	t.Run("earlier context", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		response, err := IdentitytestSessionSelfRevoke(t, ctx, selfRevokeTestServerRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("selected self revoke ended response lifetime before caller reads")
		}
		defer response.Body.Close()
		want, _ := ctx.Deadline()
		got, ok := response.Request.Context().Deadline()
		if !ok || !got.Equal(want) {
			t.Fatal("selected self revoke extended the original deadline")
		}
		cancel()
		if _, err := response.Body.Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
			t.Fatal("selected self revoke lost caller cancellation")
		}
	})
	var retained *http.Response
	var expired SessionSelfRevokeRequest
	t.Run("test lifetime", func(t *testing.T) {
		expired = selfRevokeTestServerRequest(t, server)
		var err error
		retained, err = IdentitytestSessionSelfRevoke(t, t.Context(), expired)
		if err != nil || retained == nil {
			t.Fatal("selected self revoke did not return native headers")
		}
	})
	if _, err := retained.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup left the response open")
	}
	if response, err := IdentitytestSessionSelfRevoke(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("selected self revoke used an expired fixture")
	}
}

func TestIdentitytestSessionSelfRevokeRedactsErrorsAndDiagnosticCustody(t *testing.T) {
	input := selfRevokeTestRequest(t, "https://127.0.0.1:8443")
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := IdentitytestSessionSelfRevoke(owner, t.Context(), input); response != nil || err == nil {
			t.Fatal("selected self revoke accepted no lifecycle owner")
		}
	}
	if response, err := IdentitytestSessionSelfRevoke(t, nil, input); response != nil || err == nil {
		t.Fatal("selected self revoke accepted nil context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestSessionSelfRevoke(t, ctx, input); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("selected self revoke lost original cancellation")
	}
	client := &http.Client{Transport: adminRevokeTestTransport(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("synthetic-private-transport-detail")
	})}
	origin, _ := url.Parse(input.Origin)
	response, err := sendSessionSelfRevoke(t, t.Context(), client, origin, input.CSRF, []byte("{}"))
	if response != nil || err == nil || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), input.Origin) || strings.Contains(err.Error(), input.CSRF) {
		t.Fatal("selected self revoke disclosed transport or credential details")
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if fmt.Sprintf(verb, input) != "identitytest.SessionSelfRevokeRequest([REDACTED])" {
			t.Fatal("selected self revoke diagnostics exposed request custody")
		}
	}
	if _, err := json.Marshal(input); err == nil {
		t.Fatal("selected self revoke allowed implicit JSON export")
	}
	if _, err := input.MarshalText(); err == nil {
		t.Fatal("selected self revoke allowed implicit text export")
	}
}

// Reuses an adopted synthetic cookie fixture for benign wire tests only. No
// assertion here claims native authentication, ownership or session mutation.
func selfRevokeTestRequest(t testing.TB, origin string) SessionSelfRevokeRequest {
	t.Helper()
	fixture := adminInventoryTestRequest(t, origin)
	return SessionSelfRevokeRequest{Client: fixture.Client, Origin: fixture.Origin, Session: fixture.Session, CSRF: adminRevokeTestCSRF, SessionID: "selected-session", ExpectedVersion: 7}
}

func selfRevokeTestServerRequest(t testing.TB, server *httptest.Server) SessionSelfRevokeRequest {
	t.Helper()
	input := selfRevokeTestRequest(t, server.URL)
	input.Client.Transport = &http.Transport{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
	return input
}
