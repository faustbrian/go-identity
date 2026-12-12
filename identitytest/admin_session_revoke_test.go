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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

const adminRevokeTestCSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func TestIdentitytestAdminSessionRevokeSendsExactUnreadNativeRepeat(t *testing.T) {
	input := adminRevokeTestRequest(t, "https://127.0.0.1:8443")
	input.TargetSubjectID, input.SessionID = "target+<&\"", "selected-session\\\""
	cookies, err := IdentitytestCookies(t.Context(), IdentitytestCookiesRequest{Session: *input.Session})
	if err != nil {
		t.Fatal("cannot derive original administrator cookie jar")
	}
	origin, _ := url.Parse(input.Origin)
	var calls int
	var responses []*adminRevokeTestBody
	client := &http.Client{Jar: passwordVerificationJar{original: cookies.Jar}, Transport: adminRevokeTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		wire, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || r.URL.String() != input.Origin+"/v1/admin/session-revoke" || r.GetBody != nil || r.ContentLength != int64(len(wire)) || len(r.Trailer) != 0 {
			t.Error("administrator revoke changed the exact native POST or enabled sent-body replay")
		}
		var fields map[string]json.RawMessage
		var target struct {
			UserID    identity.SubjectID `json:"userID"`
			SessionID string             `json:"sessionID"`
		}
		if json.Unmarshal(wire, &fields) != nil || len(fields) != 2 || fields["userID"] == nil || fields["sessionID"] == nil || json.Unmarshal(wire, &target) != nil || target.UserID != input.TargetSubjectID || target.SessionID != input.SessionID {
			t.Error("administrator revoke changed exact target intent or invented proof, key or version fields")
		}
		if r.Header.Get("Origin") != input.Origin || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != input.CSRF || len(r.Header.Values("X-CSRF-Token")) != 1 {
			t.Error("administrator revoke changed exact Origin or native stored-session synchronizer")
		}
		for _, header := range []string{"Authorization", "X-API-Key", "Idempotency-Key", "X-Tenant-ID", "X-Actor-ID"} {
			if len(r.Header.Values(header)) != 0 {
				t.Error("administrator revoke introduced alternate authority or a forbidden transport key")
			}
		}
		cookie, cookieErr := r.Cookie("__Host-identity")
		if cookieErr != nil || cookie.Value != adminInventoryTestCookie || len(r.Cookies()) != 1 {
			t.Error("administrator revoke lost the original ordinary cookie")
		}
		result := `{"revoked":true,"version":8}`
		if calls == 2 {
			result = `{"revoked":false}`
		}
		body := &adminRevokeTestBody{Reader: strings.NewReader(result)}
		responses = append(responses, body)
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Set-Cookie": {"__Host-identity=synthetic-unselected; Path=/; Secure; HttpOnly; SameSite=Lax"}}, Body: body, Request: r}, nil
	})}
	for range 2 {
		body, err := adminSessionRevokeBody(input)
		if err != nil {
			t.Fatal("valid native administrator revoke target was rejected")
		}
		response, err := sendAdminSessionRevoke(t, t.Context(), client, origin, input.CSRF, body)
		if err != nil || response == nil || response.Body != responses[len(responses)-1] || responses[len(responses)-1].reads != 0 || responses[len(responses)-1].closes != 0 {
			t.Fatal("administrator revoke consumed or closed the native response before returning")
		}
		wire, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		want := `{"revoked":true,"version":8}`
		if calls == 2 {
			want = `{"revoked":false}`
		}
		if err != nil || string(wire) != want {
			t.Fatal("administrator revoke interpreted or replaced a confirmed mutation or repeat no-op")
		}
	}
	if calls != 2 {
		t.Fatal("administrator revoke performed calls beyond the two caller-selected operations")
	}
	if original := cookies.Jar.Cookies(origin); len(original) != 1 || original[0].Value != adminInventoryTestCookie {
		t.Fatal("administrator revoke adopted response cookie changes")
	}
}

func TestIdentitytestAdminSessionRevokePreservesNativeResponsesWithoutAmbientCustody(t *testing.T) {
	for _, status := range []int{200, 400, 403, 429, 503, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				cookie, err := r.Cookie("__Host-identity")
				if err != nil || cookie.Value != adminInventoryTestCookie || len(r.Cookies()) != 1 || r.Header.Get("X-CSRF-Token") != adminRevokeTestCSRF || r.Header.Get("Idempotency-Key") != "" {
					t.Error("administrator revoke borrowed ambient authority or lost its native original custody")
				}
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", "https://"+r.Host+"/unselected-operation")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-CSRF-Token", "synthetic-unselected-proof")
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-unselected", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"error":"synthetic-native-result"}`)
			}))
			t.Cleanup(server.Close)
			input := adminRevokeTestServerRequest(t, server)
			input.Client.Timeout = time.Second
			var redirects int
			input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			originalTransport, originalJar := input.Client.Transport, input.Client.Jar
			response, err := IdentitytestAdminSessionRevoke(t, t.Context(), input)
			if err != nil || response == nil || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || response.Header.Get("X-CSRF-Token") != "synthetic-unselected-proof" || len(response.Header.Values("Set-Cookie")) != 1 || response.Request.Context().Err() != nil {
				t.Fatal("administrator revoke interpreted or transformed the native completed HTTP response")
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != `{"error":"synthetic-native-result"}` || calls.Load() != 1 || redirects != 0 {
				t.Fatal("administrator revoke consumed the body, retried or followed a redirect")
			}
			if input.Client.Transport != originalTransport || input.Client.Jar != originalJar || input.Client.Timeout != time.Second {
				t.Fatal("administrator revoke changed the borrowed client configuration")
			}
			origin, _ := url.Parse(input.Origin)
			ambient := input.Client.Jar.Cookies(origin)
			if len(ambient) != 1 || ambient[0].Name != "ambient" || ambient[0].Value != "synthetic-must-not-send" {
				t.Fatal("administrator revoke changed the caller's ambient jar")
			}
			original, jarErr := IdentitytestCookies(t.Context(), IdentitytestCookiesRequest{Session: *input.Session})
			if jarErr != nil {
				t.Fatal("administrator revoke invalidated the original fixture")
			}
			if got := original.Jar.Cookies(origin); len(got) != 1 || got[0].Value != adminInventoryTestCookie {
				t.Fatal("administrator revoke adopted a replacement original credential")
			}
		})
	}
}

func TestIdentitytestAdminSessionRevokeRejectsInvalidSelectionBeforeIO(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*AdminSessionRevokeRequest)
	}{
		{"missing target", func(r *AdminSessionRevokeRequest) { r.TargetSubjectID = "" }},
		{"whitespace target", func(r *AdminSessionRevokeRequest) { r.TargetSubjectID = "target subject" }},
		{"oversized target", func(r *AdminSessionRevokeRequest) { r.TargetSubjectID = identity.SubjectID(strings.Repeat("a", 129)) }},
		{"missing session ID", func(r *AdminSessionRevokeRequest) { r.SessionID = "" }},
		{"non-ASCII session ID", func(r *AdminSessionRevokeRequest) { r.SessionID = "session-é" }},
		{"oversized session ID", func(r *AdminSessionRevokeRequest) { r.SessionID = strings.Repeat("a", 129) }},
		{"missing synchronizer", func(r *AdminSessionRevokeRequest) { r.CSRF = "" }},
		{"noncanonical synchronizer", func(r *AdminSessionRevokeRequest) { r.CSRF += "=" }},
		{"missing original fixture", func(r *AdminSessionRevokeRequest) { r.Session = nil }},
		{"zero original fixture", func(r *AdminSessionRevokeRequest) { r.Session = new(SessionFixture) }},
		{"missing client", func(r *AdminSessionRevokeRequest) { r.Client = nil }},
		{"unverified TLS", func(r *AdminSessionRevokeRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"foreign fixture origin", func(r *AdminSessionRevokeRequest) { r.Origin = "https://127.0.0.1:8444" }},
		{"noncanonical origin", func(r *AdminSessionRevokeRequest) { r.Origin += "/" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := adminRevokeTestRequest(t, "https://127.0.0.1:8443")
			test.change(&input)
			response, err := IdentitytestAdminSessionRevoke(t, t.Context(), input)
			if response != nil || err == nil {
				t.Fatal("administrator revoke accepted invalid original custody or target selection")
			}
		})
	}
}

func TestIdentitytestAdminSessionRevokeRequiresOriginalCookieProfile(t *testing.T) {
	for _, name := range []string{"__Host-identity_impersonation", "__Host-identity_impersonation_csrf"} {
		t.Run(name, func(t *testing.T) {
			input := adminRevokeTestRequest(t, "https://127.0.0.1:8443")
			fixture := adminInventoryTestFixture(t, input.Origin, name)
			input.Session = &fixture
			response, err := IdentitytestAdminSessionRevoke(t, t.Context(), input)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) {
				t.Fatal("administrator revoke accepted a reserved non-original cookie profile")
			}
		})
	}
}

func TestIdentitytestAdminSessionRevokeHonorsNativeIdentifierBounds(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var target struct{ UserID, SessionID string }
		if json.NewDecoder(r.Body).Decode(&target) != nil || target.UserID != strings.Repeat("~", 128) || target.SessionID != strings.Repeat("!", 128) {
			t.Error("administrator revoke changed valid native identifier upper bounds")
		}
		_, _ = io.WriteString(w, `{"revoked":false}`)
	}))
	t.Cleanup(server.Close)
	input := adminRevokeTestServerRequest(t, server)
	input.TargetSubjectID, input.SessionID = identity.SubjectID(strings.Repeat("~", 128)), strings.Repeat("!", 128)
	response, err := IdentitytestAdminSessionRevoke(t, t.Context(), input)
	if err != nil || response == nil || response.StatusCode != http.StatusOK {
		t.Fatal("administrator revoke rejected the native identifier upper bounds")
	}
	_ = response.Body.Close()
}

func TestIdentitytestAdminSessionRevokeRetainsResponseLifetimeAndCancellation(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	t.Run("earlier context deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		response, err := IdentitytestAdminSessionRevoke(t, ctx, adminRevokeTestServerRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("administrator revoke cancelled the response before the caller could read it")
		}
		defer response.Body.Close()
		want, _ := ctx.Deadline()
		got, ok := response.Request.Context().Deadline()
		if !ok || !got.Equal(want) {
			t.Fatal("administrator revoke extended the caller's deadline")
		}
		cancel()
		if _, err := response.Body.Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
			t.Fatal("administrator revoke lost in-flight response cancellation")
		}
	})
	var retained *http.Response
	var expired AdminSessionRevokeRequest
	t.Run("test lifetime", func(t *testing.T) {
		expired = adminRevokeTestServerRequest(t, server)
		var err error
		retained, err = IdentitytestAdminSessionRevoke(t, t.Context(), expired)
		if err != nil || retained == nil {
			t.Fatal("administrator revoke did not return native response headers")
		}
	})
	if _, err := retained.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup left the administrator revoke response open")
	}
	if response, err := IdentitytestAdminSessionRevoke(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("administrator revoke used a cleaned-up original fixture")
	}
}

func TestIdentitytestAdminSessionRevokeRequiresOwnerAndPreservesCancellation(t *testing.T) {
	input := adminRevokeTestRequest(t, "https://127.0.0.1:8443")
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := IdentitytestAdminSessionRevoke(owner, t.Context(), input); response != nil || err == nil {
			t.Fatal("administrator revoke accepted no test lifecycle owner")
		}
	}
	if response, err := IdentitytestAdminSessionRevoke(t, nil, input); response != nil || err == nil {
		t.Fatal("administrator revoke accepted no context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestAdminSessionRevoke(t, ctx, input); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("administrator revoke lost caller cancellation")
	}
}

func TestIdentitytestAdminSessionRevokeSanitizesUncertainIOWithoutRetry(t *testing.T) {
	input := adminRevokeTestRequest(t, "https://127.0.0.1:8443")
	var calls int
	client := &http.Client{Transport: adminRevokeTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		_, _ = io.Copy(io.Discard, r.Body)
		return nil, errors.New("synthetic-private-transport")
	})}
	body, err := adminSessionRevokeBody(input)
	if err != nil {
		t.Fatal("valid native administrator revoke target was rejected")
	}
	origin, _ := url.Parse(input.Origin)
	response, err := sendAdminSessionRevoke(t, t.Context(), client, origin, input.CSRF, body)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || calls != 1 || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), input.Origin) {
		t.Fatal("administrator revoke retried uncertain sent IO, converted it to success or disclosed transport data")
	}
}

func TestIdentitytestAdminSessionRevokeRequestRedactsCustody(t *testing.T) {
	input := adminRevokeTestRequest(t, "https://127.0.0.1:8443")
	for _, formatted := range []string{fmt.Sprint(input), fmt.Sprintf("%#v", input), fmt.Sprintf("%+v", &input)} {
		for _, private := range []string{adminInventoryTestCookie, input.Origin, input.CSRF, string(input.TargetSubjectID), input.SessionID} {
			if strings.Contains(formatted, private) {
				t.Fatal("administrator revoke diagnostics disclosed original custody or target intent")
			}
		}
	}
	if _, err := json.Marshal(input); err == nil {
		t.Fatal("administrator revoke permitted implicit JSON serialization")
	}
	if _, err := input.MarshalText(); err == nil {
		t.Fatal("administrator revoke permitted implicit text serialization")
	}
}

// Reuse the already adopted synthetic original-cookie protocol fixture. These
// tests establish wire custody, not native MFA authentication or authorization.
func adminRevokeTestRequest(t testing.TB, origin string) AdminSessionRevokeRequest {
	t.Helper()
	fixture := adminInventoryTestRequest(t, origin)
	return AdminSessionRevokeRequest{Client: fixture.Client, Origin: fixture.Origin, Session: fixture.Session,
		CSRF: adminRevokeTestCSRF, TargetSubjectID: "selected-target", SessionID: "selected-session"}
}

func adminRevokeTestServerRequest(t testing.TB, server *httptest.Server) AdminSessionRevokeRequest {
	t.Helper()
	input := adminRevokeTestRequest(t, server.URL)
	input.Client.Transport = &http.Transport{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
	return input
}

type adminRevokeTestTransport func(*http.Request) (*http.Response, error)

func (f adminRevokeTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type adminRevokeTestBody struct {
	io.Reader
	reads, closes int
}

func (b *adminRevokeTestBody) Read(data []byte) (int, error) { b.reads++; return b.Reader.Read(data) }
func (b *adminRevokeTestBody) Close() error                  { b.closes++; return nil }
