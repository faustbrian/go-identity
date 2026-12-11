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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const adminInventoryTestCookie = "synthetic-admin-list-original"
const adminInventoryTestCursor = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"

func TestIdentitytestAdminSessionInventorySendsOneExactUnreadPage(t *testing.T) {
	for _, cursor := range []string{"", adminInventoryTestCursor} {
		t.Run(fmt.Sprint(len(cursor)), func(t *testing.T) {
			input := adminInventoryTestRequest(t, "https://127.0.0.1:8443")
			input.Cursor = cursor
			input.TargetSubjectID = "target+with&query=?"
			cookies, err := IdentitytestCookies(t.Context(), IdentitytestCookiesRequest{Session: *input.Session})
			if err != nil {
				t.Fatal("could not derive original administrator jar")
			}
			origin, _ := url.Parse(input.Origin)
			body := &adminInventoryTestBody{Reader: strings.NewReader(`{"sessions":[],"nextCursor":"` + adminInventoryTestCursor + `"}`)}
			var calls int
			client := &http.Client{Jar: passwordVerificationJar{original: cookies.Jar}, Transport: adminInventoryTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				query := r.URL.Query()
				_, hasCursor := query["cursor"]
				wantFields := 2
				if cursor != "" {
					wantFields++
				}
				if r.Method != http.MethodGet || r.URL.Path != "/v1/admin/session-list" || r.URL.Scheme+"://"+r.URL.Host != input.Origin || r.Body != nil || r.ContentLength != 0 || r.GetBody != nil || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 {
					t.Error("administrator inventory changed the bodyless exact-origin GET")
				}
				if len(query) != wantFields || query.Get("targetSubjectID") != string(input.TargetSubjectID) || len(query["targetSubjectID"]) != 1 || query.Get("limit") != "1" || len(query["limit"]) != 1 || query.Get("cursor") != cursor || hasCursor != (cursor != "") {
					t.Error("administrator inventory changed the explicit target, limit or opaque cursor")
				}
				if r.Header.Get("Origin") != input.Origin || len(r.Header.Values("Origin")) != 1 {
					t.Error("administrator inventory lost exact Origin")
				}
				for _, header := range []string{"Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type", "X-Tenant-ID", "X-Actor-ID"} {
					if len(r.Header.Values(header)) != 0 {
						t.Error("administrator inventory introduced alternate authority or mutation input")
					}
				}
				cookie, cookieErr := r.Cookie("__Host-identity")
				if cookieErr != nil || cookie.Value != adminInventoryTestCookie || len(r.Cookies()) != 1 {
					t.Error("administrator inventory changed original ordinary cookie custody")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Set-Cookie": {"__Host-identity=synthetic-unselected; Path=/; Secure; HttpOnly; SameSite=Lax"}}, Body: body, Request: r}, nil
			})}
			response, err := sendAdminSessionInventory(t, t.Context(), client, origin, input)
			if err != nil || response == nil || response.Body != body || body.reads != 0 || body.closes != 0 || calls != 1 {
				t.Fatal("administrator inventory consumed a page, closed its body or fetched a continuation")
			}
			if got := cookies.Jar.Cookies(origin); len(got) != 1 || got[0].Value != adminInventoryTestCookie {
				t.Fatal("read response replaced original administrator credentials")
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestAdminSessionInventoryPreservesNativeResponsesAndCustody(t *testing.T) {
	for _, status := range []int{200, 400, 403, 429, 503, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				cookie, err := r.Cookie("__Host-identity")
				if err != nil || cookie.Value != adminInventoryTestCookie || len(r.Cookies()) != 1 {
					t.Error("administrator inventory borrowed ambient cookies or lost the original")
				}
				w.Header().Set("Location", "https://"+r.Host+"/unselected-next-page")
				w.Header().Set("Retry-After", "7")
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-unselected", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"sessions":[],"nextCursor":"`+adminInventoryTestCursor+`","error":"synthetic-native-result"}`)
			}))
			t.Cleanup(server.Close)
			input := adminInventoryTestServerRequest(t, server)
			input.Client.Timeout = time.Second
			var redirects int
			input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			originalTransport, originalJar := input.Client.Transport, input.Client.Jar
			response, err := IdentitytestAdminSessionInventory(t, t.Context(), input)
			if err != nil || response == nil || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || len(response.Header.Values("Set-Cookie")) != 1 || response.Request.Context().Err() != nil {
				t.Fatal("administrator inventory interpreted or transformed the native response")
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != `{"sessions":[],"nextCursor":"`+adminInventoryTestCursor+`","error":"synthetic-native-result"}` || calls.Load() != 1 || redirects != 0 {
				t.Fatal("administrator inventory consumed the response, retried or followed a redirect")
			}
			if input.Client.Transport != originalTransport || input.Client.Jar != originalJar || input.Client.Timeout != time.Second {
				t.Fatal("administrator inventory changed the borrowed client configuration")
			}
			origin, _ := url.Parse(input.Origin)
			ambient := input.Client.Jar.Cookies(origin)
			if len(ambient) != 1 || ambient[0].Name != "ambient" || ambient[0].Value != "synthetic-must-not-send" {
				t.Fatal("administrator response changed the caller's ambient jar")
			}
			original, jarErr := IdentitytestCookies(t.Context(), IdentitytestCookiesRequest{Session: *input.Session})
			if jarErr != nil {
				t.Fatal("administrator response invalidated the original fixture")
			}
			if got := original.Jar.Cookies(origin); len(got) != 1 || got[0].Value != adminInventoryTestCookie {
				t.Fatal("administrator response adopted a replacement original credential")
			}
		})
	}
}

func TestIdentitytestAdminSessionInventoryRequiresExplicitValidSelection(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*AdminSessionInventoryRequest)
	}{
		{"missing target", func(r *AdminSessionInventoryRequest) { r.TargetSubjectID = "" }},
		{"whitespace target", func(r *AdminSessionInventoryRequest) { r.TargetSubjectID = "target subject" }},
		{"oversized target", func(r *AdminSessionInventoryRequest) {
			r.TargetSubjectID = identity.SubjectID(strings.Repeat("a", 129))
		}},
		{"non-ASCII target", func(r *AdminSessionInventoryRequest) { r.TargetSubjectID = "target-é" }},
		{"zero limit", func(r *AdminSessionInventoryRequest) { r.Limit = 0 }},
		{"oversized limit", func(r *AdminSessionInventoryRequest) { r.Limit = 101 }},
		{"short cursor", func(r *AdminSessionInventoryRequest) { r.Cursor = "opaque" }},
		{"padded cursor", func(r *AdminSessionInventoryRequest) { r.Cursor = adminInventoryTestCursor + "=" }},
		{"oversized cursor", func(r *AdminSessionInventoryRequest) { r.Cursor = strings.Repeat("a", 216) }},
		{"missing client", func(r *AdminSessionInventoryRequest) { r.Client = nil }},
		{"unverified TLS", func(r *AdminSessionInventoryRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"foreign fixture origin", func(r *AdminSessionInventoryRequest) { r.Origin = "https://127.0.0.1:8444" }},
		{"noncanonical origin", func(r *AdminSessionInventoryRequest) { r.Origin += "/" }},
		{"missing original fixture", func(r *AdminSessionInventoryRequest) { r.Session = new(SessionFixture) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := adminInventoryTestRequest(t, "https://127.0.0.1:8443")
			test.change(&input)
			response, err := IdentitytestAdminSessionInventory(t, t.Context(), input)
			if response != nil || err == nil {
				t.Fatal("invalid administrator selection reached IO or became a page")
			}
		})
	}
}

func TestIdentitytestAdminSessionInventoryAllowsUpperBoundAndAnonymousDenial(t *testing.T) {
	for _, anonymous := range []bool{false, true} {
		t.Run(fmt.Sprint(anonymous), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("targetSubjectID") != strings.Repeat("~", 128) || r.URL.Query().Get("limit") != "100" || r.URL.Query().Get("cursor") != adminInventoryTestCursor {
					t.Error("administrator inventory changed valid native upper bounds or cursor")
				}
				if anonymous {
					if len(r.Cookies()) != 0 {
						t.Error("anonymous denial probe borrowed ambient credentials")
					}
					w.WriteHeader(http.StatusForbidden)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(server.Close)
			input := adminInventoryTestServerRequest(t, server)
			input.TargetSubjectID, input.Limit, input.Cursor = identity.SubjectID(strings.Repeat("~", 128)), 100, adminInventoryTestCursor
			if anonymous {
				input.Session = nil
			}
			response, err := IdentitytestAdminSessionInventory(t, t.Context(), input)
			if err != nil || response == nil || anonymous && response.StatusCode != http.StatusForbidden || !anonymous && response.StatusCode != http.StatusOK {
				t.Fatal("administrator inventory rejected a valid selected page or interpreted native denial")
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestAdminSessionInventoryRequiresOriginalCookieProfile(t *testing.T) {
	for _, name := range []string{"__Host-identity_impersonation", "__Host-identity_impersonation_csrf"} {
		t.Run(name, func(t *testing.T) {
			input := adminInventoryTestRequest(t, "https://127.0.0.1:8443")
			fixture := adminInventoryTestFixture(t, input.Origin, name)
			input.Session = &fixture
			response, err := IdentitytestAdminSessionInventory(t, t.Context(), input)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) {
				t.Fatal("administrator inventory accepted a non-original cookie profile")
			}
		})
	}
}

func TestIdentitytestAdminSessionInventoryRetainsResponseDeadlineAndCleanup(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	t.Run("earlier context deadline", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		input := adminInventoryTestServerRequest(t, server)
		response, err := IdentitytestAdminSessionInventory(t, ctx, input)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("administrator inventory cancelled the response before caller reads")
		}
		defer response.Body.Close()
		want, _ := ctx.Deadline()
		got, ok := response.Request.Context().Deadline()
		if !ok || !got.Equal(want) {
			t.Fatal("administrator inventory extended the caller's deadline")
		}
		cancel()
		if _, err := response.Body.Read(make([]byte, 1)); !errors.Is(err, context.Canceled) {
			t.Fatal("administrator response lost in-flight caller cancellation")
		}
	})
	var retained *http.Response
	var expired AdminSessionInventoryRequest
	t.Run("test lifetime", func(t *testing.T) {
		expired = adminInventoryTestServerRequest(t, server)
		var err error
		retained, err = IdentitytestAdminSessionInventory(t, t.Context(), expired)
		if err != nil || retained == nil {
			t.Fatal("administrator inventory failed to return response headers")
		}
	})
	if _, err := retained.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup left the administrator response open")
	}
	if response, err := IdentitytestAdminSessionInventory(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("administrator inventory used a cleaned-up original fixture")
	}
}

func TestIdentitytestAdminSessionInventoryRejectsMissingOwnershipAndPreservesCancellation(t *testing.T) {
	input := adminInventoryTestRequest(t, "https://127.0.0.1:8443")
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := IdentitytestAdminSessionInventory(owner, t.Context(), input); response != nil || err == nil {
			t.Fatal("administrator inventory accepted no test lifecycle owner")
		}
	}
	if response, err := IdentitytestAdminSessionInventory(t, nil, input); response != nil || err == nil {
		t.Fatal("administrator inventory accepted no context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestAdminSessionInventory(t, ctx, input); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("administrator inventory lost caller cancellation")
	}
}

func TestIdentitytestAdminSessionInventorySanitizesIOWithoutRetry(t *testing.T) {
	input := adminInventoryTestRequest(t, "https://127.0.0.1:8443")
	var calls int
	client := &http.Client{Transport: adminInventoryTestTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("synthetic-private-transport")
	})}
	origin, _ := url.Parse(input.Origin)
	response, err := sendAdminSessionInventory(t, t.Context(), client, origin, input)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || calls != 1 || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), input.Origin) {
		t.Fatal("administrator inventory replayed IO, accepted failure or disclosed transport data")
	}
}

func TestIdentitytestAdminSessionInventoryRequestRedactsCustody(t *testing.T) {
	input := adminInventoryTestRequest(t, "https://127.0.0.1:8443")
	input.Cursor = adminInventoryTestCursor
	for _, formatted := range []string{fmt.Sprint(input), fmt.Sprintf("%#v", input), fmt.Sprintf("%+v", &input)} {
		for _, private := range []string{adminInventoryTestCookie, input.Origin, string(input.TargetSubjectID), input.Cursor} {
			if strings.Contains(formatted, private) {
				t.Fatal("administrator inventory diagnostics disclosed fixture or target custody")
			}
		}
	}
	if _, err := json.Marshal(input); err == nil {
		t.Fatal("administrator inventory permitted implicit JSON serialization")
	}
	if _, err := input.MarshalText(); err == nil {
		t.Fatal("administrator inventory permitted implicit text serialization")
	}
}

// These synthetic cookie responses prove protocol custody, not authentication.
// The primary-owned Reference proof must adopt its genuine committed signin.
func adminInventoryTestRequest(t testing.TB, origin string) AdminSessionInventoryRequest {
	t.Helper()
	fixture := adminInventoryTestFixture(t, origin, "__Host-identity")
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create isolated ambient jar")
	}
	u, _ := url.Parse(origin)
	jar.SetCookies(u, []*http.Cookie{{Name: "ambient", Value: "synthetic-must-not-send", Path: "/", Secure: true}})
	client := &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}
	return AdminSessionInventoryRequest{Client: client, Origin: origin, Session: &fixture, TargetSubjectID: "selected-target", Limit: 1}
}

func adminInventoryTestFixture(t testing.TB, origin, name string) SessionFixture {
	t.Helper()
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: name, SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal("cannot select ordinary administrator cookie policy")
	}
	cookie := &http.Cookie{Name: name, Value: adminInventoryTestCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	request, err := http.NewRequest(http.MethodPost, origin+"/fixture-signin", nil)
	if err != nil {
		t.Fatal("cannot construct original administrator response origin")
	}
	fixture, err := NewSessionFixture(t, &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Set-Cookie": {cookie.String()}}, Request: request, TLS: &tls.ConnectionState{HandshakeComplete: true}}, policy)
	if err != nil {
		t.Fatal("cannot adopt original administrator response")
	}
	return fixture
}

func adminInventoryTestServerRequest(t testing.TB, server *httptest.Server) AdminSessionInventoryRequest {
	t.Helper()
	input := adminInventoryTestRequest(t, server.URL)
	input.Client.Transport = &http.Transport{TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
	return input
}

type adminInventoryTestTransport func(*http.Request) (*http.Response, error)

func (f adminInventoryTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type adminInventoryTestBody struct {
	io.Reader
	reads, closes int
}

func (b *adminInventoryTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *adminInventoryTestBody) Close() error               { b.closes++; return nil }
