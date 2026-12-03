package identitytest_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

func TestIdentitytestCookiesCopiesOriginalHTTPSCookieAndUsesHTTPClientJar(t *testing.T) {
	policy := ordinaryPolicy(t)
	cookie := ordinaryCookie(t, policy, "custody-original", session.BrowserSession, time.Now())
	response, client, origin := originalCookieResponse(t, cookie)
	wantOriginal := response.Cookies()[0]
	fixture, err := identitytest.NewSessionFixture(t, response, policy)
	if err != nil {
		t.Fatal("adopt original HTTPS response", err)
	}
	// Adoption must not retain caller-owned response header mutation.
	response.Header.Set("Set-Cookie", "foreign=changed")
	result, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture})
	if err != nil {
		t.Fatal("create isolated cookie jar", err)
	}
	if got := result.Jar.OriginalCookies(); len(got) != 1 || !reflect.DeepEqual(got[0], wantOriginal) {
		t.Fatal("original Set-Cookie attributes or credential changed")
	}
	assertCookieValue(t, result.Jar, origin, cookie.Value)
	// Explicitly exported credential copies must not alias helper state.
	returned := result.Jar.Cookies(origin)
	returned[0].Value = "caller-mutated-request-copy"
	original := result.Jar.OriginalCookies()
	original[0].Value = "caller-mutated-original-copy"
	assertCookieValue(t, result.Jar, origin, cookie.Value)
	if result.Jar.OriginalCookies()[0].Value != cookie.Value {
		t.Fatal("original credential aliases caller mutation")
	}

	client.Jar = result.Jar
	echo, err := client.Get(origin.String() + "echo")
	if err != nil {
		t.Fatal("use ordinary net/http client jar", err)
	}
	if err := echo.Body.Close(); err != nil {
		t.Fatal("close echo response", err)
	}
	if echo.Header.Get("X-Test-Original-Cookie") != "present" {
		t.Fatal("HTTP request did not retain the exact original cookie")
	}
}

func TestIdentitytestCookiesNeverSendsToAnotherSchemeHostPortOrSubdomain(t *testing.T) {
	policy := ordinaryPolicy(t)
	cookie := ordinaryCookie(t, policy, "scoped-original", session.BrowserSession, time.Now())
	response, _, origin := originalCookieResponse(t, cookie)
	fixture, err := identitytest.NewSessionFixture(t, response, policy)
	if err != nil {
		t.Fatal(err)
	}
	result, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []*url.URL{
		{Scheme: "http", Host: origin.Host, Path: "/"},
		{Scheme: "https", Host: "foreign.example", Path: "/"},
		{Scheme: "https", Host: origin.Hostname() + ":1", Path: "/"},
		{Scheme: "https", Host: "child." + origin.Host, Path: "/"},
		{Scheme: "https", Host: origin.Host, User: url.User("foreign"), Path: "/"},
		nil,
	} {
		if len(result.Jar.Cookies(target)) != 0 {
			t.Fatal("credential escaped its selected HTTPS origin")
		}
		result.Jar.SetCookies(target, []*http.Cookie{&cookie})
	}
	assertCookieValue(t, result.Jar, origin, cookie.Value)
}

func TestIdentitytestCookiesCreatesIndependentJarsAndHonorsNativeDeletion(t *testing.T) {
	policy := ordinaryPolicy(t)
	cookie := ordinaryCookie(t, policy, "isolated-original", session.BrowserSession, time.Now())
	response, _, origin := originalCookieResponse(t, cookie)
	fixture, err := identitytest.NewSessionFixture(t, response, policy)
	if err != nil {
		t.Fatal(err)
	}
	first, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture})
	if err != nil {
		t.Fatal(err)
	}
	second, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture})
	if err != nil {
		t.Fatal(err)
	}
	updated := cookie
	updated.Value = "updated-cookie"
	first.Jar.SetCookies(origin, []*http.Cookie{&updated})
	assertCookieValue(t, first.Jar, origin, updated.Value)
	assertCookieValue(t, second.Jar, origin, cookie.Value)
	if first.Jar.OriginalCookies()[0].Value != cookie.Value {
		t.Fatal("jar update rewrote original response custody")
	}
	deletion, err := policy.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	first.Jar.SetCookies(origin, []*http.Cookie{&deletion})
	if len(first.Jar.Cookies(origin)) != 0 {
		t.Fatal("native logout cookie did not delete client credential")
	}
	assertCookieValue(t, second.Jar, origin, cookie.Value)
}

func TestIdentitytestCookiesPersistentExpiryCannotBeRenewedByJarConstruction(t *testing.T) {
	policy := ordinaryPolicy(t)
	t.Run("preserves original persistent attributes", func(t *testing.T) {
		cookie := ordinaryCookie(t, policy, "persistent-original", session.PersistentSession, time.Now())
		response, _, origin := originalCookieResponse(t, cookie)
		fixture, err := identitytest.NewSessionFixture(t, response, policy)
		if err != nil {
			t.Fatal(err)
		}
		result, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture})
		if err != nil {
			t.Fatal(err)
		}
		original := result.Jar.OriginalCookies()
		if len(original) != 1 || original[0].MaxAge != cookie.MaxAge || !original[0].Expires.Equal(cookie.Expires) {
			t.Fatal("persistent original expiry or Max-Age changed")
		}
		assertCookieValue(t, result.Jar, origin, cookie.Value)
	})
	t.Run("does not restart a positive Max-Age after original Expires", func(t *testing.T) {
		cookie := ordinaryCookie(t, policy, "expired-original", session.PersistentSession, time.Now().Add(-2*time.Hour))
		response, _, _ := originalCookieResponse(t, cookie)
		fixture, err := identitytest.NewSessionFixture(t, response, policy)
		if err != nil {
			t.Fatal(err)
		}
		result, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture})
		var conflict identity.ConflictError
		if !errors.As(err, &conflict) || len(result.Jar.OriginalCookies()) != 0 {
			t.Fatal("expired original session acquired a fresh cookie TTL")
		}
	})
}

func TestIdentitytestCookiesRetainsExplicitStrictSameSiteSelection(t *testing.T) {
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-strict", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	cookie := ordinaryCookie(t, policy, "strict-original", session.BrowserSession, time.Now())
	response, _, origin := originalCookieResponse(t, cookie)
	fixture, err := identitytest.NewSessionFixture(t, response, policy)
	if err != nil {
		t.Fatal(err)
	}
	result, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture})
	if err != nil {
		t.Fatal(err)
	}
	if result.Jar.OriginalCookies()[0].SameSite != http.SameSiteStrictMode {
		t.Fatal("explicit native Strict profile was weakened")
	}
	assertCookieValue(t, result.Jar, origin, cookie.Value)
}

func TestNewSessionFixtureRejectsUnselectedAndMalformedResponses(t *testing.T) {
	policy := ordinaryPolicy(t)
	cookie := ordinaryCookie(t, policy, "rejected-original", session.BrowserSession, time.Now())
	response, _, _ := originalCookieResponse(t, cookie)
	tests := []struct {
		name   string
		change func(*http.Response)
	}{
		{"not successful", func(r *http.Response) { r.StatusCode = http.StatusUnauthorized }},
		{"no request", func(r *http.Response) { r.Request = nil }},
		{"no TLS", func(r *http.Response) { r.TLS = nil }},
		{"HTTP", func(r *http.Response) { r.Request.URL.Scheme = "http" }},
		{"no URL", func(r *http.Response) { r.Request.URL = nil }},
		{"userinfo", func(r *http.Response) { r.Request.URL.User = url.User("unselected") }},
		{"no cookie", func(r *http.Response) { r.Header.Del("Set-Cookie") }},
		{"more than one original", func(r *http.Response) { r.Header.Add("Set-Cookie", cookie.String()) }},
		{"too many cookies", func(r *http.Response) {
			for range 16 {
				r.Header.Add("Set-Cookie", cookie.String())
			}
		}},
		{"malformed cookie", func(r *http.Response) { r.Header.Set("Set-Cookie", "=invalid") }},
		{"unselected name", func(r *http.Response) {
			c := cookie
			c.Name = "__Host-account-set"
			r.Header.Set("Set-Cookie", c.String())
		}},
		{"foreign domain", func(r *http.Response) {
			c := cookie
			c.Domain = "127.0.0.1"
			r.Header.Set("Set-Cookie", c.String())
		}},
		{"unselected path", func(r *http.Response) {
			c := cookie
			c.Path = "/v1"
			r.Header.Set("Set-Cookie", c.String())
		}},
		{"not secure", func(r *http.Response) {
			c := cookie
			c.Secure = false
			r.Header.Set("Set-Cookie", c.String())
		}},
		{"not HttpOnly", func(r *http.Response) {
			c := cookie
			c.HttpOnly = false
			r.Header.Set("Set-Cookie", c.String())
		}},
		{"unselected SameSite", func(r *http.Response) {
			c := cookie
			c.SameSite = http.SameSiteNoneMode
			r.Header.Set("Set-Cookie", c.String())
		}},
		{"partitioned", func(r *http.Response) {
			c := cookie
			c.Partitioned = true
			r.Header.Set("Set-Cookie", c.String())
		}},
		{"unknown attributes", func(r *http.Response) { r.Header.Set("Set-Cookie", cookie.String()+"; Unknown=attribute") }},
		{"empty credential", func(r *http.Response) {
			c := cookie
			c.Value = ""
			r.Header.Set("Set-Cookie", c.String())
		}},
		{"oversized value", func(r *http.Response) {
			c := cookie
			c.Value = strings.Repeat("x", 8193)
			r.Header.Set("Set-Cookie", c.String())
		}},
		{"oversized raw header", func(r *http.Response) { r.Header.Set("Set-Cookie", strings.Repeat("x", 16384)) }},
		{"deletion is not a session", func(r *http.Response) {
			c, err := policy.DeletionAttributes()
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Set-Cookie", c.String())
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := *response
			candidate.Header = response.Header.Clone()
			request := *response.Request
			requestURL := *response.Request.URL
			request.URL = &requestURL
			candidate.Request = &request
			test.change(&candidate)
			fixture, err := identitytest.NewSessionFixture(t, &candidate, policy)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) {
				t.Fatal("unselected response did not fail with redacted input error")
			}
			if out, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture}); err == nil || len(out.Jar.OriginalCookies()) != 0 {
				t.Fatal("failed adoption retained a usable fixture")
			}
		})
	}
	for _, makeFixture := range []func() error{
		func() error { _, err := identitytest.NewSessionFixture(nil, response, policy); return err },
		func() error {
			var owner *testing.T
			_, err := identitytest.NewSessionFixture(owner, response, policy)
			return err
		},
		func() error { _, err := identitytest.NewSessionFixture(t, nil, policy); return err },
		func() error {
			_, err := identitytest.NewSessionFixture(t, response, session.CookiePolicy{})
			return err
		},
	} {
		var invalid identity.InvalidInputError
		if err := makeFixture(); !errors.As(err, &invalid) {
			t.Fatal("missing owner, response or selected policy was accepted")
		}
	}
}

func TestIdentitytestCookiesAcceptsCatalogMaximumValueWithoutTruncation(t *testing.T) {
	policy := ordinaryPolicy(t)
	cookie := ordinaryCookie(t, policy, strings.Repeat("x", 8192), session.BrowserSession, time.Now())
	response, _, origin := originalCookieResponse(t, cookie)
	fixture, err := identitytest.NewSessionFixture(t, response, policy)
	if err != nil {
		t.Fatal(err)
	}
	result, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture})
	if err != nil {
		t.Fatal(err)
	}
	assertCookieValue(t, result.Jar, origin, cookie.Value)
}

func TestIdentitytestCookiesInvalidUpdatesFailClosed(t *testing.T) {
	policy := ordinaryPolicy(t)
	cookie := ordinaryCookie(t, policy, "bounded-original", session.BrowserSession, time.Now())
	response, _, origin := originalCookieResponse(t, cookie)
	fixture, err := identitytest.NewSessionFixture(t, response, policy)
	if err != nil {
		t.Fatal(err)
	}
	for _, updates := range [][]*http.Cookie{
		{nil},
		{&cookie, &cookie},
		{{Name: "foreign", Value: "not-selected", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}},
	} {
		result, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture})
		if err != nil {
			t.Fatal(err)
		}
		result.Jar.SetCookies(origin, updates)
		result.Jar.SetCookies(origin, []*http.Cookie{&cookie})
		if len(result.Jar.Cookies(origin)) != 0 || len(result.Jar.OriginalCookies()) != 0 {
			t.Fatal("invalid update escaped bounds or revived an inert jar")
		}
	}
}

func TestIdentitytestCookiesCancellationDeadlineAndZeroInputs(t *testing.T) {
	policy := ordinaryPolicy(t)
	cookie := ordinaryCookie(t, policy, "cancelled-original", session.BrowserSession, time.Now())
	response, _, _ := originalCookieResponse(t, cookie)
	fixture, err := identitytest.NewSessionFixture(t, response, policy)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	for _, test := range []struct {
		ctx  context.Context
		want error
	}{{cancelled, context.Canceled}, {expired, context.DeadlineExceeded}} {
		result, err := identitytest.IdentitytestCookies(test.ctx, identitytest.IdentitytestCookiesRequest{Session: fixture})
		if !errors.Is(err, test.want) || len(result.Jar.OriginalCookies()) != 0 {
			t.Fatal("cancelled operation returned credentials or wrong error")
		}
	}
	for _, input := range []struct {
		ctx context.Context
		req identitytest.IdentitytestCookiesRequest
	}{{nil, identitytest.IdentitytestCookiesRequest{Session: fixture}}, {context.Background(), identitytest.IdentitytestCookiesRequest{}}} {
		result, err := identitytest.IdentitytestCookies(input.ctx, input.req)
		var invalid identity.InvalidInputError
		if !errors.As(err, &invalid) || len(result.Jar.OriginalCookies()) != 0 {
			t.Fatal("zero input was accepted")
		}
	}
	var zero identitytest.CookieJar
	zero.SetCookies(nil, []*http.Cookie{&cookie})
	if len(zero.Cookies(nil)) != 0 {
		t.Fatal("zero jar was not inert")
	}
}

func TestIdentitytestCookiesCleanupInvalidatesFixtureAndAllJarCopies(t *testing.T) {
	policy := ordinaryPolicy(t)
	cookie := ordinaryCookie(t, policy, "cleanup-original", session.BrowserSession, time.Now())
	response, _, origin := originalCookieResponse(t, cookie)
	var fixture identitytest.SessionFixture
	var first, second identitytest.CookieJar
	t.Run("owned case", func(t *testing.T) {
		var err error
		fixture, err = identitytest.NewSessionFixture(t, response, policy)
		if err != nil {
			t.Fatal(err)
		}
		out, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture})
		if err != nil {
			t.Fatal(err)
		}
		first = out.Jar
		second = first
		assertCookieValue(t, first, origin, cookie.Value)
	})
	for _, jar := range []identitytest.CookieJar{first, second} {
		jar.SetCookies(origin, []*http.Cookie{&cookie})
		if len(jar.Cookies(origin)) != 0 || len(jar.OriginalCookies()) != 0 {
			t.Fatal("test cleanup left credentials accessible through a copied jar")
		}
	}
	result, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture})
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || len(result.Jar.OriginalCookies()) != 0 {
		t.Fatal("test cleanup allowed a new jar from a closed fixture")
	}
}

func TestIdentitytestCookiesParallelCasesHaveNoSharedJar(t *testing.T) {
	for i := range 4 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			policy := ordinaryPolicy(t)
			cookie := ordinaryCookie(t, policy, "parallel-case-"+strconv.Itoa(i), session.BrowserSession, time.Now())
			response, _, origin := originalCookieResponse(t, cookie)
			fixture, err := identitytest.NewSessionFixture(t, response, policy)
			if err != nil {
				t.Fatal(err)
			}
			result, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture})
			if err != nil {
				t.Fatal(err)
			}
			assertCookieValue(t, result.Jar, origin, cookie.Value)
		})
	}
}

func TestIdentitytestCookiesConcurrentJarAccessKeepsCredentialCustody(t *testing.T) {
	policy := ordinaryPolicy(t)
	cookie := ordinaryCookie(t, policy, "concurrent-original", session.BrowserSession, time.Now())
	response, _, origin := originalCookieResponse(t, cookie)
	fixture, err := identitytest.NewSessionFixture(t, response, policy)
	if err != nil {
		t.Fatal(err)
	}
	result, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture})
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	for range 4 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range 32 {
				result.Jar.SetCookies(origin, []*http.Cookie{&cookie})
				current := result.Jar.Cookies(origin)
				original := result.Jar.OriginalCookies()
				if len(current) != 1 || current[0].Value != cookie.Value || len(original) != 1 || original[0].Value != cookie.Value {
					t.Error("concurrent access changed original credential custody")
					return
				}
			}
		}()
	}
	workers.Wait()
}

func TestIdentitytestCookiesFormattingIsRedacted(t *testing.T) {
	policy := ordinaryPolicy(t)
	cookie := ordinaryCookie(t, policy, "do-not-format-original-credential", session.BrowserSession, time.Now())
	response, _, _ := originalCookieResponse(t, cookie)
	fixture, err := identitytest.NewSessionFixture(t, response, policy)
	if err != nil {
		t.Fatal(err)
	}
	result, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: fixture})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{fixture, result.Jar, identitytest.IdentitytestCookiesRequest{Session: fixture}, result} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			formatted := fmt.Sprintf(format, value)
			if strings.Contains(formatted, cookie.Value) || !strings.Contains(formatted, "REDACTED") {
				t.Fatal("formatting disclosed a credential or lost its redaction marker")
			}
		}
	}
}

func ordinaryPolicy(t *testing.T) session.CookiePolicy {
	t.Helper()
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func ordinaryCookie(t *testing.T, policy session.CookiePolicy, value string, choice session.RememberChoice, issuedAt time.Time) http.Cookie {
	t.Helper()
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: choice, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	// Whole seconds match the native persistent HTTP representation exactly.
	issuedAt = issuedAt.UTC().Truncate(time.Second)
	cookie, err := policy.Attributes(remember, issuedAt, issuedAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	cookie.Value = value
	return cookie
}

// This TLS server proves cookie custody, not authentication. The primary's
// separate Reference/password integration must adopt its genuine original
// committed signin response and prove /v1/session/get with the returned jar.
func originalCookieResponse(t *testing.T, cookie http.Cookie) (*http.Response, *http.Client, *url.URL) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/echo" {
			got, err := r.Cookie(cookie.Name)
			if err == nil && got.Value == cookie.Value && len(r.Cookies()) == 1 {
				w.Header().Set("X-Test-Original-Cookie", "present")
			}
			return
		}
		http.SetCookie(w, &cookie)
	}))
	t.Cleanup(server.Close)
	client := server.Client()
	t.Cleanup(client.CloseIdleConnections)
	response, err := client.Get(server.URL + "/original")
	if err != nil {
		t.Fatal("obtain original TLS cookie response", err)
	}
	if err := response.Body.Close(); err != nil {
		t.Fatal("close original response body", err)
	}
	origin, err := url.Parse(server.URL + "/")
	if err != nil {
		t.Fatal("parse test origin", err)
	}
	return response, client, origin
}

func assertCookieValue(t *testing.T, jar identitytest.CookieJar, u *url.URL, want string) {
	t.Helper()
	cookies := jar.Cookies(u)
	if len(cookies) != 1 || cookies[0].Value != want {
		t.Fatal("selected jar lost exact original credential custody")
	}
}
