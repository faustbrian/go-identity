package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const headerFixtureToken = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"

func TestIdentitytestHeaderFixturesRejectCanonicalOversizedAPIKey(t *testing.T) {
	// Forty-four unpadded base64url characters encode exactly 33 zero bytes:
	// a valid session token, but outside the native modern API-key profile.
	suffix := strings.Repeat("A", 44)
	fixture := identitytest.AuthFixture{Kind: identitytest.AuthFixtureAPIKey, Credential: "idk_" + suffix}
	result, err := identitytest.IdentitytestAuthHeaders(t, t.Context(), identitytest.IdentitytestAuthHeadersRequest{Fixture: fixture})
	if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || result.Headers != nil {
		t.Fatal("oversized canonical API-key suffix produced request authority")
	}
	if fixture.Credential != "idk_"+suffix {
		t.Fatal("API-key rejection changed the original fixture bytes")
	}
	sessionResult, err := identitytest.IdentitytestAuthHeaders(t, t.Context(), identitytest.IdentitytestAuthHeadersRequest{
		Fixture: identitytest.AuthFixture{Kind: identitytest.AuthFixtureSession, Credential: suffix},
	})
	if err != nil || sessionResult.Headers.Get("Authorization") != "Bearer "+suffix {
		t.Fatal("API-key validation narrowed the distinct native session-token profile")
	}
}

func TestIdentitytestHeaderFixturesPreserveOriginalCredentials(t *testing.T) {
	for _, kind := range []identitytest.AuthFixtureKind{identitytest.AuthFixtureSession, identitytest.AuthFixtureAPIKey} {
		credential := headerFixtureToken
		if kind == identitytest.AuthFixtureAPIKey {
			credential = "idk_" + credential
		}
		request := identitytest.IdentitytestAuthHeadersRequest{Fixture: identitytest.AuthFixture{Kind: kind, Credential: credential}}
		result, err := identitytest.IdentitytestAuthHeaders(t, t.Context(), request)
		if err != nil || len(result.Headers) != 1 || len(result.Headers.Values("Authorization")) != 1 || result.Headers.Get("Authorization") != "Bearer "+credential {
			t.Fatal("auth fixture did not retain only the original bearer credential")
		}
		result.Headers.Set("Authorization", "modified")
		next, err := identitytest.IdentitytestAuthHeaders(t, t.Context(), request)
		if err != nil || next.Headers.Get("Authorization") != "Bearer "+credential {
			t.Fatal("caller header mutation changed another fixture result")
		}
	}
	for _, profile := range []identitytest.CookieProfile{identitytest.CookieProfileReferenceDefault, identitytest.CookieProfileBrowserSession} {
		request := identitytest.IdentitytestCookieCreateRequest{SessionToken: headerFixtureToken, CookieProfile: profile}
		result, err := identitytest.IdentitytestCookieCreate(t, t.Context(), request)
		if err != nil || len(result.Cookies) != 1 {
			t.Fatal("cookie fixture did not produce its one selected native cookie")
		}
		cookie := result.Cookies[0]
		name, sameSite := "__Host-identity_session", http.SameSiteLaxMode
		if profile == identitytest.CookieProfileBrowserSession {
			name, sameSite = "__Host-session", http.SameSiteStrictMode
		}
		if cookie.Name != name || cookie.Value != headerFixtureToken || cookie.Domain != "" || cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != sameSite || cookie.MaxAge != 0 || !cookie.Expires.IsZero() || cookie.Partitioned {
			t.Fatal("cookie fixture changed the selected native host-only browser attributes")
		}
		headers, err := identitytest.IdentitytestCookieHeaders(t, t.Context(), identitytest.IdentitytestCookieHeadersRequest{SessionToken: headerFixtureToken, CookieProfile: profile})
		if err != nil || len(headers.Headers) != 1 || len(headers.Headers.Values("Cookie")) != 1 || headers.Headers.Get("Cookie") != name+"="+headerFixtureToken {
			t.Fatal("request cookie headers contained attributes or unrelated ambient authority")
		}
		result.Cookies[0].Value = "modified"
		next, err := identitytest.IdentitytestCookieCreate(t, t.Context(), request)
		if err != nil || next.Cookies[0].Value != headerFixtureToken {
			t.Fatal("caller cookie mutation changed another fixture result")
		}
	}
}

func TestIdentitytestHeaderFixturesRejectInvalidAndCancelledInputs(t *testing.T) {
	for _, fixture := range []identitytest.AuthFixture{
		{}, {Kind: identitytest.AuthFixtureKind(255), Credential: headerFixtureToken},
		{Kind: identitytest.AuthFixtureSession, Credential: "Bearer " + headerFixtureToken},
		{Kind: identitytest.AuthFixtureSession, Credential: headerFixtureToken + "\r\nX-Test: private"},
		{Kind: identitytest.AuthFixtureAPIKey, Credential: headerFixtureToken},
		{Kind: identitytest.AuthFixtureAPIKey, Credential: "idk_" + strings.Repeat("A", 8193)},
	} {
		result, err := identitytest.IdentitytestAuthHeaders(t, t.Context(), identitytest.IdentitytestAuthHeadersRequest{Fixture: fixture})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || result.Headers != nil {
			t.Fatal("invalid auth fixture produced request authority")
		}
	}
	for _, request := range []identitytest.IdentitytestCookieCreateRequest{
		{}, {SessionToken: headerFixtureToken, CookieProfile: identitytest.CookieProfile(255)},
		{SessionToken: "private-token", CookieProfile: identitytest.CookieProfileBrowserSession},
		{SessionToken: headerFixtureToken, CookieProfile: identitytest.CookieProfileBrowserSession, Domain: "example.invalid"},
	} {
		result, err := identitytest.IdentitytestCookieCreate(t, t.Context(), request)
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || result.Cookies != nil {
			t.Fatal("invalid or domain-widening cookie request produced credentials")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if result, err := identitytest.IdentitytestCookieHeaders(t, ctx, identitytest.IdentitytestCookieHeadersRequest{SessionToken: headerFixtureToken, CookieProfile: identitytest.CookieProfileBrowserSession}); !errors.Is(err, context.Canceled) || result.Headers != nil {
		t.Fatal("cancelled fixture disclosed credentials")
	}
	if result, err := identitytest.IdentitytestCookieCreate(nil, t.Context(), identitytest.IdentitytestCookieCreateRequest{SessionToken: headerFixtureToken, CookieProfile: identitytest.CookieProfileBrowserSession}); err == nil || result.Cookies != nil {
		t.Fatal("cookie fixture accepted an absent test owner")
	}
}

func TestIdentitytestHeaderFixturesRedactAndCleanOwnedResults(t *testing.T) {
	var headers http.Header
	var cookies []http.Cookie
	t.Run("owner", func(t *testing.T) {
		request := identitytest.IdentitytestAuthHeadersRequest{Fixture: identitytest.AuthFixture{Kind: identitytest.AuthFixtureSession, Credential: headerFixtureToken}}
		result, err := identitytest.IdentitytestAuthHeaders(t, t.Context(), request)
		if err != nil {
			t.Fatal("valid auth fixture rejected")
		}
		created, err := identitytest.IdentitytestCookieCreate(t, t.Context(), identitytest.IdentitytestCookieCreateRequest{SessionToken: headerFixtureToken, CookieProfile: identitytest.CookieProfileBrowserSession})
		if err != nil {
			t.Fatal("valid cookie fixture rejected")
		}
		headers, cookies = result.Headers, created.Cookies
		for _, value := range []any{request.Fixture, request, result, created,
			identitytest.IdentitytestCookieCreateRequest{SessionToken: headerFixtureToken},
			identitytest.IdentitytestCookieHeadersRequest{SessionToken: headerFixtureToken},
		} {
			if strings.Contains(fmt.Sprintf("%v %+v %#v", value, value, value), headerFixtureToken) {
				t.Fatal("fixture formatting disclosed original credentials")
			}
			if _, err := json.Marshal(value); err == nil {
				t.Fatal("fixture permitted implicit credential export")
			}
		}
	})
	if len(headers) != 0 || len(cookies) != 1 || !reflect.DeepEqual(cookies[0], http.Cookie{}) {
		t.Fatal("test cleanup did not purge helper-owned result collections")
	}
}
