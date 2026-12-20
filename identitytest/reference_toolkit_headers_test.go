package identitytest_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

// These assertions run only inside the existing genuine external Reference
// consumers. They receive original public-response credentials, not synthetic
// authentication results, a signer or database mutation authority.
func assertReferenceToolkitCookieHeaders(t testing.TB, ctx context.Context, source *http.Client, origin, token, sessionID string, userID identity.UserID) {
	t.Helper()
	client := *source
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	created, err := identitytest.IdentitytestCookieCreate(t, ctx, identitytest.IdentitytestCookieCreateRequest{
		SessionToken: token, CookieProfile: identitytest.CookieProfileBrowserSession,
	})
	if err != nil || len(created.Cookies) != 1 {
		t.Fatal("native original-session cookie fixture unavailable")
	}
	headers, err := identitytest.IdentitytestCookieHeaders(t, ctx, identitytest.IdentitytestCookieHeadersRequest{
		SessionToken: token, CookieProfile: identitytest.CookieProfileBrowserSession,
	})
	if err != nil {
		t.Fatal("native original-session cookie headers unavailable")
	}
	for _, fromHeaders := range []bool{false, true} {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/session/get", nil)
		if err != nil {
			t.Fatal("native session fixture request unavailable")
		}
		if fromHeaders {
			request.Header = headers.Headers.Clone()
		} else {
			request.AddCookie(&created.Cookies[0])
		}
		response, err := client.Do(request)
		if err != nil || response == nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("native cookie fixtures did not reach verified HTTPS")
		}
		var current referenceSessionProjection
		if readReferenceConsumerJSON(response, &current) != nil || response.StatusCode != http.StatusOK || !current.Authenticated || current.Session == nil || current.Session.ID != sessionID || current.Principal == nil || current.Principal.UserID != userID || len(response.Cookies()) != 0 {
			t.Fatal("cookie fixture did not authenticate the original native session")
		}
	}
	// Raw Authorization headers are not a cookie-profile bypass. The native
	// cookie-only route must reject them even with an otherwise valid cookie.
	auth, err := identitytest.IdentitytestAuthHeaders(t, ctx, identitytest.IdentitytestAuthHeadersRequest{
		Fixture: identitytest.AuthFixture{Kind: identitytest.AuthFixtureSession, Credential: token},
	})
	if err != nil {
		t.Fatal("original-session authorization fixture unavailable")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/session/get", nil)
	if err != nil {
		t.Fatal("native mixed-profile denial request unavailable")
	}
	request.Header = auth.Headers.Clone()
	request.AddCookie(&created.Cookies[0])
	response, err := client.Do(request)
	if err != nil || response == nil {
		t.Fatal("native mixed-profile denial unavailable")
	}
	var denied referenceSessionProjection
	if readReferenceConsumerJSON(response, &denied) != nil || response.StatusCode != http.StatusBadRequest || denied.Authenticated || denied.Principal != nil || denied.Session != nil || len(response.Cookies()) != 0 {
		t.Fatal("header fixture bypassed the native selected credential profile")
	}
	t.Log("identitytest native cookie header fixtures verified")
}

func assertReferenceToolkitAuthHeaders(t testing.TB, ctx context.Context, source *http.Client, origin, bearer string) {
	t.Helper()
	client := *source
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	headers, err := identitytest.IdentitytestAuthHeaders(t, ctx, identitytest.IdentitytestAuthHeadersRequest{
		Fixture: identitytest.AuthFixture{Kind: identitytest.AuthFixtureSession, Credential: bearer},
	})
	if err != nil {
		t.Fatal("original native bearer header fixture unavailable")
	}
	for _, authenticated := range []bool{true, false} {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/organization/list?limit=1", nil)
		if err != nil {
			t.Fatal("native bearer header request unavailable")
		}
		if authenticated {
			request.Header = headers.Headers.Clone()
		}
		response, err := client.Do(request)
		if err != nil || response == nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("native bearer header request did not reach verified HTTPS")
		}
		var body struct {
			Organizations []json.RawMessage
			Error         string
		}
		if readReferenceConsumerJSON(response, &body) != nil || len(response.Cookies()) != 0 {
			t.Fatal("native bearer header result lost its bounded response contract")
		}
		if authenticated {
			if response.StatusCode != http.StatusOK || len(body.Organizations) != 1 || body.Error != "" {
				t.Fatal("original bearer header did not authorize its native organization read")
			}
		} else if response.StatusCode != http.StatusBadRequest || body.Error != "invalid_request" || len(body.Organizations) != 0 {
			t.Fatal("anonymous header fixture request disclosed native organization metadata")
		}
	}
	t.Log("identitytest native authorization header fixtures verified")
}
