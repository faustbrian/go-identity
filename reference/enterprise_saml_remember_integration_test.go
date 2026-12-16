//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestReferencePostgresEnterpriseSAMLRememberJourney(t *testing.T) {
	for _, remember := range []bool{false, true} {
		t.Run("remember="+strconv.FormatBool(remember), func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, organization: true, enterpriseSAML: true,
				enterpriseSAMLRemember: &referenceSAMLRememberFixture{remember: remember},
			})
		})
	}
}

type referenceSAMLRememberFixture struct{ remember bool }

func (f *referenceSAMLRememberFixture) configure(c *reference.StoreConfiguration) {
	// An opposite default proves that the explicit public choice survives the
	// SAML continuation. Above 24h also exposes the browser-only lifetime cap.
	defaultChoice := session.PersistentSession
	if f.remember {
		defaultChoice = session.BrowserSession
	}
	c.HTTPEnterpriseSAML.Lifetime = session.LifetimeConfig{
		Default: defaultChoice, AbsoluteTTL: 72 * time.Hour, IdleTTL: 6 * time.Hour,
		RefreshAfter: time.Hour, FreshFor: time.Hour,
	}
}

func (f *referenceSAMLRememberFixture) prove(t *testing.T, ctx context.Context, base *http.Client, origin string,
	policy *reference.HTTPEnterpriseSAMLConfiguration, selected enterpriseProvisioned, idp referenceSAMLIdPFixture) {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *base
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	do := func(method, path string, body io.Reader, decorate func(*http.Request)) *http.Response {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, origin+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if decorate != nil {
			decorate(request)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("SAML remember journey HTTPS request failed", err)
		}
		t.Cleanup(func() { _ = response.Body.Close() })
		return response
	}
	providerPath := "/saml2/" + string(selected.provider)
	acsPath, metadataPath := providerPath+"/acs", providerPath+"/metadata"
	certificate := referenceSAMLMetadataCertificate(t, do(http.MethodGet, metadataPath, nil, nil),
		origin+metadataPath, origin+acsPath, "", idp.certificateDER)
	start := do(http.MethodGet, providerPath+"/login?remember="+strconv.FormatBool(f.remember), nil, func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		r.Header.Set("Sec-Fetch-Dest", "document")
	})
	location := start.Header.Get("Location")
	if start.StatusCode != http.StatusSeeOther || !strings.HasPrefix(location, policy.AuthorizationEndpoint+"?") {
		t.Fatal("explicit remember choice did not start the signed SAML Redirect", start.StatusCode)
	}
	correlation := start.Cookies()
	if len(correlation) != 1 || correlation[0].Name != "__Secure-identity_frontchannel" || correlation[0].Path != acsPath ||
		correlation[0].SameSite != http.SameSiteNoneMode || !correlation[0].Secure || !correlation[0].HttpOnly ||
		correlation[0].Domain != "" || correlation[0].MaxAge <= 0 || correlation[0].MaxAge > 300 {
		t.Fatal("explicit remember choice changed the bounded exact-ACS correlation cookie")
	}
	requestID, spEntity, relay := originalReferenceSAMLRequest(t, location, origin+acsPath)
	if spEntity != origin+metadataPath {
		t.Fatal("remember journey AuthnRequest issuer differs from published metadata")
	}
	verifyReferenceSAMLRedirectSignature(t, certificate, location)
	encoded := idp.signedPOSTResponse(t, referenceSAMLResponseInput{
		RequestID: requestID, Issuer: referenceSAMLIdPEntity, Audience: spEntity, ACS: origin + acsPath,
		NameID: enterpriseProviderSubject, ResponseID: "_reference_remember_response", AssertionID: "_reference_remember_assertion", Now: time.Now().UTC(),
	})
	form := url.Values{"SAMLResponse": {encoded}, "RelayState": {relay}}.Encode()
	callback := do(http.MethodPost, acsPath, strings.NewReader(form), func(r *http.Request) {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", string(policy.IdentityProviderOrigin))
	})
	if callback.StatusCode != http.StatusSeeOther || callback.Header.Get("Location") != policy.SuccessCallback || len(callback.Cookies()) != 3 {
		t.Fatal("signed remember callback did not deliver the normal browser session", callback.StatusCode)
	}
	var credential, csrf *http.Cookie
	for _, cookie := range callback.Cookies() {
		if cookie.Name == correlation[0].Name {
			if cookie.Path != acsPath || cookie.MaxAge >= 0 || cookie.SameSite != http.SameSiteNoneMode || !cookie.Secure || !cookie.HttpOnly {
				t.Fatal("remember callback did not clear the dedicated correlation cookie")
			}
			continue
		}
		if !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode || cookie.Value == "" {
			t.Fatal("remember callback changed the normal Lax cookie boundary")
		}
		if cookie.HttpOnly {
			credential = cookie
		} else if cookie.Name == "__Host-identity_csrf" {
			csrf = cookie
		}
	}
	if credential == nil || csrf == nil {
		t.Fatal("remember callback omitted separate session and CSRF cookies")
	}
	read := func(want bool) sessionhttp.GetResponse {
		t.Helper()
		response := do(http.MethodGet, "/v1/session/get", nil, nil)
		defer response.Body.Close()
		var result sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(&result) != nil || result.Authenticated != want {
			t.Fatal("normal session read did not report the expected remember session state", response.StatusCode)
		}
		if want && (result.Session == nil || result.Principal == nil || result.Principal.UserID != selected.user || result.Principal.TenantID != otpTenant) {
			t.Fatal("remember session did not authenticate the exact linked tenant user")
		}
		return result
	}
	public := read(true)
	wantAbsolute := 24 * time.Hour
	if f.remember {
		wantAbsolute = 72 * time.Hour
	}
	if public.Session.AbsoluteExpiresAt.Sub(public.Session.IssuedAt) != wantAbsolute ||
		public.Session.ExpiresAt.Sub(public.Session.LastActivityAt) != 6*time.Hour {
		t.Fatal("explicit remember choice did not retain the selected absolute and idle lifetimes")
	}
	for _, cookie := range []*http.Cookie{credential, csrf} {
		if !f.remember {
			if cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
				t.Fatal("explicit browser-only SAML session received persistent transport")
			}
			continue
		}
		// CookiePolicy rounds the remaining absolute lifetime down to seconds;
		// it must not substitute the shorter server-side idle expiry.
		remaining := public.Session.AbsoluteExpiresAt.Sub(cookie.Expires)
		if cookie.MaxAge <= int((wantAbsolute-time.Minute)/time.Second) || cookie.MaxAge > int(wantAbsolute/time.Second) || remaining < 0 || remaining >= 2*time.Second {
			t.Fatal("persistent SAML cookie did not retain the authoritative absolute deadline")
		}
	}
	logout := do(http.MethodPost, "/v1/session/signout", strings.NewReader(`{}`), func(r *http.Request) {
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", csrf.Value)
	})
	if logout.StatusCode != http.StatusOK || len(logout.Cookies()) != 2 {
		t.Fatal("remember session logout did not clear the normal cookies", logout.StatusCode)
	}
	for _, cookie := range logout.Cookies() {
		if cookie.MaxAge >= 0 || cookie.Path != "/" || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode ||
			cookie.Name != credential.Name && cookie.Name != csrf.Name {
			t.Fatal("remember session logout changed the delivered cookie boundary")
		}
	}
	appURL, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(appURL, []*http.Cookie{credential})
	read(false)
}
