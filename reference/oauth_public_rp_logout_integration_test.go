//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	rp "github.com/coreos/go-oidc/v3/oidc"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestReferencePostgresManagedPublicRPLogoutHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthPublicOIDCLogout: true})
}

func TestReferencePostgresManagedPublicRPLogoutStartup(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	f := newLiveStoresProfile(t, ctx, false, true)
	c, deps, _ := otpGraphConfiguration(t, f.config)
	deps.PostgreSQL = f.pool
	configureReferencePreAuth(t, &c)
	configureReferenceSignin(t, &c)
	network := httptest.NewUnstartedServer(nil)
	t.Cleanup(network.Close)
	origin := "https://" + network.Listener.Addr().String()
	c.OTP.PreAuth.Origin = origin
	c.HTTPRate = &reference.HTTPRateConfiguration{Namespace: "reference-public-rp-logout", IdentifierKey: [32]byte{1}, MaximumDuration: time.Second, Timeout: 500 * time.Millisecond, LockTimeout: 250 * time.Millisecond, RollbackTimeout: 250 * time.Millisecond}
	deviceKey, err := session.NewBrowserDeviceKey(1, bytes.Repeat([]byte{107}, 32))
	if err != nil {
		t.Fatal(err)
	}
	deviceCookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_device", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	c.HTTPPreAuth = &reference.HTTPPreAuthConfiguration{
		Lifetime: session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute},
		Device:   &session.BrowserDeviceConfig{Namespace: "reference-public-rp-logout", Keys: []session.BrowserDeviceKey{deviceKey}, ActiveVersion: 1, Lifetime: 24 * time.Hour, Cookie: deviceCookie},
	}
	configureReferencePasswordResetPolicy(t, &c, origin, f.pool, 3, true, false, false)
	configureReferenceRegistration(t, &c, origin, &referenceConfidentialOIDCPolicy{})
	signin := c.PasswordSignin.Native
	c.Session = &reference.SessionConfiguration{
		Native: sessionpg.SignOutServiceConfig{
			Execution:  sessionpg.IssueExecutorConfig{Repository: signin.Session, Profile: sessionpg.IssueAdmissionConfig(signin.Profile), Coordinator: signin.Coordinator, Authorization: c.OTP.RequestKeys.Policy.Authorization, Clock: clock.System{}, PolicyID: "session-signout", PolicyVersion: 9, AuditRetentionVersion: 1},
			Validation: session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: signin.Profile.Audience, MaximumDuration: 2 * time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{signin.Issuance.LookupKey}},
			Cookie:     signin.Issuance.Cookie, MaximumDuration: 3 * time.Second,
		},
		CSRFKeys: []session.CSRFKey{signin.CSRFKey},
	}
	c.HTTPSession = &reference.HTTPSessionConfiguration{Transport: session.CredentialCookie, TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)}, RateNamespace: "reference-public-rp-session", EmergencyMaximumKeys: 128,
		Degraded: func(context.Context, identityhttp.SafeRateEvent) error {
			t.Error("unexpected shared rate degradation")
			return nil
		},
	}
	logout := configureReferencePublicRPLogout(t, &c, origin)
	selectDurableReferenceAdmission(&c)
	stores, err := reference.ComposeStoresWithOAuthPublicOIDCLogout(c, deps, logout)
	if err != nil {
		var invalid identity.InvalidInputError
		if errors.As(err, &invalid) {
			t.Fatal("managed public issuer RP logout startup rejected current public configuration", invalid.Field)
		}
		t.Fatal("managed public issuer RP logout startup failed", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := stores.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
}

func configureReferencePublicRPLogout(t *testing.T, c *reference.StoreConfiguration, origin string) reference.OAuthPublicOIDCLogoutConfiguration {
	t.Helper()
	configureReferenceConfidentialOIDC(t, c, origin)
	logout := configureReferenceConfidentialOIDCLogout(t, c)
	public := reference.OAuthPublicOIDCConfiguration(*c.OAuthConfidentialOIDC)
	public.Protocol.ManagedClients.PublicClients = true
	public.Protocol.ManagedClients.PublicOIDC = true
	public.Protocol.ManagedClients.ConfidentialOIDC = false
	transport := reference.HTTPOAuthPublicOIDCConfiguration(*c.HTTPOAuthConfidentialOIDC)
	c.OAuthPublicOIDC, c.HTTPOAuthPublicOIDC = &public, &transport
	c.OAuthConfidentialOIDC, c.HTTPOAuthConfidentialOIDC = nil, nil
	return logout
}

type referencePublicRPLogoutGrant struct {
	id, access, refresh string
	validUntil          time.Time
}

// The shared signup fixture supplies the mounted public issuer, real password
// session and manager admission. No configuration or native state is substituted
// here: both public grants are issued and observed through the actual HTTPS API.
func proveReferencePublicRPLogoutHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, selected reference.OAuthPublicOIDCLogoutConfiguration,
	features reference.FeatureSet, client *http.Client, origin string, cookies []*http.Cookie, csrf string,
	fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool,
) {
	t.Helper()
	if c.OAuthPublicOIDC == nil || c.HTTPOAuthPublicOIDC == nil || c.OAuthConfidentialOIDC != nil || fresh == nil || readSession == nil {
		t.Fatal("public RP logout requires the selected mounted public issuer and genuine signin fixture")
	}
	credentialScope, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	csrfScope, err := selected.CSRFCookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	call := func(method, path, contentType, body, requestOrigin string, browserCookies []*http.Cookie, bearer string, want int) (*http.Response, []byte) {
		t.Helper()
		var payload io.Reader
		if body != "" {
			payload = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, origin+path, payload)
		if err != nil {
			t.Fatal("construct public RP logout HTTPS request")
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if requestOrigin != "" {
			req.Header.Set("Origin", requestOrigin)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		for _, cookie := range browserCookies {
			req.AddCookie(cookie)
		}
		if path == "/oauth2/continue" {
			for _, cookie := range browserCookies {
				if cookie.Name == csrfScope.Name {
					req.Header.Set("X-CSRF-Token", cookie.Value)
				}
			}
		}
		response, err := browser.Do(req)
		if err != nil {
			t.Fatal("public RP logout HTTPS request failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 16384 || response.StatusCode != want || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatalf("%s %s: got status %d; want %d with bounded verified HTTPS response", method, req.URL.Path, response.StatusCode, want)
		}
		return response, wire
	}
	_, metadata := call(http.MethodGet, "/.well-known/openid-configuration", "", "", "", nil, "", http.StatusOK)
	var discovery struct {
		EndSessionEndpoint string `json:"end_session_endpoint"`
	}
	if json.Unmarshal(metadata, &discovery) != nil || discovery.EndSessionEndpoint != origin+"/oauth2/end-session" {
		t.Fatal("mounted public issuer did not advertise its exact RP logout endpoint")
	}
	credential := func(cookies []*http.Cookie) string {
		t.Helper()
		var token string
		for _, cookie := range cookies {
			if cookie.Name != credentialScope.Name {
				continue
			}
			if token != "" || cookie.Value == "" || !cookie.HttpOnly || !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode {
				t.Fatal("public RP logout lacks the original host-only Lax password credential")
			}
			token = cookie.Value
		}
		if token == "" {
			t.Fatal("public RP logout lacks a genuine password session")
		}
		return token
	}
	originalSession := credential(cookies)
	siblingCookies, siblingCSRF := fresh()
	if credential(siblingCookies) == originalSession || csrf == "" || siblingCSRF == "" || !readSession(cookies) || !readSession(siblingCookies) {
		t.Fatal("public RP logout requires distinct active genuine password sessions")
	}
	for _, browserSession := range []struct {
		cookies []*http.Cookie
		csrf    string
	}{{cookies, csrf}, {siblingCookies, siblingCSRF}} {
		found := false
		for _, cookie := range browserSession.cookies {
			if cookie.Name != csrfScope.Name {
				continue
			}
			if found || cookie.Value != browserSession.csrf || cookie.HttpOnly || !cookie.Secure || cookie.Domain != "" || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode {
				t.Fatal("public RP logout requires the original readable host-only Lax synchronizer")
			}
			found = true
		}
		if !found {
			t.Fatal("public RP logout lacks the genuine synchronizer cookie")
		}
	}
	admin, err := features.OAuthPublicOIDCAdministration()
	if err != nil {
		t.Fatal("public issuer administration unavailable", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := admin.InstallSigningKey(ctx, "reference-public-rp-logout", key); err != nil {
		t.Fatal("install public issuer signing key", err)
	}
	call(http.MethodGet, "/.well-known/jwks.json", "", "", "", nil, "", http.StatusOK)
	if err := admin.ActivateSigningKey(ctx, "reference-public-rp-logout"); err != nil {
		t.Fatal("activate published public issuer signing key", err)
	}
	originalCSRF, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal("public RP logout lacks the original synchronizer")
	}
	requestKey, err := identity.NewIdempotencyKey([]byte("reference-public-rp-logout-client"))
	if err != nil {
		t.Fatal(err)
	}
	created, err := admin.CreateClient(ctx, oauth.ClientManagementRequest{
		Owner: c.OAuthPublicOIDC.Protocol.ManagedClients.Owner, TenantID: otpTenant, Public: true,
		Session: auth.NewBearerCredential(originalSession), CSRF: originalCSRF, Origin: origin, Network: "127.0.0.1",
		RequestKey: requestKey, Redirects: []string{referenceOIDCRedirect}, Scopes: []string{"openid"}, PostLogoutRedirects: []string{referenceOIDCPostLogoutRedirect},
	})
	if err != nil || created.Completion.Outcome != identity.CommitOutcomeCommitted || !created.Client.Public || created.Client.AuthenticationMethod != "none" || created.Secret != (oauth.Token{}) {
		t.Fatal("managed public RP registration did not commit without secret custody", err)
	}
	clientID := created.Client.ID
	rpCtx := rp.ClientContext(ctx, &browser)
	provider, err := rp.NewProvider(rpCtx, origin)
	if err != nil {
		t.Fatal("independent RP could not discover mounted public issuer")
	}
	issue := func(label string, browserCookies []*http.Cookie) referencePublicRPLogoutGrant {
		t.Helper()
		verifier := strings.Repeat("a", 43)
		challenge, err := oauth.S256Challenge(verifier)
		if err != nil {
			t.Fatal(err)
		}
		query := url.Values{"response_type": {"code"}, "scope": {"openid"}, "client_id": {clientID}, "redirect_uri": {referenceOIDCRedirect},
			"resource": {c.OAuthPublicOIDC.Protocol.Resource}, "state": {label}, "nonce": {label}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}, "prompt": {"consent"}}
		_, wire := call(http.MethodGet, "/oauth2/authorize?"+query.Encode(), "", "", "", browserCookies, "", http.StatusOK)
		var interaction struct{ Outcome, Continuation string }
		if json.Unmarshal(wire, &interaction) != nil || interaction.Outcome != "consent_required" || interaction.Continuation == "" {
			t.Fatal("public RP did not receive genuine guarded consent")
		}
		approval, err := json.Marshal(map[string]any{"client_id": clientID, "continuation": interaction.Continuation, "approve": true})
		if err != nil {
			t.Fatal(err)
		}
		response, wire := call(http.MethodPost, "/oauth2/continue", "application/json", string(approval), origin, browserCookies, "", http.StatusSeeOther)
		location, err := url.Parse(response.Header.Get("Location"))
		if err != nil || len(wire) != 0 || location.Scheme+"://"+location.Host+location.Path != referenceOIDCRedirect || location.Query().Get("state") != label || location.Query().Get("iss") != origin || location.Query().Get("code") == "" {
			t.Fatal("public RP code did not return the exact original callback and state")
		}
		form := url.Values{"grant_type": {"authorization_code"}, "client_id": {clientID}, "code": {location.Query().Get("code")}, "redirect_uri": {referenceOIDCRedirect}, "code_verifier": {verifier}}
		started := time.Now()
		_, wire = call(http.MethodPost, "/oauth2/token", "application/x-www-form-urlencoded", form.Encode(), "", nil, "", http.StatusOK)
		var issued struct {
			ID      string `json:"id_token"`
			Access  string `json:"access_token"`
			Refresh string `json:"refresh_token"`
			Expires int64  `json:"expires_in"`
		}
		if json.Unmarshal(wire, &issued) != nil || issued.ID == "" || issued.Access == "" || issued.Refresh == "" || issued.Expires <= 0 || issued.Expires > int64(c.OAuthPublicOIDC.Protocol.AccessTTL/time.Second) {
			t.Fatal("secretless S256 public exchange did not issue bounded live original credentials")
		}
		verified, err := provider.Verifier(&rp.Config{ClientID: clientID}).Verify(rpCtx, issued.ID)
		if err != nil || verified.Subject == "" || verified.Nonce != label {
			t.Fatal("independent RP could not verify the exact issued logout hint")
		}
		return referencePublicRPLogoutGrant{issued.ID, issued.Access, issued.Refresh, started.Add(time.Duration(issued.Expires) * time.Second)}
	}
	target := issue("public-rp-original", cookies)
	sibling := issue("public-rp-sibling", siblingCookies)
	assertGrant := func(grant referencePublicRPLogoutGrant, alive bool) {
		t.Helper()
		if !time.Now().Before(grant.validUntil) {
			t.Fatal("public RP grant expired before its revocation state could be established")
		}
		status := http.StatusUnauthorized
		if alive {
			status = http.StatusOK
		}
		_, wire := call(http.MethodGet, "/oauth2/userinfo", "", "", "", nil, grant.access, status)
		var fields map[string]json.RawMessage
		if json.Unmarshal(wire, &fields) != nil {
			t.Fatal("public RP grant status lost native JSON projection")
		}
		if alive {
			var subject string
			if len(fields) != 1 || json.Unmarshal(fields["sub"], &subject) != nil || subject == "" {
				t.Fatal("live public RP grant omitted its genuine default subject")
			}
		} else if fields["sub"] != nil {
			t.Fatal("revoked public RP grant disclosed subject authority")
		}
	}
	assertActive := func() {
		t.Helper()
		if !readSession(cookies) || !readSession(siblingCookies) {
			t.Fatal("unconfirmed RP logout changed a genuine password session")
		}
		assertGrant(target, true)
		assertGrant(sibling, true)
	}
	assertActive()
	const state = "public-rp-logout-state"
	parameters := url.Values{"id_token_hint": {target.id}, "client_id": {clientID}, "post_logout_redirect_uri": {referenceOIDCPostLogoutRedirect}, "state": {state}}
	var landing string
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		path, contentType, body, requestOrigin := "/oauth2/end-session", "", "", ""
		var arrivalCookies []*http.Cookie
		if method == http.MethodPost {
			contentType, body, requestOrigin = "application/x-www-form-urlencoded", parameters.Encode(), "https://rp.example"
		} else {
			path += "?" + parameters.Encode()
			arrivalCookies = cookies
		}
		response, _ := call(method, path, contentType, body, requestOrigin, arrivalCookies, "", http.StatusSeeOther)
		location, err := url.Parse(response.Header.Get("Location"))
		if err != nil || location.IsAbs() || location.Host != "" || location.Path != "/oauth2/end-session" || location.Fragment != "" || len(location.Query()) != 1 || len(location.Query()["continue"]) != 1 || location.Query().Get("continue") == "" || strings.Contains(location.String(), target.id) || len(response.Cookies()) != 0 {
			t.Fatal("public RP arrival did not select only opaque issuer-local confirmation")
		}
		assertActive()
		landing = location.String()
	}
	response, wire := call(http.MethodGet, landing, "", "", "", cookies, "", http.StatusOK)
	if len(response.Cookies()) != 0 || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/html") {
		t.Fatal("public RP local landing did not preserve nonmutating HTML confirmation")
	}
	form := referenceOIDCLogoutConfirmation(t, wire, origin)
	landingURL, err := url.Parse(landing)
	if err != nil || form.Get("continuation") != landingURL.Query().Get("continue") || form.Get("csrf") != csrf {
		t.Fatal("public RP confirmation replaced original continuation or synchronizer")
	}
	assertActive()
	response, _ = call(http.MethodPost, "/oauth2/end-session/continue", "application/x-www-form-urlencoded", form.Encode(), origin, cookies, "", http.StatusSeeOther)
	expected, err := url.Parse(referenceOIDCPostLogoutRedirect)
	if err != nil {
		t.Fatal(err)
	}
	expected.RawQuery = url.Values{"state": {state}}.Encode()
	if response.Header.Get("Location") != expected.String() || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("confirmed public RP logout lost exact registered redirect or original state")
	}
	deletions := map[string]http.Cookie{credentialScope.Name: credentialScope, csrfScope.Name: csrfScope}
	if len(response.Cookies()) != len(deletions) {
		t.Fatal("confirmed public RP logout did not expire exactly the selected browser cookies")
	}
	for _, cookie := range response.Cookies() {
		want, ok := deletions[cookie.Name]
		if !ok || cookie.Value != "" || cookie.MaxAge != want.MaxAge || !cookie.Expires.Equal(want.Expires) || cookie.Path != want.Path || cookie.Domain != want.Domain || cookie.Secure != want.Secure || cookie.HttpOnly != want.HttpOnly || cookie.SameSite != want.SameSite || cookie.Partitioned {
			t.Fatal("confirmed public RP logout failed to expire the original cookie scope")
		}
		delete(deletions, cookie.Name)
	}
	if readSession(cookies) || !readSession(siblingCookies) {
		t.Fatal("confirmed public RP logout did not revoke only its original password session")
	}
	assertGrant(target, false)
	assertGrant(sibling, true)
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {clientID}, "refresh_token": {target.refresh}}
	_, wire = call(http.MethodPost, "/oauth2/token", "application/x-www-form-urlencoded", refresh.Encode(), "", nil, "", http.StatusBadRequest)
	var denial struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(wire, &denial) != nil || denial.Error != "invalid_grant" {
		t.Fatal("confirmed public RP logout left original refresh grant usable")
	}
	refresh.Set("refresh_token", sibling.refresh)
	_, wire = call(http.MethodPost, "/oauth2/token", "application/x-www-form-urlencoded", refresh.Encode(), "", nil, "", http.StatusOK)
	var rotated struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
	}
	if json.Unmarshal(wire, &rotated) != nil || rotated.Access == "" || rotated.Access == sibling.access || rotated.Refresh == "" || rotated.Refresh == sibling.refresh {
		t.Fatal("confirmed public RP logout revoked the independently signed-in sibling refresh grant")
	}
}
