//go:build integration

package reference_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/xml"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	proofauth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfahttp "github.com/faustbrian/go-identity/http/mfa"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

const referenceOIDCPostLogoutRedirect = "https://rp.example/logout/callback"

// referenceOIDCLogoutCSRFCookie is the readable synchronizer cookie RP logout
// selects; sign-in and MFA completion deliver it beside the session cookie.
const referenceOIDCLogoutCSRFCookie = "__Host-reference_oidc_csrf"

// referenceSessionCookies drops the RP-logout synchronizer cookie, so journeys
// that count or index the issued session cookies see only those.
func referenceSessionCookies(cookies []*http.Cookie) []*http.Cookie {
	var kept []*http.Cookie
	for _, cookie := range cookies {
		if cookie.Name != referenceOIDCLogoutCSRFCookie {
			kept = append(kept, cookie)
		}
	}
	return kept
}

func TestReferencePostgresManagedConfidentialOIDCLogoutHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthConfidentialOIDCLogout: true,
	})
}

// The password/TOTP issuer proofs share one graph composition and run as
// three separate tests, so one gap cannot hide the next.

// TestReferencePostgresManagedConfidentialOIDCPasswordTOTPLogoutHTTPS proves a
// genuine password/TOTP session authorizes, exchanges and refreshes with amr
// mfa otp pwd and ends through RP-initiated logout while a second
// password/TOTP session stays signed in, and that neither a recovery-code nor
// a pending-MFA browser can end that second session with its hint.
func TestReferencePostgresManagedConfidentialOIDCPasswordTOTPLogoutHTTPS(t *testing.T) {
	proveReferenceOIDCPasswordTOTP(t, "logout")
}

// TestReferencePostgresManagedConfidentialOIDCPasswordTOTPRefusalsHTTPS proves
// a browser awaiting its second factor and a recovery-code-completed session
// both get login_required at authorize.
func TestReferencePostgresManagedConfidentialOIDCPasswordTOTPRefusalsHTTPS(t *testing.T) {
	proveReferenceOIDCPasswordTOTP(t, "refusals")
}

// TestReferencePostgresManagedConfidentialOIDCPasswordTOTPDisableHTTPS proves
// a genuine TOTP disable from the session ends that session's live grant at
// refresh and UserInfo.
func TestReferencePostgresManagedConfidentialOIDCPasswordTOTPDisableHTTPS(t *testing.T) {
	proveReferenceOIDCPasswordTOTP(t, "disable")
}

// TestReferencePostgresConfidentialOIDCPasswordTOTPHumanExchangeHTTPS proves
// a password/TOTP session's access token exchanges through delegated
// human-code exchange, and stops exchanging once that session's TOTP factor
// is disabled.
func TestReferencePostgresConfidentialOIDCPasswordTOTPHumanExchangeHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		oauthConfidentialOIDCHumanExchange: true, oauthConfidentialOIDCTOTP: true, oauthConfidentialOIDCTOTPMode: "human-exchange",
	}, true)
}

func proveReferenceOIDCPasswordTOTP(t *testing.T, mode string) {
	t.Helper()
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		oauthConfidentialOIDCLogout: true, oauthConfidentialOIDCTOTP: true, oauthConfidentialOIDCTOTPMode: mode,
	}, true)
}

// TestReferencePostgresManagedConfidentialOIDCPasswordSecurityKeyLogoutHTTPS
// proves a genuine password/security-key session authorizes and exchanges
// with amr hwk mfa pwd and ends through RP-initiated logout while a second
// password/security-key session of the same user stays signed in.
func TestReferencePostgresManagedConfidentialOIDCPasswordSecurityKeyLogoutHTTPS(t *testing.T) {
	p := &referenceSecurityKeyAssertionFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, securityKeys: true, securityKeyAssertion: p,
		oauthConfidentialOIDCLogout: true, oauthConfidentialOIDCSecurityKeyLogout: true}, true)
	if !p.oidcLogoutProven {
		t.Fatal("the password/security-key OIDC logout journey was not reached")
	}
}

// proveReferenceOIDCMFALogout registers the managed client from the issued
// password/MFA session, keeps a live grant on a sibling session of the same
// user, runs the full flow from the issued session with the method's amr and
// ends it through RP-initiated logout. The end-session Work fences the
// session's recorded factor (natively proven per method in session/postgres
// TestSessionOwnedAdmissionsAcceptOTPAndSecurityKeySessionsPostgres); over
// HTTPS the issued session is revoked and the sibling survives.
func proveReferenceOIDCMFALogout(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, manager *referenceConfidentialOIDCPolicy, logout reference.OAuthConfidentialOIDCLogoutConfiguration,
	client *http.Client, origin, label string, amr []string, user identity.UserID, issued []*http.Cookie, csrf string, sibling []*http.Cookie, siblingCSRF string, readSession func([]*http.Cookie) bool,
) {
	t.Helper()
	if manager == nil || !readSession(issued) || !readSession(sibling) {
		t.Fatal("the", label, "OIDC logout needs the graph's manager and two current MFA sessions")
	}
	subject := authorization.SubjectID(user)
	manager.manager.Store(&subject)
	proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, sibling, siblingCSRF, referenceConfidentialOIDCTrial{
		Label: label + "-live", Redirect: referenceOIDCRedirect, InitializeSigning: true, AMR: amr,
	})
	proveReferenceConfidentialOIDCTrialHTTPS(t, ctx, c, features, client, origin, issued, csrf, referenceConfidentialOIDCTrial{
		Label: label, Redirect: referenceOIDCRedirect, AMR: amr,
	}, func(clientID, idToken string) {
		proveReferenceConfidentialOIDCLogoutHTTPS(t, ctx, c, logout, client, origin, issued, csrf, clientID, idToken,
			func(...string) ([]*http.Cookie, string) { return sibling, siblingCSRF }, readSession)
	})
	if !readSession(sibling) || readSession(issued) {
		t.Fatal("RP-initiated logout did not end exactly the issued", label, "session")
	}
}

// TestReferencePostgresManagedConfidentialOIDCPasswordOTPLogoutHTTPS proves a
// genuine password/OTP session authorizes and exchanges with amr mfa otp pwd
// and ends through RP-initiated logout while a second password/OTP session of
// the same user stays signed in.
func TestReferencePostgresManagedConfidentialOIDCPasswordOTPLogoutHTTPS(t *testing.T) {
	witness := &referencePasswordOTPLogoutWitness{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaOTPEnrollment: true,
		oauthConfidentialOIDCLogout: true, oauthConfidentialOIDCOTPLogout: witness}, true)
	if !witness.completed {
		t.Fatal("the password/OTP OIDC logout journey was not reached")
	}
}

// referencePasswordOTPLogoutWitness takes over the password/OTP login journey
// right after its genuine completion and runs the OIDC logout from that
// session, with a second genuine password/OTP session as the survivor.
type referencePasswordOTPLogoutWitness struct {
	run       func(user identity.UserID, issued []*http.Cookie, csrf string, sibling []*http.Cookie, siblingCSRF string, readSession func([]*http.Cookie) bool)
	completed bool
}

type referencePasswordOTPLogoutContextKey struct{}

func configureReferenceConfidentialOIDCLogout(t *testing.T, c *reference.StoreConfiguration) reference.OAuthConfidentialOIDCLogoutConfiguration {
	t.Helper()
	previous, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal("logout fixture lacks the ordinary password cookie policy")
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: previous.Name, SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	c.Session.Native.Cookie, c.OTP.Signin.Issuer.Cookie, c.PasswordSignin.Native.Issuance.Cookie = cookie, cookie, cookie
	csrf, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: referenceOIDCLogoutCSRFCookie, SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	c.OAuthConfidentialOIDC.Protocol.ManagedClients.PostLogoutRedirects = []string{referenceOIDCPostLogoutRedirect}
	return reference.OAuthConfidentialOIDCLogoutConfiguration{CSRFCookie: csrf, ContinuationKeyReference: "issue-envelope"}
}

func proveReferenceConfidentialOIDCLogoutHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, selected reference.OAuthConfidentialOIDCLogoutConfiguration,
	client *http.Client, origin string, cookies []*http.Cookie, csrf, clientID, idToken string,
	fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool,
) {
	t.Helper()
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	call := func(method, path, contentType, body, requestOrigin string, browserCookies []*http.Cookie, want int) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, origin+path, strings.NewReader(body))
		if err != nil {
			t.Fatal("construct local issuer logout request")
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if requestOrigin != "" {
			req.Header.Set("Origin", requestOrigin)
		}
		for _, cookie := range browserCookies {
			req.AddCookie(cookie)
		}
		response, err := browser.Do(req)
		if err != nil {
			t.Fatal("local issuer logout HTTPS request failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 16384 || response.StatusCode != want {
			t.Fatalf("%s %s: got status %d; want %d with a bounded complete response", method, req.URL.Path, response.StatusCode, want)
		}
		return response, wire
	}
	response, wire := call(http.MethodGet, "/.well-known/openid-configuration", "", "", "", nil, http.StatusOK)
	var discovery struct {
		EndSessionEndpoint string `json:"end_session_endpoint"`
	}
	if json.Unmarshal(wire, &discovery) != nil || discovery.EndSessionEndpoint != origin+"/oauth2/end-session" {
		t.Fatal("selected discovery did not advertise the exact issuer end-session endpoint")
	}
	credentialDeletion, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	csrfDeletion, err := selected.CSRFCookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	var credential, synchronizer *http.Cookie
	for _, cookie := range cookies {
		switch cookie.Name {
		case credentialDeletion.Name:
			credential = cookie
		case csrfDeletion.Name:
			synchronizer = cookie
		}
	}
	if credential == nil || synchronizer == nil || credential.Value == "" || synchronizer.Value != csrf ||
		!credential.HttpOnly || synchronizer.HttpOnly || !credential.Secure || !synchronizer.Secure ||
		credential.Domain != "" || synchronizer.Domain != "" || credential.Path != "/" || synchronizer.Path != "/" ||
		credential.SameSite != http.SameSiteLaxMode || synchronizer.SameSite != http.SameSiteLaxMode {
		t.Fatal("normal password signin did not deliver distinct host-only Lax credential and original readable synchronizer cookies")
	}
	// A nil fresh proves logout without an independent sibling session; a
	// password/TOTP journey has no second ordinary signin to compare.
	siblingActive := func() bool { return true }
	if fresh != nil {
		sibling, _ := fresh()
		var siblingCredential string
		for _, cookie := range sibling {
			if cookie.Name == credential.Name {
				siblingCredential = cookie.Value
			}
		}
		if siblingCredential == "" || siblingCredential == credential.Value || !readSession(sibling) {
			t.Fatal("logout proof requires two independently signed-in usable password sessions")
		}
		siblingActive = func() bool { return readSession(sibling) }
	}
	if !readSession(cookies) {
		t.Fatal("logout proof requires a usable signed-in session")
	}

	const state = "reference-rp-logout-state"
	parameters := url.Values{"id_token_hint": {idToken}, "client_id": {clientID}, "post_logout_redirect_uri": {referenceOIDCPostLogoutRedirect}, "state": {state}}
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
		response, _ = call(method, path, contentType, body, requestOrigin, arrivalCookies, http.StatusSeeOther)
		location, err := url.Parse(response.Header.Get("Location"))
		if err != nil || location.IsAbs() || location.Host != "" || location.Path != "/oauth2/end-session" || location.Fragment != "" ||
			len(location.Query()) != 1 || len(location.Query()["continue"]) != 1 || location.Query().Get("continue") == "" ||
			strings.Contains(location.String(), idToken) || len(response.Cookies()) != 0 {
			t.Fatal("ordinary RP logout arrival did not select only an opaque local confirmation landing")
		}
		if !readSession(cookies) || !siblingActive() {
			t.Fatal("RP logout arrival mutated a password session before user confirmation")
		}
		landing = location.String()
	}

	response, wire = call(http.MethodGet, landing, "", "", "", cookies, http.StatusOK)
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "text/html" || len(response.Cookies()) != 0 {
		t.Fatal("local logout landing did not return a non-mutating HTML confirmation")
	}
	form := referenceOIDCLogoutConfirmation(t, wire, origin)
	landingURL, err := url.Parse(landing)
	if err != nil || form.Get("continuation") != landingURL.Query().Get("continue") || form.Get("csrf") != csrf {
		t.Fatal("confirmation form did not preserve the selected continuation and original synchronizer")
	}
	if !readSession(cookies) || !siblingActive() {
		t.Fatal("displaying logout confirmation changed an active password session")
	}
	response, _ = call(http.MethodPost, "/oauth2/end-session/continue", "application/x-www-form-urlencoded", form.Encode(), origin, cookies, http.StatusSeeOther)
	expected, err := url.Parse(referenceOIDCPostLogoutRedirect)
	if err != nil {
		t.Fatal(err)
	}
	expected.RawQuery = url.Values{"state": {state}}.Encode()
	if response.Header.Get("Location") != expected.String() || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("fresh confirmed logout did not return the exact registered RP callback and original state")
	}
	deletions := map[string]http.Cookie{credentialDeletion.Name: credentialDeletion, csrfDeletion.Name: csrfDeletion}
	if len(response.Cookies()) != len(deletions) {
		t.Fatal("confirmed logout did not expire exactly the selected browser cookies")
	}
	for _, cookie := range response.Cookies() {
		want, ok := deletions[cookie.Name]
		if !ok || cookie.Value != "" || cookie.MaxAge != want.MaxAge || !cookie.Expires.Equal(want.Expires) || cookie.Path != want.Path ||
			cookie.Domain != want.Domain || cookie.Secure != want.Secure || cookie.HttpOnly != want.HttpOnly || cookie.SameSite != want.SameSite || cookie.Partitioned {
			t.Fatal("confirmed logout changed a cookie scope or failed to expire it")
		}
		delete(deletions, cookie.Name)
	}
	if readSession(cookies) {
		t.Fatal("confirmed logout left the original saved password credential usable")
	}
	if !siblingActive() {
		t.Fatal("confirmed logout revoked an independently signed-in sibling session")
	}
}

func referenceOIDCLogoutConfirmation(t *testing.T, wire []byte, origin string) url.Values {
	t.Helper()
	decoder := xml.NewDecoder(strings.NewReader(string(wire)))
	decoder.Strict = false
	decoder.AutoClose = xml.HTMLAutoClose
	decoder.Entity = xml.HTMLEntity
	form := url.Values{}
	var forms, submits int
	var inForm bool
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal("parse issuer-generated confirmation HTML")
		}
		if end, ok := token.(xml.EndElement); ok && strings.EqualFold(end.Name.Local, "form") {
			inForm = false
		}
		element, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		attributes := map[string]string{}
		for _, attribute := range element.Attr {
			name := strings.ToLower(attribute.Name.Local)
			if strings.HasPrefix(name, "on") {
				t.Fatal("logout confirmation contains an executable event handler")
			}
			attributes[name] = attribute.Value
		}
		switch strings.ToLower(element.Name.Local) {
		case "script":
			t.Fatal("logout confirmation requires script-free explicit user confirmation")
		case "form":
			forms++
			inForm = true
			action, err := url.Parse(attributes["action"])
			if err != nil || strings.ToLower(attributes["method"]) != "post" ||
				(action.IsAbs() && action.Scheme+"://"+action.Host != origin) || action.Path != "/oauth2/end-session/continue" ||
				action.RawQuery != "" || action.Fragment != "" || action.User != nil || action.Host != "" && !action.IsAbs() {
				t.Fatal("confirmation form does not submit only to the same issuer continuation endpoint")
			}
		case "input":
			if !inForm || attributes["type"] != "hidden" || (attributes["name"] != "continuation" && attributes["name"] != "csrf") || attributes["value"] == "" {
				t.Fatal("logout confirmation contains an unexpected form field")
			}
			form.Add(attributes["name"], attributes["value"])
		case "button":
			_, disabled := attributes["disabled"]
			if !inForm || attributes["type"] != "" && attributes["type"] != "submit" || attributes["name"] != "" || disabled {
				t.Fatal("logout confirmation lacks an ordinary unnamed user submit button")
			}
			submits++
		}
	}
	if forms != 1 || submits != 1 || len(form) != 2 || len(form["continuation"]) != 1 || len(form["csrf"]) != 1 {
		t.Fatal("logout confirmation did not provide exactly one form, two hidden values and a user confirmation submit")
	}
	return form
}

// proveReferenceOIDCTOTPDisableEndsGrant disables the TOTP a password/TOTP
// session completed with, through the genuine step-up and disable owners
// on that same session, and proves its still-live grant then neither
// refreshes nor reads UserInfo. Both work just before the disable.
func proveReferenceOIDCTOTPDisableEndsGrant(t *testing.T, ctx context.Context, c reference.StoreConfiguration, f liveStores, features reference.FeatureSet, client *http.Client, base, origin string,
	factor mfa.FactorID, secret []byte, cookies []*http.Cookie, csrfWire string, grant referenceConsentDeleteGrant) {
	t.Helper()
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	do := func(req *http.Request) (int, []byte) {
		t.Helper()
		response, err := browser.Do(req)
		if err != nil {
			t.Fatal("Reference issuer HTTPS request failed", req.URL.Path)
		}
		defer response.Body.Close()
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16<<10))
		if err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, wire
	}
	refreshToken := grant.RefreshToken
	refresh := func() (int, string) {
		t.Helper()
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/oauth2/token", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth(grant.ClientID, grant.ClientSecret)
		status, wire := do(req)
		var body struct {
			Error   string `json:"error"`
			Access  string `json:"access_token"`
			Refresh string `json:"refresh_token"`
		}
		if json.Unmarshal(wire, &body) != nil {
			t.Fatal("token endpoint returned no JSON body")
		}
		if status == http.StatusOK {
			refreshToken, grant.AccessToken = body.Refresh, body.Access
		}
		return status, body.Error
	}
	userInfo := func() int {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/oauth2/userinfo", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+grant.AccessToken)
		status, _ := do(req)
		return status
	}
	if status, code := refresh(); status != http.StatusOK || userInfo() != http.StatusOK {
		t.Fatal("live password/TOTP grant did not refresh and read UserInfo before the disable", status, code)
	}
	disableReferenceSessionTOTP(t, ctx, c, f, features, origin, factor, secret, cookies, csrfWire)
	if status, code := refresh(); status != http.StatusBadRequest || code != "invalid_grant" {
		t.Fatal("refresh survived a genuine TOTP disable", status, code)
	}
	if userInfo() != http.StatusUnauthorized {
		t.Fatal("UserInfo introspection survived a genuine TOTP disable")
	}
}

// disableReferenceSessionTOTP disables the session's TOTP factor through the
// genuine step-up and disable owners, as an account holder would.
func disableReferenceSessionTOTP(t *testing.T, ctx context.Context, c reference.StoreConfiguration, f liveStores, features reference.FeatureSet, origin string,
	factor mfa.FactorID, secret []byte, cookies []*http.Cookie, csrfWire string) {
	t.Helper()
	attrs, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	var bearer string
	for _, cookie := range cookies {
		if cookie.Name == attrs.Name {
			bearer = cookie.Value
		}
	}
	stepUp, err := features.MFAActiveStepUp()
	if err != nil {
		t.Fatal("selected native step-up unavailable", err)
	}
	disable, err := features.MFADisable()
	if err != nil {
		t.Fatal("selected native disable unavailable", err)
	}
	var user identity.UserID
	if err := f.pool.Raw().QueryRow(ctx, `SELECT user_id FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND factor_id=$2`, otpTenant, string(factor)).Scan(&user); err != nil {
		t.Fatal(err)
	}
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal(err)
	}
	// The shared next-code helper waits only until the factor's replay state
	// admits a later step; native skew, replay and clocks stay unchanged.
	code, err := proofauth.NewOneTimeCode(referenceTrustedDeviceRevokeNextCode(t, ctx, f, factor, secret))
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	decision := func(action string) authorization.DecisionContext {
		return authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: authorization.Action(action), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
	}
	proved, err := stepUp.TotpVerify(ctx, mfa.TotpVerifyRequest{TenantID: otpTenant, CommandID: command, FactorID: factor, Code: code, Caller: decision("identity.mfa.totp-verify"), Origin: origin, Network: "127.0.0.1",
		StepUp: &mfa.TOTPAuthenticatedStepUp{Session: auth.NewBearerCredential(bearer), CSRFToken: csrf, Purpose: "identity.mfa.disable"}})
	if err != nil || proved.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine TOTP step-up for disable did not commit", err)
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-oidc-totp-disable"))
	if err != nil {
		t.Fatal(err)
	}
	disabled, err := disable.Disable(ctx, mfa.DisableRequest{TenantID: otpTenant, Target: mfa.OneFactor, FactorID: factor, FactorProof: proved.StepUpProof.Bindings().Proof,
		Session: auth.NewBearerCredential(bearer), CSRFToken: csrf, Caller: decision("identity.mfa.disable"), Origin: origin, Network: "127.0.0.1", IdempotencyKey: key})
	if err != nil || disabled.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine TOTP disable did not commit", err)
	}
}

// proveReferenceOIDCPendingMFARefused signs in with the password of a
// TOTP-enrolled user, which yields only an MFA challenge and no session, then
// presents that browser at authorize: the issuer must answer login_required
// and issue no consent interaction, continuation or code.
func proveReferenceOIDCPendingMFARefused(t *testing.T, ctx context.Context, c reference.StoreConfiguration, client *http.Client, base, origin, clientID string) {
	t.Helper()
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	post := func(path string, body any, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, strings.NewReader(string(wire)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		response, err := browser.Do(req)
		if err != nil {
			t.Fatal("pending-MFA sign-in transport unavailable")
		}
		defer response.Body.Close()
		data, err := io.ReadAll(io.LimitReader(response.Body, 16<<10))
		if err != nil {
			t.Fatal(err)
		}
		return response, data
	}
	response, data := post("/v1/session/preauth-issue", map[string]string{"method": "password"}, nil)
	var flow struct {
		Issued bool   `json:"issued"`
		FlowID string `json:"flowID"`
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &flow) != nil || !flow.Issued {
		t.Fatal("pending-MFA preauthentication unavailable", response.StatusCode)
	}
	cookies := response.Cookies()
	response, data = post("/v1/password/signin", map[string]any{"flowID": flow.FlowID, "identifier": "registered@example.invalid", "password": "synthetic-registration-password", "callbackURL": origin + "/reset"}, cookies)
	var challenge struct {
		ChallengeRequired bool `json:"challengeRequired"`
		SignedIn          bool `json:"signedIn"`
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &challenge) != nil || !challenge.ChallengeRequired || challenge.SignedIn || len(response.Cookies()) != 0 || response.Header.Get("X-MFA-Token") == "" {
		t.Fatal("password sign-in of a TOTP user did not stop at the MFA challenge", response.StatusCode)
	}
	verifier := strings.Repeat("b", 43)
	codeChallenge, err := oauth.S256Challenge(verifier)
	if err != nil {
		t.Fatal(err)
	}
	query := url.Values{"response_type": {"code"}, "scope": {"openid"}, "client_id": {clientID}, "redirect_uri": {referenceOIDCRedirect},
		"resource": {c.OAuthConfidentialOIDC.Protocol.Resource}, "state": {"pending-mfa"}, "nonce": {"pending-mfa"},
		"code_challenge": {codeChallenge}, "code_challenge_method": {"S256"}, "prompt": {"consent"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/oauth2/authorize?"+query.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	authorize, err := browser.Do(req)
	if err != nil {
		t.Fatal("authorize transport unavailable")
	}
	defer authorize.Body.Close()
	wire, err := io.ReadAll(io.LimitReader(authorize.Body, 16<<10))
	if err != nil {
		t.Fatal(err)
	}
	var interaction struct {
		Outcome      string `json:"outcome"`
		Continuation string `json:"continuation"`
		Error        string `json:"error"`
	}
	_ = json.Unmarshal(wire, &interaction)
	if interaction.Outcome == "" && interaction.Error == "login_required" {
		interaction.Outcome = interaction.Error
	}
	if authorize.StatusCode == http.StatusOK && interaction.Outcome == "consent_required" || interaction.Continuation != "" || authorize.Header.Get("Location") != "" && strings.Contains(authorize.Header.Get("Location"), "code=") {
		t.Fatal("a password-only browser awaiting its second factor reached consent or a code")
	}
	if interaction.Outcome != "login_required" {
		t.Fatal("a browser awaiting its second factor did not receive login_required", authorize.StatusCode, interaction.Outcome)
	}
}

// proveReferenceOIDCRecoverySessionRefused presents a genuine password session
// completed with a recovery code at authorize. The issuer's reader
// authenticates it as password/MFA, but it is below the issuer's factor
// policy, so authorize answers exactly 200 with outcome login_required: no
// consent interaction, continuation, code, redirect or cookie.
func proveReferenceOIDCRecoverySessionRefused(t *testing.T, ctx context.Context, c reference.StoreConfiguration, client *http.Client, origin, bearer, clientID string) {
	t.Helper()
	attrs, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil || bearer == "" {
		t.Fatal("recovery-code session cookie unavailable", err)
	}
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	verifier := strings.Repeat("c", 43)
	codeChallenge, err := oauth.S256Challenge(verifier)
	if err != nil {
		t.Fatal(err)
	}
	query := url.Values{"response_type": {"code"}, "scope": {"openid"}, "client_id": {clientID}, "redirect_uri": {referenceOIDCRedirect},
		"resource": {c.OAuthConfidentialOIDC.Protocol.Resource}, "state": {"recovery-session"}, "nonce": {"recovery-session"},
		"code_challenge": {codeChallenge}, "code_challenge_method": {"S256"}, "prompt": {"consent"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/oauth2/authorize?"+query.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: attrs.Name, Value: bearer})
	response, err := browser.Do(req)
	if err != nil {
		t.Fatal("authorize transport unavailable")
	}
	defer response.Body.Close()
	wire, err := io.ReadAll(io.LimitReader(response.Body, 16<<10))
	if err != nil {
		t.Fatal(err)
	}
	var refusal struct {
		Outcome      string `json:"outcome"`
		Continuation string `json:"continuation"`
		Error        string `json:"error"`
	}
	if json.Unmarshal(wire, &refusal) != nil || response.StatusCode != http.StatusOK || refusal.Outcome != "login_required" ||
		refusal.Error != "" || refusal.Continuation != "" || response.Header.Get("Location") != "" || len(response.Cookies()) != 0 {
		t.Fatal("a recovery-code-completed session did not get exactly 200 login_required", response.StatusCode, refusal.Error, refusal.Outcome)
	}
}

// proveReferenceOIDCForeignHintRefused presents another session's ID-token
// hint at RP-initiated end-session from a browser that is not that session: a
// password-only browser awaiting its second factor (no session cookie), or a
// genuine recovery-code session. The arrival only opens the confirmation; the
// continuation must be refused with no RP redirect and no cookie expiry, and
// the hinted session must stay signed in.
//
// A recovery-code session cannot be ended through RP logout directly: the
// issuer refuses it at authorize, so it never holds a grant or ID token that
// a hint could name, and end-session requires the hint's grant source to be
// the browser's own session.
func proveReferenceOIDCForeignHintRefused(t *testing.T, ctx context.Context, client *http.Client, origin string, browser []*http.Cookie, csrf, clientID, hint string, hinted []*http.Cookie, readSession func([]*http.Cookie) bool) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	send := func(path string, form url.Values, cookies []*http.Cookie) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		if path == "/oauth2/end-session" {
			req.Header.Set("Origin", "https://rp.example")
		}
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		response, err := transport.Do(req)
		if err != nil {
			t.Fatal("end-session transport unavailable")
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 16<<10))
		_ = response.Body.Close()
		return response
	}
	if !readSession(hinted) {
		t.Fatal("the hinted session must be signed in before the foreign attempt")
	}
	arrival := send("/oauth2/end-session", url.Values{"id_token_hint": {hint}, "client_id": {clientID}, "post_logout_redirect_uri": {referenceOIDCPostLogoutRedirect}, "state": {"foreign-hint"}}, nil)
	landing, err := url.Parse(arrival.Header.Get("Location"))
	if err != nil || arrival.StatusCode != http.StatusSeeOther || landing.Query().Get("continue") == "" {
		t.Fatal("RP logout arrival did not open a confirmation for the genuine hint", arrival.StatusCode)
	}
	// The browser's own synchronizer is presented as the readable cookie, so the
	// continuation reaches the issuer's session check instead of stopping at
	// a missing cookie.
	cookies := append(append([]*http.Cookie{}, browser...), &http.Cookie{Name: referenceOIDCLogoutCSRFCookie, Value: csrf})
	continued := send("/oauth2/end-session/continue", url.Values{"continuation": {landing.Query().Get("continue")}, "csrf": {csrf}}, cookies)
	if continued.StatusCode < 400 || continued.StatusCode >= 500 || continued.Header.Get("Location") != "" || len(continued.Cookies()) != 0 {
		t.Fatal("a browser that is not the hinted session was not refused at end-session", continued.StatusCode)
	}
	if !readSession(hinted) {
		t.Fatal("a foreign end-session attempt revoked the hinted session")
	}
}

// referenceSessionCredential returns the session cookie credential among a
// browser's cookies.
func referenceSessionCredential(t *testing.T, c reference.StoreConfiguration, cookies []*http.Cookie) session.Credential {
	t.Helper()
	attrs, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	for _, cookie := range cookies {
		if cookie.Name != attrs.Name {
			continue
		}
		token, err := session.ParseToken(cookie.Value)
		if err != nil {
			t.Fatal("session cookie is not a session token")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		return credential
	}
	t.Fatal("browser holds no session cookie")
	return session.Credential{}
}

// proveReferenceOIDCClientCreateRefused asks the managed issuer to register a
// client from a password/TOTP session whose factor was just disabled. The
// issuer's client-management fence and the session's own factor binding both
// stand in the way; either way no client is created.
func proveReferenceOIDCClientCreateRefused(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, origin string, cookies []*http.Cookie, csrfWire string) {
	t.Helper()
	admin, err := features.OAuthConfidentialOIDCAdministration()
	if err != nil {
		t.Fatal("selected native OIDC administration unavailable", err)
	}
	csrf, err := session.ParseCSRFToken(csrfWire)
	if err != nil {
		t.Fatal(err)
	}
	attrs, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	var bearer string
	for _, cookie := range cookies {
		if cookie.Name == attrs.Name {
			bearer = cookie.Value
		}
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-oidc-client-create-after-disable"))
	if err != nil {
		t.Fatal(err)
	}
	protocol := c.OAuthConfidentialOIDC.Protocol
	created, err := admin.CreateClient(ctx, oauth.ClientManagementRequest{
		Owner: protocol.ManagedClients.Owner, TenantID: otpTenant, Session: auth.NewBearerCredential(bearer), CSRF: csrf, Origin: origin, Network: "127.0.0.1",
		RequestKey: key, Redirects: []string{referenceOIDCRedirect}, Scopes: []string{"openid"}, PostLogoutRedirects: protocol.ManagedClients.PostLogoutRedirects,
	})
	if err == nil || created.Completion.Outcome == identity.CommitOutcomeCommitted || created.Client.ID != "" {
		t.Fatal("a session whose factor was disabled registered a managed client", err)
	}
}

// referencePasswordOTPSecondLogin signs the same account in again with its
// password and a delivered OTP code over HTTPS and returns the issued
// password/OTP session cookies and synchronizer. It first waits out the
// destination's resend interval after the last send, so its one fresh flow
// sends exactly once and spends one unit of the user's send budget.
func referencePasswordOTPSecondLogin(t *testing.T, ctx context.Context, f liveStores, invoke func(string, any, string, []*http.Cookie) (*http.Response, []byte), workers reference.WorkerSet, messages <-chan string, origin, address string, factor mfa.FactorID) ([]*http.Cookie, string) {
	t.Helper()
	var lastSent time.Time
	if err := f.pool.Raw().QueryRow(ctx, `SELECT max(sent_at[cardinality(sent_at)]) FROM otp_store.send_families WHERE tenant_id=$1`, otpTenant).Scan(&lastSent); err != nil {
		t.Fatal("last OTP send observation", err)
	}
	timer := time.NewTimer(max(0, time.Until(lastSent.Add(profileResendInterval(t, f)+time.Second))))
	select {
	case <-timer.C:
	case <-ctx.Done():
		timer.Stop()
		t.Fatal("the resend interval exceeded the journey budget")
	}
	response, data := invoke("/v1/session/preauth-issue", map[string]any{"method": "password"}, "", nil)
	var flow sessionhttp.PreAuthResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &flow) != nil || !flow.Issued {
		t.Fatal("second password/OTP flow unavailable", response.StatusCode)
	}
	cookies := response.Cookies()
	response, data = invoke("/v1/password/signin", map[string]any{"flowID": flow.FlowID, "identifier": address, "password": "synthetic-registration-password", "callbackURL": origin + "/reset"}, "", cookies)
	var primary passwordhttp.SigninResponse
	proof := response.Header.Get("X-MFA-Token")
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &primary) != nil || !primary.ChallengeRequired || proof == "" {
		t.Fatal("second password/OTP primary was not challenge-only", response.StatusCode, primary.Error)
	}
	sending := map[string]any{"preAuthID": flow.FlowID, "continuationID": primary.ChallengeID, "factorID": factor, "channel": "email", "token": proof, "callbackURL": origin + "/reset"}
	response, data = invoke("/v1/mfa/otp-send", sending, "reference-mfa-otp-logout-sibling", cookies)
	if response.StatusCode != http.StatusAccepted {
		t.Fatal("second password/OTP send refused", response.StatusCode, string(data))
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal("second password/OTP delivery worker", err)
	}
	var code string
	select {
	case code = <-messages:
	case <-ctx.Done():
		t.Fatal("second password/OTP code unavailable")
	}
	command, _ := identity.NewCommandID()
	response, data = invoke("/v1/mfa/otp-verify", map[string]any{"commandID": command, "preAuthID": flow.FlowID, "continuationID": primary.ChallengeID, "token": proof, "code": code, "callbackURL": origin + "/reset", "trustDevice": false}, "", cookies)
	var completed mfahttp.OTPVerifyResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(data, &completed) != nil || !completed.SignedIn || len(referenceSessionCookies(response.Cookies())) != 1 || response.Header.Get("X-CSRF-Token") == "" {
		t.Fatal("second password/OTP completion did not deliver a session", response.StatusCode, completed.Error)
	}
	return response.Cookies(), response.Header.Get("X-CSRF-Token")
}

// referenceDNSOriginClient returns a copy of the graph's client that reaches
// referenceDNSOrigin on the local TLS listener: it dials the listener and
// verifies the listener's own certificate name, while each request keeps the
// DNS origin's Host.
func referenceDNSOriginClient(t *testing.T, client *http.Client, network *httptest.Server) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(network.Certificate())
	address := network.Listener.Addr().String()
	dns := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
		},
		// The listener's own certificate names example.com, not the DNS origin.
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "example.com"},
		ForceAttemptHTTP2: true,
	}
	t.Cleanup(dns.CloseIdleConnections)
	copied := *client
	copied.Transport = dns
	return &copied
}
