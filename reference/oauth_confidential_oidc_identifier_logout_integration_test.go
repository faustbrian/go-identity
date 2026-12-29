//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

// TestReferencePostgresManagedConfidentialOIDCUsernameLogoutHTTPS proves a
// genuine username/password session receives the readable logout
// synchronizer, authorizes at the managed confidential OIDC issuer and ends
// itself through RP-initiated logout while a sibling session stays signed in.
// Its synchronizer confirms no other session: not a sibling of the same
// subject, not another subject's username session and not the same subject's
// email/password session.
func TestReferencePostgresManagedConfidentialOIDCUsernameLogoutHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true, oauthConfidentialOIDCLogout: true, oauthConfidentialOIDCLogoutUsername: true})
}

// referenceIdentifierLogoutBrowser is one signed-in browser: its cookies and
// the synchronizer its sign-in delivered.
type referenceIdentifierLogoutBrowser struct {
	cookies []*http.Cookie
	csrf    string
}

func proveReferenceOIDCUsernameLogout(t *testing.T, ctx context.Context, c reference.StoreConfiguration, selected reference.OAuthConfidentialOIDCLogoutConfiguration, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, client *http.Client, base, origin string, manager *referenceConfidentialOIDCPolicy) {
	t.Helper()
	invoke := referenceCaptchaMFAInvoke(t, ctx, client, base, origin)
	issue := func(method string) (string, []*http.Cookie) {
		t.Helper()
		response, wire := invoke(http.MethodPost, "/v1/session/preauth-issue", map[string]any{"method": method}, "", "", nil)
		var out struct {
			FlowID string `json:"flowID"`
		}
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &out) != nil || out.FlowID == "" {
			t.Fatal("flow unavailable", method, response.StatusCode)
		}
		return out.FlowID, response.Cookies()
	}
	register := func(name, email string) {
		t.Helper()
		flow, cookies := issue("username-signup")
		response, wire := invoke(http.MethodPost, "/v1/username/signup", map[string]any{"flowID": flow, "email": email, "username": name, "password": "synthetic-registration-password", "callbackURL": origin + "/confirm"}, "oidc-logout-"+name, "", cookies)
		if response.StatusCode != http.StatusOK {
			t.Fatal("username signup", name, response.StatusCode, string(wire))
		}
		if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
			t.Fatal("username signup delivery", err)
		}
		var link string
		select {
		case link = <-messages:
		case <-ctx.Done():
			t.Fatal("username signup delivery absent")
		}
		parsed, err := url.Parse(link)
		if err != nil || parsed.Query().Get("token") == "" {
			t.Fatal("username signup proof absent")
		}
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		if response, _ := invoke(http.MethodPost, "/v1/email/verification-confirm", map[string]string{"commandID": string(command), "token": parsed.Query().Get("token"), "callback": origin + "/confirm"}, "", "", nil); response.StatusCode != http.StatusOK {
			t.Fatal("username signup confirmation", name, response.StatusCode)
		}
	}
	signin := func(method, path, field, value string) referenceIdentifierLogoutBrowser {
		t.Helper()
		flow, cookies := issue(method)
		response, wire := invoke(http.MethodPost, path, map[string]any{"flowID": flow, field: value, "password": "synthetic-registration-password", "callbackURL": c.PasswordSignin.PreAuth.CallbackURL}, "", "", cookies)
		if response.StatusCode != http.StatusOK || response.Header.Get("X-CSRF-Token") == "" {
			t.Fatal("sign-in", path, response.StatusCode, string(wire))
		}
		return referenceIdentifierLogoutBrowser{cookies: response.Cookies(), csrf: response.Header.Get("X-CSRF-Token")}
	}
	readSession := func(cookies []*http.Cookie) bool {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/session/get", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("session read", err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		var current sessionhttp.GetResponse
		if err != nil || closed != nil || len(payload) > 16384 || json.Unmarshal(payload, &current) != nil {
			t.Fatal("session read response")
		}
		return response.StatusCode == http.StatusOK && current.Authenticated && current.Session != nil
	}

	register("logoutholder", "logout-holder@example.invalid")
	register("logoutother", "logout-other@example.invalid")
	original := signin("username", "/v1/username/signin", "username", "logoutholder")
	sibling := signin("username", "/v1/username/signin", "username", "logoutholder")
	other := signin("username", "/v1/username/signin", "username", "logoutother")
	email := signin("password", "/v1/password/signin", "identifier", "logout-holder@example.invalid")
	for _, b := range []referenceIdentifierLogoutBrowser{original, sibling, other, email} {
		if !readSession(b.cookies) {
			t.Fatal("a sign-in did not establish a usable session")
		}
	}

	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	owner, err := sessions.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: referenceSessionCredential(t, c, original.cookies)})
	if err != nil || !owner.Authenticated {
		t.Fatal("username owner session unreadable", err)
	}
	ownerSpec, err := owner.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	subject := authorization.SubjectID(ownerSpec.UserID)
	manager.manager.Store(&subject)

	reached := false
	proveReferenceConfidentialOIDCHTTPS(t, ctx, c, features, client, origin, original.cookies, original.csrf, func(clientID, idToken string) {
		for name, foreign := range map[string]referenceIdentifierLogoutBrowser{"sibling session": sibling, "other subject": other, "email profile": email} {
			proveReferenceOIDCLogoutSynchronizerBound(t, ctx, client, origin, clientID, idToken, original, foreign, name, readSession)
		}
		proveReferenceConfidentialOIDCLogoutHTTPS(t, ctx, c, selected, client, origin, original.cookies, original.csrf, clientID, idToken,
			func(...string) ([]*http.Cookie, string) { return sibling.cookies, sibling.csrf }, readSession)
		reached = true
	})
	if !reached || !readSession(other.cookies) || !readSession(email.cookies) {
		t.Fatal("username logout proof did not complete, or ended an unrelated session")
	}
}

// proveReferenceOIDCLogoutSynchronizerBound starts an RP logout for the
// original session, then confirms it from a foreign browser presenting the
// original session's synchronizer. The confirmation must not log out either
// session: the synchronizer belongs to the original session only.
//
// The cross-profile pairs are username to email and phone to email, each in
// its own graph, because no graph composes username and phone sign-in with
// OIDC logout. The synchronizer is bound to its issuing session, not to a
// profile, so any foreign session, whatever profile signed it in, is refused
// by the same check.
func proveReferenceOIDCLogoutSynchronizerBound(t *testing.T, ctx context.Context, client *http.Client, origin, clientID, idToken string, original, foreign referenceIdentifierLogoutBrowser, name string, readSession func([]*http.Cookie) bool) {
	t.Helper()
	browser := *client
	browser.Jar = nil
	browser.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	do := func(method, path, contentType, body string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, origin+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
			req.Header.Set("Origin", origin)
		}
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		response, err := browser.Do(req)
		if err != nil {
			t.Fatal("logout request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		if closeErr := response.Body.Close(); readErr != nil || closeErr != nil {
			t.Fatal("logout response")
		}
		return response, wire
	}
	parameters := url.Values{"id_token_hint": {idToken}, "client_id": {clientID}, "post_logout_redirect_uri": {referenceOIDCPostLogoutRedirect}, "state": {"synchronizer-bound"}}
	response, _ := do(http.MethodGet, "/oauth2/end-session?"+parameters.Encode(), "", "", original.cookies)
	landing, err := url.Parse(response.Header.Get("Location"))
	if response.StatusCode != http.StatusSeeOther || err != nil || landing.Query().Get("continue") == "" {
		t.Fatal(name, "RP logout arrival did not select a confirmation landing", response.StatusCode)
	}
	form := url.Values{"continuation": {landing.Query().Get("continue")}, "csrf": {original.csrf}}
	response, _ = do(http.MethodPost, "/oauth2/end-session/continue", "application/x-www-form-urlencoded", form.Encode(), foreign.cookies)
	if response.StatusCode == http.StatusSeeOther && strings.HasPrefix(response.Header.Get("Location"), referenceOIDCPostLogoutRedirect) {
		t.Fatal(name, ": a foreign browser confirmed logout with the original synchronizer")
	}
	if !readSession(original.cookies) || !readSession(foreign.cookies) {
		t.Fatal(name, ": a foreign confirmation with the original synchronizer ended a session")
	}
}

// TestReferencePostgresManagedConfidentialOIDCPhoneLogoutHTTPS proves a
// genuine verified-phone/password session receives the readable logout
// synchronizer and ends itself through RP-initiated logout while a sibling
// phone session stays signed in; its synchronizer confirms neither the
// sibling nor the same subject's email/password session.
func TestReferencePostgresManagedConfidentialOIDCPhoneLogoutHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phonePassword: true, oauthConfidentialOIDCLogout: true, oauthConfidentialOIDCLogoutPhone: true}, true)
}

func proveReferenceOIDCPhoneLogout(t *testing.T, ctx context.Context, c reference.StoreConfiguration, selected reference.OAuthConfidentialOIDCLogoutConfiguration, features reference.FeatureSet, client *http.Client, base, origin string, user identity.UserID, emailCookies []*http.Cookie, emailCSRF string, readSession func([]*http.Cookie) bool, manager *referenceConfidentialOIDCPolicy) {
	t.Helper()
	invoke := referenceCaptchaMFAInvoke(t, ctx, client, base, origin)
	signin := func() referenceIdentifierLogoutBrowser {
		t.Helper()
		response, wire := invoke(http.MethodPost, "/v1/session/preauth-issue", map[string]any{"method": "phone-password", "identifier": "+12025550123", "remember": false}, "", "", nil)
		var flow struct {
			FlowID string `json:"flowID"`
		}
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || flow.FlowID == "" {
			t.Fatal("phone flow unavailable", response.StatusCode)
		}
		response, wire = invoke(http.MethodPost, "/v1/phone/password-signin", map[string]any{"flowID": flow.FlowID, "phoneNumber": "+12025550123", "password": "synthetic-registration-password", "callbackURL": c.PasswordSignin.PreAuth.CallbackURL, "remember": false}, "", "", response.Cookies())
		if response.StatusCode != http.StatusOK || response.Header.Get("X-CSRF-Token") == "" {
			t.Fatal("phone sign-in", response.StatusCode, string(wire))
		}
		return referenceIdentifierLogoutBrowser{cookies: response.Cookies(), csrf: response.Header.Get("X-CSRF-Token")}
	}
	original, sibling := signin(), signin()
	email := referenceIdentifierLogoutBrowser{cookies: emailCookies, csrf: emailCSRF}
	for _, b := range []referenceIdentifierLogoutBrowser{original, sibling, email} {
		if !readSession(b.cookies) {
			t.Fatal("a sign-in did not establish a usable session")
		}
	}
	subject := authorization.SubjectID(user)
	manager.manager.Store(&subject)
	reached := false
	proveReferenceConfidentialOIDCHTTPS(t, ctx, c, features, client, origin, original.cookies, original.csrf, func(clientID, idToken string) {
		for name, foreign := range map[string]referenceIdentifierLogoutBrowser{"sibling phone session": sibling, "email profile": email} {
			proveReferenceOIDCLogoutSynchronizerBound(t, ctx, client, origin, clientID, idToken, original, foreign, name, readSession)
		}
		proveReferenceConfidentialOIDCLogoutHTTPS(t, ctx, c, selected, client, origin, original.cookies, original.csrf, clientID, idToken,
			func(...string) ([]*http.Cookie, string) { return sibling.cookies, sibling.csrf }, readSession)
		reached = true
	})
	if !reached || !readSession(email.cookies) {
		t.Fatal("phone logout proof did not complete, or ended the email session")
	}
}

// Identifier password TOTP completion must deliver the readable logout
// synchronizer too, or a username or phone user who needed a second factor
// still cannot confirm RP-initiated logout.
func TestReferencePostgresManagedConfidentialOIDCUsernameTOTPLogoutCookie(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, username: true, usernameTOTP: true, oauthConfidentialOIDCLogout: true, oauthConfidentialOIDCLogoutMFA: true})
}

func TestReferencePostgresManagedConfidentialOIDCPhoneTOTPLogoutCookie(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true, phoneTOTPHTTP: true, mfaEnrollment: true, oauthConfidentialOIDCLogout: true, oauthConfidentialOIDCLogoutMFA: true}, true)
}
