//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

const referenceOIDCPostLogoutRedirect = "https://rp.example/logout/callback"

func TestReferencePostgresManagedConfidentialOIDCLogoutHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, oauthConfidentialOIDCLogout: true,
	})
}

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
	csrf, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: "__Host-reference_oidc_csrf", SameSite: http.SameSiteLaxMode})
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
	sibling, _ := fresh()
	var siblingCredential string
	for _, cookie := range sibling {
		if cookie.Name == credential.Name {
			siblingCredential = cookie.Value
		}
	}
	if siblingCredential == "" || siblingCredential == credential.Value || !readSession(cookies) || !readSession(sibling) {
		t.Fatal("logout proof requires two independently signed-in usable password sessions")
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
		if !readSession(cookies) || !readSession(sibling) {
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
	if !readSession(cookies) || !readSession(sibling) {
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
	if !readSession(sibling) {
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
