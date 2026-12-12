package identitytest_test

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceLocalePreferenceLoopback runs after the upstream native fixture
// has committed version 2. The caller adopts its own genuine password session.
func TestReferenceLocalePreferenceLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_LOCALE_PREFERENCE_STDIN") != "1" {
		t.Skip("no isolated Reference locale preference fixture supplied")
	}
	fixture := readReferencePasswordLoopbackFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create an isolated password client")
	}
	browser := *fixture.client
	browser.Jar = jar
	origin := fixture.origin.String()
	signin, err := identitytest.IdentitytestLogin(t, ctx, identitytest.PasswordLoginRequest{
		Client: &browser, Origin: origin, Identifier: fixture.identifier, Password: fixture.password, CallbackURL: origin + "/reset",
	})
	if err != nil || signin == nil {
		t.Fatal("real Reference sign-in did not return a response")
	}
	var signed referenceSigninProjection
	if readReferenceConsumerJSON(signin, &signed) != nil || signin.StatusCode != http.StatusOK ||
		signin.TLS == nil || len(signin.TLS.VerifiedChains) == 0 || !signed.SignedIn || signed.ChallengeRequired ||
		signed.CommitOutcome != "committed" || signed.SessionID == "" {
		t.Fatal("real Reference did not issue an ordinary password session")
	}
	proof := signin.Header.Get("X-CSRF-Token")
	if _, err := session.ParseCSRFToken(proof); err != nil || len(signin.Header.Values("X-CSRF-Token")) != 1 {
		t.Fatal("real Reference did not issue one native synchronizer")
	}
	adopted, err := identitytest.NewSessionFixture(t, signin, fixture.policy)
	issued := signin.Cookies()
	if err != nil || len(issued) != 1 || issued[0].Name != fixture.cookieName {
		t.Fatal("cannot adopt the original Reference password cookie")
	}
	check := func(res *http.Response, err error, method string, status int, authenticated bool) map[string]string {
		t.Helper()
		if err != nil || res == nil {
			t.Fatal("saved locale did not return a native response")
		}
		defer res.Body.Close()
		if res.StatusCode != status || !referenceAdminInventoryHTTPS(res, origin+"/v1/i18n/preference", method) ||
			len(res.Header.Values("Set-Cookie")) != 0 || len(res.Header.Values("X-CSRF-Token")) != 0 || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("saved locale did not retain the verified native response (HTTP %d)", res.StatusCode)
		}
		cookies := res.Request.Cookies()
		if (!authenticated && len(cookies) != 0) || (authenticated &&
			(len(cookies) != 1 || cookies[0].Name != issued[0].Name || cookies[0].Value != issued[0].Value)) {
			t.Fatal("saved locale used different cookie custody")
		}
		var wire map[string]string
		if readReferenceConsumerJSON(res, &wire) != nil {
			t.Fatal("saved locale did not return bounded native JSON")
		}
		return wire
	}
	get := func(custody *identitytest.SessionFixture, status int) map[string]string {
		t.Helper()
		res, err := identitytest.IdentitytestLocalePreferenceGet(t, ctx, identitytest.LocalePreferenceGetRequest{
			Client: &browser, Origin: origin, Session: custody,
		})
		return check(res, err, http.MethodGet, status, custody != nil)
	}
	put := func(input identitytest.LocalePreferenceSetRequest, status int) map[string]string {
		t.Helper()
		res, err := identitytest.IdentitytestLocalePreferenceSet(t, ctx, input)
		wire := check(res, err, http.MethodPut, status, true)
		if res.Request.Header.Get("Origin") != origin || res.Request.Header.Get("X-CSRF-Token") != input.CSRF ||
			res.Request.Header.Get("Idempotency-Key") != string(input.CommandID) || res.Request.GetBody != nil {
			t.Fatal("saved locale did not preserve the original command and proof")
		}
		return wire
	}
	assertPreference := func(wire map[string]string, locale, version string) {
		t.Helper()
		if len(wire) != 3 || wire["locale"] != locale || wire["version"] != version || wire["noticeVersion"] != "7" {
			t.Fatal("saved locale lost the native result or exact committed version")
		}
	}
	commandID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal("cannot create the test caller's command ID")
		}
		return id
	}

	// This client has an ambient signed-in jar. Omitting the adopted
	// original session must still select fully anonymous native behavior.
	if denial := get(nil, http.StatusForbidden); len(denial) != 1 || denial["error"] != "denied" {
		t.Fatal("anonymous saved locale response was not a safe native denial")
	}
	assertPreference(get(&adopted, http.StatusOK), "en", "2")
	first := identitytest.LocalePreferenceSetRequest{Client: &browser, Origin: origin, Session: &adopted, CSRF: proof,
		CommandID: commandID(), Locale: "fi", NoticeVersion: 7, ExpectedVersion: 2}
	assertPreference(put(first, http.StatusOK), "fi", "3")
	second := first
	second.CommandID, second.Locale, second.ExpectedVersion = commandID(), "en", 3
	assertPreference(put(second, http.StatusOK), "en", "4")
	assertPreference(put(first, http.StatusOK), "fi", "3")
	conflict := second
	conflict.CommandID = first.CommandID
	if wire := put(conflict, http.StatusConflict); len(wire) != 1 || wire["error"] != "conflict" {
		t.Fatal("changed command meaning did not retain the native conflict")
	}
	assertPreference(get(&adopted, http.StatusOK), "en", "4")
	t.Log("identitytest saved locale verified")
}
