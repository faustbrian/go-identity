package identitytest_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

// TestReferenceSessionCookieLabelLoopback consumes only the isolated native
// Reference harness's bounded private password fixture, never a reconstructed
// signin response or a manufactured cookie. Diagnostics contain no fixture data.
func TestReferenceSessionCookieLabelLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_SESSION_COOKIE_LABEL_STDIN") != "1" {
		t.Skip("no isolated Reference session cookie label fixture supplied")
	}
	fixture := readReferencePasswordLoopbackFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create isolated Reference signin browser")
	}
	browser := *fixture.client
	browser.Jar = jar
	signin, err := identitytest.IdentitytestLogin(t, ctx, identitytest.PasswordLoginRequest{
		Client: &browser, Origin: fixture.origin.String(), Identifier: fixture.identifier,
		Password: fixture.password, CallbackURL: fixture.origin.String() + "/reset",
	})
	if err != nil || signin == nil {
		t.Fatal("real Reference password signin did not return a response")
	}
	var signed referenceSigninProjection
	if readReferenceConsumerJSON(signin, &signed) != nil || signin.StatusCode != http.StatusOK || signin.TLS == nil || len(signin.TLS.VerifiedChains) == 0 ||
		!referenceConsumerSigninRequestMatches(signin.Request, referenceDriverPasswordSignin) || signin.Request.URL.Host != fixture.origin.Host ||
		!signed.SignedIn || signed.CommitOutcome != "committed" || signed.SessionID == "" || signed.CommandID == "" || signed.ChallengeRequired || signed.Error != "" {
		t.Fatal("real Reference password signin did not commit an ordinary session")
	}
	proof := signin.Header.Get("X-CSRF-Token")
	if _, err := session.ParseCSRFToken(proof); err != nil || len(signin.Header.Values("X-CSRF-Token")) != 1 {
		t.Fatal("real Reference signin did not deliver one native synchronizer")
	}
	adopted, err := identitytest.NewSessionFixture(t, signin, fixture.policy)
	if err != nil {
		t.Fatal("cannot adopt original Reference password session")
	}
	cookies, err := identitytest.IdentitytestCookies(ctx, identitytest.IdentitytestCookiesRequest{Session: adopted})
	if err != nil {
		t.Fatal("cannot construct original Reference cookie jar")
	}
	browser.Jar = cookies.Jar
	original := cookies.Jar.OriginalCookies()
	if len(original) != 1 {
		t.Fatal("adopted Reference session did not retain one original cookie")
	}
	verified := func(response *http.Response, method, path string) bool {
		return response != nil && response.TLS != nil && len(response.TLS.VerifiedChains) != 0 && response.Request != nil && response.Request.URL != nil &&
			response.Request.Method == method && response.Request.URL.String() == fixture.origin.String()+path && len(response.Header.Values("Set-Cookie")) == 0
	}
	readCurrent := func() (referenceSessionProjection, uint64) {
		t.Helper()
		response, err := identitytest.IdentitytestSessionGet(t, ctx, identitytest.SessionGetRequest{
			Client: &browser, Origin: fixture.origin.String(), Session: &adopted,
		})
		if err != nil || response == nil {
			t.Fatal("original Reference session read did not return a response")
		}
		var current referenceSessionProjection
		if readReferenceConsumerJSON(response, &current) != nil || !verified(response, http.MethodGet, "/v1/session/get") || response.StatusCode != http.StatusOK ||
			!current.Authenticated || current.Session == nil || current.Session.ID != signed.SessionID || current.Principal == nil || current.Principal.TenantID == "" || current.Principal.UserID == "" || len(response.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatal("original Reference cookie did not authenticate its native session")
		}
		version, err := strconv.ParseUint(response.Header.Get("X-Session-Version"), 10, 64)
		if err != nil || version == 0 || len(response.Header.Values("X-Session-Version")) != 1 || response.Header.Get("X-Session-Version") != strconv.FormatUint(version, 10) {
			t.Fatal("original Reference session did not expose a canonical current version")
		}
		return current, version
	}
	before, version := readCurrent()
	if version > ^uint64(0)-2 {
		t.Fatal("original Reference session has no room for label set and clear")
	}
	input := identitytest.SessionCookieLabelRequest{Client: &browser, Origin: fixture.origin.String(), CSRF: proof,
		RequestKey: "m39-consumer-cookie-label-set", SessionID: signed.SessionID, ExpectedVersion: version, DeviceLabel: "Work laptop"}
	type updateProjection struct {
		CommandID     string `json:"commandID"`
		CommitOutcome string `json:"commitOutcome"`
		Session       *struct {
			ID      string `json:"id"`
			Version uint64 `json:"version"`
		} `json:"session"`
		Device *identitytest.SessionDevice `json:"device"`
		Error  string                      `json:"error"`
	}
	call := func(request identitytest.SessionCookieLabelRequest) (*http.Response, updateProjection, map[string]json.RawMessage) {
		t.Helper()
		response, err := identitytest.IdentitytestSessionCookieLabel(t, ctx, request)
		if err != nil || response == nil {
			t.Fatal("real Reference cookie label update did not return a response")
		}
		var payload json.RawMessage
		var result updateProjection
		var fields map[string]json.RawMessage
		if readReferenceConsumerJSON(response, &payload) != nil || !verified(response, http.MethodPost, "/v1/session/update") || response.StatusCode != http.StatusOK ||
			json.Unmarshal(payload, &result) != nil || json.Unmarshal(payload, &fields) != nil || fields == nil || result.CommitOutcome != "committed" || result.Error != "" ||
			response.Request.Header.Get("Origin") != fixture.origin.String() || response.Request.Header.Get("X-CSRF-Token") != request.CSRF || response.Request.Header.Get("Idempotency-Key") != request.RequestKey || response.Request.GetBody != nil {
			t.Fatal("real Reference cookie label update did not preserve its committed native response and original request")
		}
		if _, err := identity.ParseCommandID(result.CommandID); err != nil {
			t.Fatal("real Reference cookie label update lacks a canonical command identity")
		}
		return response, result, fields
	}
	fresh := func(request identitytest.SessionCookieLabelRequest) (string, string) {
		t.Helper()
		response, result, fields := call(request)
		if len(fields) != 4 || result.Session == nil || result.Device == nil || result.Session.ID != signed.SessionID || result.Session.Version != request.ExpectedVersion+1 ||
			result.Device.SessionID != signed.SessionID || result.Device.Label != request.DeviceLabel || !result.Device.Current || result.Device.Inactive {
			t.Fatal("fresh Reference label commit did not return its exact original-session update")
		}
		next := response.Header.Get("X-CSRF-Token")
		if _, err := session.ParseCSRFToken(next); err != nil || next == request.CSRF || next == proof || len(response.Header.Values("X-CSRF-Token")) != 1 ||
			len(response.Header.Values("X-Session-Version")) != 1 || response.Header.Get("X-Session-Version") != strconv.FormatUint(result.Session.Version, 10) {
			t.Fatal("fresh Reference label commit did not deliver its distinct current proof and successor version")
		}
		return result.CommandID, next
	}
	commandID, currentProof := fresh(input)
	// An intentional retry changes only the proof; the original body intent and
	// request key stay fixed, even though the committed session version advanced.
	input.CSRF = currentProof
	replayResponse, replay, replayFields := call(input)
	if len(replayFields) != 2 || replay.CommandID != commandID || replay.Session != nil || replay.Device != nil ||
		len(replayResponse.Header.Values("X-CSRF-Token")) != 0 || len(replayResponse.Header.Values("X-Session-Version")) != 0 {
		t.Fatal("current-proof exact Reference retry changed the command or redisclosed session/proof metadata")
	}
	clearInput := input
	clearInput.RequestKey, clearInput.ExpectedVersion, clearInput.DeviceLabel = "m39-consumer-cookie-label-clear", version+1, ""
	clearID, clearProof := fresh(clearInput)
	if clearID == commandID {
		t.Fatal("deliberate Reference label clear reused the earlier command")
	}
	after, currentVersion := readCurrent()
	currentCookies := browser.Jar.Cookies(fixture.origin)
	if currentVersion != version+2 || *after.Principal != *before.Principal || len(currentCookies) != 1 || currentCookies[0].Name != original[0].Name || currentCookies[0].Value != original[0].Value {
		t.Fatal("label set, retry or clear changed original cookie custody or authenticated owner")
	}
	if err := identitytest.IdentitytestSessionSignout(t, ctx, identitytest.SessionSignoutRequest{
		Client: &browser, Origin: fixture.origin.String(), CSRF: clearProof, CookiePolicy: fixture.policy,
	}); err != nil {
		t.Fatal("current clear proof did not safely sign out the original Reference session")
	}
	// The adopted fixture still has the original credential, so this observes
	// native revocation rather than merely testing a browser with no cookie.
	revoked, err := identitytest.IdentitytestSessionGet(t, ctx, identitytest.SessionGetRequest{
		Client: &browser, Origin: fixture.origin.String(), Session: &adopted,
	})
	var denied referenceSessionProjection
	if err != nil || revoked == nil || readReferenceConsumerJSON(revoked, &denied) != nil ||
		!verified(revoked, http.MethodGet, "/v1/session/get") || revoked.StatusCode != http.StatusOK ||
		denied.Authenticated || denied.Principal != nil || denied.Session != nil ||
		len(revoked.Header.Values("X-Session-Version")) != 0 || len(revoked.Header.Values("X-CSRF-Token")) != 0 {
		t.Fatal("revoked original cookie retained native session authentication or metadata")
	}
	t.Log("identitytest session cookie label verified")
}
