package identitytest_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestReferenceAccountProviderInfoLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_PROVIDER_INFO_STDIN") != "1" {
		t.Skip("no isolated Reference provider metadata fixture supplied")
	}
	var input struct {
		referencePasswordLoopbackInput
		AccountID    identity.AccountID
		TokenVersion uint64
	}
	readReferencePasswordLoopbackInput(t, &input)
	if _, err := identity.ParseAccountID(string(input.AccountID)); err != nil || input.TokenVersion == 0 {
		t.Fatal("invalid provider metadata fixture selector")
	}
	fixture := newReferencePasswordLoopbackFixture(t, input.referencePasswordLoopbackInput)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create an isolated password client")
	}
	browser := *fixture.client
	browser.Jar = jar
	origin := fixture.origin.String()
	response, err := identitytest.IdentitytestLogin(t, ctx, identitytest.PasswordLoginRequest{
		Client: &browser, Origin: origin, Identifier: fixture.identifier, Password: fixture.password, CallbackURL: origin + "/reset",
	})
	if err != nil || response == nil {
		t.Fatal("real Reference sign-in did not return a response")
	}
	var signed referenceSigninProjection
	if readReferenceConsumerJSON(response, &signed) != nil || response.StatusCode != http.StatusOK ||
		response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
		!signed.SignedIn || signed.ChallengeRequired || signed.CommitOutcome != "committed" || signed.SessionID == "" {
		t.Fatal("real Reference did not issue an ordinary session for provider metadata")
	}
	adopted, err := identitytest.NewSessionFixture(t, response, fixture.policy)
	issued := response.Cookies()
	if err != nil || len(issued) != 1 || issued[0].Name != fixture.cookieName {
		t.Fatal("cannot adopt the original Reference sign-in session")
	}
	path := origin + "/v1/account/provider-info?" + (url.Values{"accountID": {string(input.AccountID)}}).Encode()
	read := func(req identitytest.AccountProviderInfoRequest, status int) map[string]json.RawMessage {
		t.Helper()
		res, err := identitytest.IdentitytestAccountProviderInfo(t, ctx, req)
		if err != nil || res == nil {
			t.Fatal("provider metadata did not return a native response")
		}
		defer res.Body.Close()
		if res.StatusCode != status || !referenceAdminInventoryHTTPS(res, path, http.MethodGet) || res.Request.ContentLength != 0 ||
			len(res.Header.Values("Set-Cookie")) != 0 || len(res.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatalf("provider metadata lost its verified read-only request or native response (HTTP %d)", res.StatusCode)
		}
		cookies := res.Request.Cookies()
		if req.Session == nil && len(cookies) != 0 || req.Session != nil &&
			(len(cookies) != 1 || cookies[0].Name != issued[0].Name || cookies[0].Value != issued[0].Value) {
			t.Fatal("provider metadata sent different session custody")
		}
		var body map[string]json.RawMessage
		if readReferenceConsumerJSON(res, &body) != nil {
			t.Fatal("provider metadata did not return the bounded native JSON response")
		}
		return body
	}
	request := identitytest.AccountProviderInfoRequest{Client: fixture.client, Origin: origin, Session: &adopted, AccountID: input.AccountID}
	metadata := read(request, http.StatusOK)
	var version uint64
	if len(metadata) != 3 || string(metadata["providerID"]) != `"refresh-fixture"` || string(metadata["providerSubject"]) != `"42"` ||
		json.Unmarshal(metadata["tokenVersion"], &version) != nil || version != input.TokenVersion {
		t.Fatal("provider metadata did not preserve the exact safe native projection")
	}
	request.Session = nil
	denial := read(request, http.StatusForbidden)
	if len(denial) != 1 || string(denial["error"]) != `"denied"` {
		t.Fatal("anonymous provider metadata did not return the native safe denial")
	}
	t.Log("identitytest native provider metadata verified")
}
