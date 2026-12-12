package identitytest_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"os"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

func TestReferenceAccountListLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_ACCOUNT_LIST_STDIN") != "1" {
		t.Skip("no isolated Reference linked-account inventory fixture supplied")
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
	response, err := identitytest.IdentitytestLogin(t, ctx, identitytest.PasswordLoginRequest{
		Client: &browser, Origin: fixture.origin.String(), Identifier: fixture.identifier,
		Password: fixture.password, CallbackURL: fixture.origin.String() + "/reset",
	})
	if err != nil || response == nil {
		t.Fatal("real Reference sign-in did not return a response")
	}
	var signed referenceSigninProjection
	if readReferenceConsumerJSON(response, &signed) != nil || response.StatusCode != http.StatusOK ||
		response.TLS == nil || len(response.TLS.VerifiedChains) == 0 ||
		!signed.SignedIn || signed.ChallengeRequired || signed.CommitOutcome != "committed" || signed.SessionID == "" {
		t.Fatal("real Reference did not issue an ordinary session for the linked-account inventory")
	}
	adopted, err := identitytest.NewSessionFixture(t, response, fixture.policy)
	if err != nil {
		t.Fatal("cannot adopt the original Reference sign-in session")
	}
	issued := response.Cookies()
	if len(issued) != 1 || issued[0].Name != fixture.cookieName {
		t.Fatal("unexpected original Reference cookie projection")
	}

	read := func(req identitytest.AccountListRequest, status int) map[string]json.RawMessage {
		t.Helper()
		res, err := identitytest.IdentitytestAccountList(t, ctx, req)
		if err != nil || res == nil {
			t.Fatal("linked-account inventory did not return a native response")
		}
		defer res.Body.Close()
		if res.StatusCode != status || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 ||
			res.Request == nil || res.Request.Method != http.MethodGet ||
			res.Request.URL == nil || res.Request.URL.String() != fixture.origin.String()+"/v1/account/list" ||
			res.Request.ContentLength != 0 || res.Request.Body != nil && res.Request.Body != http.NoBody ||
			len(res.Request.TransferEncoding) != 0 || len(res.Request.Trailer) != 0 ||
			res.Request.GetBody != nil || res.ProtoMajor != 1 ||
			len(res.Header.Values("Set-Cookie")) != 0 || len(res.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatal("linked-account inventory lost its verified read-only request or credential-free response")
		}
		for _, header := range []string{"Origin", "Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key", "Content-Type"} {
			if len(res.Request.Header.Values(header)) != 0 {
				t.Fatal("linked-account inventory added authority or metadata outside the native read contract")
			}
		}
		actual := res.Request.Cookies()
		if req.Session == nil && len(actual) != 0 || req.Session != nil &&
			(len(actual) != 1 || actual[0].Name != issued[0].Name || actual[0].Value != issued[0].Value) {
			t.Fatal("linked-account inventory did not use only the selected original session custody")
		}
		var body map[string]json.RawMessage
		if readReferenceConsumerJSON(res, &body) != nil || len(body) != 1 {
			t.Fatal("linked-account inventory returned a noncanonical or oversized response")
		}
		return body
	}

	request := identitytest.AccountListRequest{Client: fixture.client, Origin: fixture.origin.String(), Session: &adopted}
	body := read(request, http.StatusOK)
	var accounts []map[string]json.RawMessage
	if json.Unmarshal(body["accounts"], &accounts) != nil || len(accounts) != 1 || len(accounts[0]) != 3 {
		t.Fatal("linked-account inventory did not return the closed one-account projection")
	}
	var account struct {
		ID       string
		Provider string
		Version  uint64
	}
	row := accounts[0]
	if json.Unmarshal(row["accountID"], &account.ID) != nil || account.ID == "" ||
		json.Unmarshal(row["provider"], &account.Provider) != nil || account.Provider != "reference-oidc" ||
		json.Unmarshal(row["version"], &account.Version) != nil || account.Version == 0 {
		t.Fatal("linked-account inventory did not return the expected safe linked-provider metadata")
	}
	request.Session = nil
	denial := read(request, http.StatusForbidden)
	var code string
	if json.Unmarshal(denial["error"], &code) != nil || code != "denied" {
		t.Fatal("anonymous linked-account inventory did not return the expected safe denial")
	}
	t.Log("identitytest linked account inventory verified")
}
