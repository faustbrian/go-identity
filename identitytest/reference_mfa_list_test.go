package identitytest_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/identitytest"
)

func TestReferenceMFAListLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_MFA_LIST_STDIN") != "1" {
		t.Skip("no isolated Reference MFA inventory fixture supplied")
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
		t.Fatal("real Reference did not issue an ordinary session for the known-empty MFA inventory")
	}
	adopted, err := identitytest.NewSessionFixture(t, response, fixture.policy)
	if err != nil {
		t.Fatal("cannot adopt the original Reference sign-in session")
	}
	issued := response.Cookies()
	if len(issued) != 1 || issued[0].Name != fixture.cookieName {
		t.Fatal("unexpected original Reference cookie projection")
	}

	read := func(session *identitytest.SessionFixture, status int, dest any) {
		t.Helper()
		res, err := identitytest.IdentitytestMFAList(t, ctx, identitytest.MFAListRequest{
			Client: fixture.client, Origin: fixture.origin.String(), Session: session,
		})
		if err != nil || res == nil {
			t.Fatal("MFA inventory did not return a native response")
		}
		defer res.Body.Close()
		if res.StatusCode != status || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 ||
			res.Request == nil || res.Request.Method != http.MethodGet ||
			res.Request.URL == nil || res.Request.URL.String() != fixture.origin.String()+"/v1/mfa/list" ||
			res.Request.ContentLength != 0 || res.Header.Get("Cache-Control") != "no-store" ||
			len(res.Header.Values("Set-Cookie")) != 0 || len(res.Header.Values("X-CSRF-Token")) != 0 {
			t.Fatal("MFA inventory lost its verified read-only request or credential-free response")
		}
		actual := res.Request.Cookies()
		if session == nil && len(actual) != 0 || session != nil &&
			(len(actual) != 1 || actual[0].Name != issued[0].Name || actual[0].Value != issued[0].Value) {
			t.Fatal("MFA inventory did not use only the selected session custody")
		}
		limited := &io.LimitedReader{R: res.Body, N: 262145}
		decoder := json.NewDecoder(limited)
		decoder.DisallowUnknownFields()
		if decoder.Decode(dest) != nil || decoder.Decode(new(any)) != io.EOF || limited.N == 0 {
			t.Fatal("MFA inventory returned a noncanonical or oversized response")
		}
	}
	var inventory struct {
		Factors           []json.RawMessage `json:"factors"`
		TrustedDevices    []json.RawMessage `json:"trustedDevices"`
		RecoveryCodeCount *uint32           `json:"recoveryCodeCount"`
	}
	read(&adopted, http.StatusOK, &inventory)
	if inventory.Factors == nil || len(inventory.Factors) != 0 || inventory.TrustedDevices == nil ||
		len(inventory.TrustedDevices) != 0 || inventory.RecoveryCodeCount == nil || *inventory.RecoveryCodeCount != 0 {
		t.Fatal("known-empty MFA inventory returned unexpected metadata")
	}
	var denial struct {
		Error string `json:"error"`
	}
	read(nil, http.StatusForbidden, &denial)
	if denial.Error != "denied" {
		t.Fatal("anonymous MFA inventory did not return the expected safe denial")
	}
	t.Log("identitytest self MFA inventory verified")
}
