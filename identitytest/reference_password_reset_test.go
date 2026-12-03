package identitytest_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/url"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

func exerciseReferencePasswordReplacement(t *testing.T, ctx context.Context, browser *http.Client, origin *url.URL, recipient, oldPassword string, user identity.UserID, tenant identity.TenantID, original *http.Response, policy session.CookiePolicy, complete func(newPassword, synchronizer string)) *http.Response {
	t.Helper()
	login := func(password string) *http.Response {
		t.Helper()
		response, err := identitytest.IdentitytestLogin(t, ctx, identitytest.PasswordLoginRequest{
			Client: browser, Origin: origin.String(), Identifier: recipient, Password: password, CallbackURL: origin.String() + "/confirm",
		})
		if err != nil {
			t.Fatal("public password login dialog failed")
		}
		t.Cleanup(func() { _ = response.Body.Close() })
		return response
	}
	retain := func(response *http.Response) (*http.Client, string) {
		t.Helper()
		var signed referenceSigninProjection
		if readReferenceConsumerJSON(response, &signed) != nil || response.StatusCode != http.StatusOK || !signed.SignedIn || signed.CommitOutcome != "committed" || signed.SessionID == "" {
			t.Fatal("prerequisite native password session did not commit")
		}
		fixture, err := identitytest.NewSessionFixture(t, response, policy)
		if err != nil {
			t.Fatal("could not retain original native cookie")
		}
		cookies, err := identitytest.IdentitytestCookies(ctx, identitytest.IdentitytestCookiesRequest{Session: fixture})
		if err != nil {
			t.Fatal("could not isolate original native cookie")
		}
		originalBrowser := *browser
		originalBrowser.Jar = cookies.Jar
		return &originalBrowser, signed.SessionID
	}
	read := func(client *http.Client) referenceSessionProjection {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String()+"/v1/session/get", nil)
		if err != nil {
			t.Fatal("could not construct current-session request")
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("actual Reference session read failed")
		}
		var current referenceSessionProjection
		if readReferenceConsumerJSON(response, &current) != nil || response.StatusCode != http.StatusOK {
			t.Fatal("actual Reference session read returned an invalid response")
		}
		return current
	}
	first, firstID := retain(original)
	recent := login(oldPassword)
	second, secondID := retain(recent)
	if firstID == secondID {
		t.Fatal("expected two independently issued original sessions")
	}
	for _, predecessor := range []struct {
		client *http.Client
		id     string
	}{{first, firstID}, {second, secondID}} {
		current := read(predecessor.client)
		if !current.Authenticated || current.Principal == nil || current.Principal.TenantID != tenant || current.Principal.UserID != user || current.Session == nil || current.Session.ID != predecessor.id {
			t.Fatal("original predecessor was not active for the same verified subject")
		}
	}
	var replacement [32]byte
	if _, err := rand.Read(replacement[:]); err != nil {
		t.Fatal("could not generate a disposable replacement password")
	}
	newPassword := hex.EncodeToString(replacement[:])
	complete(newPassword, recent.Header.Get("X-CSRF-Token"))
	for _, predecessor := range []*http.Client{first, second} {
		if current := read(predecessor); current.Authenticated || current.Session != nil || current.Principal != nil {
			t.Fatal("committed password replacement left an original session active")
		}
	}
	rejected := login(oldPassword)
	var failed referenceSigninProjection
	if readReferenceConsumerJSON(rejected, &failed) != nil || rejected.StatusCode == http.StatusOK || failed.SignedIn || len(rejected.Cookies()) != 0 {
		t.Fatal("committed password replacement did not reject the original password")
	}
	return login(newPassword)
}

func completeReferencePasswordReset(t *testing.T, ctx context.Context, browser *http.Client, origin *url.URL, capture identitytest.VerificationMailCapture, recipient, newPassword string) {
	t.Helper()
	requestID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("could not generate native reset-request command")
	}
	completionID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("could not generate native completion command")
	}
	response, err := identitytest.IdentitytestPasswordReset(t, ctx, identitytest.PasswordResetRequest{
		Client: browser, Origin: origin.String(), Recipient: recipient, NewPassword: newPassword, Capture: capture,
		RequestKey: "reset-" + string(requestID), RequestCommandID: requestID, CompleteCommandID: completionID,
	})
	if err != nil {
		t.Fatal("public password reset dialog failed")
	}
	var complete struct {
		Completed         bool               `json:"completed"`
		CommitOutcome     string             `json:"commitOutcome"`
		CommandID         identity.CommandID `json:"commandID"`
		CredentialVersion uint64             `json:"credentialVersion"`
		SessionsRevoked   bool               `json:"sessionsRevoked"`
	}
	if readReferenceConsumerJSON(response, &complete) != nil || response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || !complete.Completed || complete.CommitOutcome != "committed" || complete.CommandID != completionID || complete.CredentialVersion != 2 || !complete.SessionsRevoked || len(response.Cookies()) != 0 {
		t.Fatalf("native reset did not commit and revoke with the original command (HTTP %d)", response.StatusCode)
	}
}
