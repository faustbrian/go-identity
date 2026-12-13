package identitytest_test

import (
	"bytes"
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

// TestReferencePhonePasswordLoginLoopback receives one real verified-phone
// account through the Reference parent's bounded private pipe. The child drives
// the published helper and checks the original sessions against that same graph.
func TestReferencePhonePasswordLoginLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_PHONE_PASSWORD_LOGIN_STDIN") != "1" {
		t.Skip("no isolated Reference phone password login fixture supplied")
	}
	var input struct {
		Origin, Certificate, PhoneNumber, Password, CallbackURL, CookieName string
		TenantID, UserID                                                    string
		SameSite                                                            int
	}
	wire, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
	defer clear(wire)
	decoder := json.NewDecoder(bytes.NewReader(wire))
	decoder.DisallowUnknownFields()
	if err != nil || len(wire) > 16384 || decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF ||
		len(input.PhoneNumber) < 1 || len(input.PhoneNumber) > 1024 || len(input.Password) < 1 || len(input.Password) > 16384 ||
		input.CallbackURL == "" || len(input.CallbackURL) > 2048 || input.TenantID == "" || input.UserID == "" || input.SameSite != int(http.SameSiteStrictMode) {
		t.Fatal("invalid private Reference phone password login fixture")
	}
	defer func() { input.PhoneNumber, input.Password = "", "" }()
	fixture := newReferencePasswordLoopbackFixture(t, referencePasswordLoopbackInput{
		Origin: input.Origin, Certificate: input.Certificate, Identifier: input.PhoneNumber, Password: input.Password, CookieName: input.CookieName,
	})
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	for _, remember := range []bool{false, true} {
		name := "browser"
		if remember {
			name = "persistent"
		}
		if !t.Run(name, func(t *testing.T) {
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal("cannot create isolated Reference phone browser")
			}
			browser := *fixture.client
			browser.Jar = jar
			response, err := identitytest.IdentitytestPhonePasswordLogin(t, ctx, identitytest.PhonePasswordLoginRequest{
				Client: &browser, Origin: fixture.origin.String(), PhoneNumber: input.PhoneNumber,
				Password: input.Password, CallbackURL: input.CallbackURL, Remember: &remember,
			})
			if err != nil || response == nil {
				t.Fatal("real Reference phone password dialog did not return a response")
			}
			defer response.Body.Close()
			request := response.Request
			if response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 ||
				request == nil || request.URL == nil || request.Method != http.MethodPost || request.URL.String() != fixture.origin.String()+"/v1/phone/password-signin" ||
				request.Header.Get("Origin") != fixture.origin.String() || request.Header.Get("Content-Type") != "application/json" || request.Header.Get("Authorization") != "" ||
				len(response.Header.Values("Set-Cookie")) != 1 || len(response.Header.Values("X-CSRF-Token")) != 1 || response.Header.Get("X-CSRF-Token") == "" {
				t.Fatal("real Reference phone signin lost original request, TLS or response custody")
			}
			var signed referenceSigninProjection
			if readReferenceConsumerJSON(response, &signed) != nil || !signed.SignedIn || signed.CommitOutcome != "committed" ||
				signed.SessionID == "" || signed.CommandID == "" || signed.ChallengeRequired || signed.Error != "" {
				t.Fatal("real Reference phone signin did not commit its original native session")
			}
			cookies := response.Cookies()
			if len(cookies) != 1 {
				t.Fatal("real Reference phone signin did not issue exactly one ordinary session")
			}
			cookie := cookies[0]
			if cookie.Name != input.CookieName || cookie.Value == "" || cookie.Domain != "" || cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly || cookie.Partitioned || cookie.SameSite != http.SameSite(input.SameSite) {
				t.Fatal("real Reference phone signin changed its native session cookie policy")
			}
			if remember {
				if cookie.MaxAge <= 0 || !cookie.Expires.After(time.Now()) {
					t.Fatal("real Reference phone remember choice did not persist its original cookie")
				}
			} else if cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
				t.Fatal("real Reference phone browser choice unexpectedly persisted its cookie")
			}
			if _, err := identitytest.NewSessionFixture(t, response, fixture.policy); err != nil {
				t.Fatal("cannot adopt original committed Reference phone session")
			}
			read, err := http.NewRequestWithContext(ctx, http.MethodGet, fixture.origin.String()+"/v1/session/get", nil)
			if err != nil {
				t.Fatal("cannot construct native phone current-session read")
			}
			currentResponse, err := browser.Do(read)
			if err != nil || currentResponse == nil {
				t.Fatal("real Reference phone current-session read failed")
			}
			var current referenceSessionProjection
			if readReferenceConsumerJSON(currentResponse, &current) != nil || currentResponse.StatusCode != http.StatusOK || currentResponse.TLS == nil || len(currentResponse.TLS.VerifiedChains) == 0 ||
				currentResponse.Request == nil || currentResponse.Request.URL == nil || currentResponse.Request.Method != http.MethodGet || currentResponse.Request.URL.String() != read.URL.String() ||
				!current.Authenticated || current.Principal == nil || string(current.Principal.TenantID) != input.TenantID || string(current.Principal.UserID) != input.UserID || current.Session == nil || current.Session.ID != signed.SessionID {
				t.Fatal("real Reference did not authenticate the original phone session cookie")
			}
		}) {
			return
		}
	}
	t.Log("identitytest phone password login verified")
}
