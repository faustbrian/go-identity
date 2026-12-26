//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	"github.com/faustbrian/go-identity/reference"
)

// proveReferenceCaptchaTOTPCompletion enrolls TOTP through the real workflow
// from a CAPTCHA-verified known-empty session, then proves the next
// CAPTCHA-verified attempt continues to a TOTP challenge that consumes the
// CAPTCHA use, and that TOTP completion under the primary's own variant signs
// in without asking for another CAPTCHA.
func proveReferenceCaptchaTOTPCompletion(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, client *http.Client, base, origin, callback, schema, variant string, signin func(string) referenceCaptchaMFAStarted) {
	t.Helper()
	session := signin(referenceFreshCaptchaToken)
	if session.response.StatusCode != http.StatusOK || !session.out.SignedIn {
		t.Fatal("CAPTCHA sign-in of a known-empty account did not sign in", variant, session.response.StatusCode, session.out.Error)
	}
	var factor mfa.FactorID
	var secret []byte
	enrollment := f
	// This journey completes the factor itself: the enrollment proof runs
	// no primary's own follow-on sign-in.
	enrollment.usernameTOTP, enrollment.phoneTOTP = false, false
	enrollment.mfaEnableKey = "reference-captcha-totp-enable-" + variant
	enrollment.afterTOTPEnrollment = func(id mfa.FactorID, s []byte) {
		factor, secret = id, bytes.Clone(s)
	}
	proveReferenceMFAEnrollment(t, ctx, enrollment, features, client, base, origin, session.response.Cookies(), session.response.Header.Get("X-CSRF-Token"), session.out.SessionID, false)
	if factor == "" || len(secret) == 0 {
		t.Fatal("TOTP enrollment yielded no factor", variant)
	}
	defer clear(secret)
	challenge := signin(referenceLaterCaptchaToken)
	if challenge.response.StatusCode != http.StatusOK || !challenge.out.ChallengeRequired || challenge.out.SignedIn || challenge.response.Header.Get("X-MFA-Token") == "" || len(challenge.response.Cookies()) != 0 {
		t.Fatal("a CAPTCHA-verified TOTP account did not continue to MFA", variant, challenge.response.StatusCode, challenge.out.Error)
	}
	var state string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT state FROM `+schema+`.captcha_issued_evidence WHERE tenant_id=$1 AND anonymous_flow_id=$2`, otpTenant, string(challenge.flow)).Scan(&state); err != nil || state != "finalized" {
		t.Fatal("the TOTP challenge did not consume the CAPTCHA use", variant, state, err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"commandID": command, "preAuthID": challenge.flow, "challengeID": challenge.out.ChallengeID, "factorID": factor, "token": challenge.response.Header.Get("X-MFA-Token"),
		"code": passwordMFAFixtureCode(secret, time.Now().Add(30*time.Second)), "callbackURL": callback, "trustDevice": false})
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/mfa/totp-verify", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Origin", origin)
	request.Header.Set("Content-Type", "application/json")
	if variant != "" {
		request.Header.Set("X-MFA-Variant", variant)
	}
	for _, cookie := range challenge.cookies {
		request.AddCookie(cookie)
	}
	transport := *client
	transport.Jar = nil
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := transport.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	wire, readErr := io.ReadAll(io.LimitReader(response.Body, 65537))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || response.StatusCode != http.StatusOK || len(response.Cookies()) == 0 || !bytes.Contains(wire, []byte(`"signedIn":true`)) {
		t.Fatal("TOTP completion of a CAPTCHA-verified challenge failed", variant, response.StatusCode, string(wire))
	}
}
