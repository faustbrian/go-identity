package otphttp_test

import (
	"context"
	"io"
	"strings"
	"testing"

	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

func TestSigninMalformedBodyEndedMidDecodeIsUnavailable(t *testing.T) {
	c, owner, _ := fixture(t)
	r := request(`{"flowID":`)
	ctx, cancel := context.WithCancel(r.Context())
	t.Cleanup(cancel)
	r = r.WithContext(ctx)
	// The body read finishes uncancelled, so DecodeJSON refuses the
	// malformed body with its own error; the request then ends before that
	// error is classified, which must answer unavailable, not invalid.
	otphttp.OverrideDecodedStep(t, cancel)
	got, _, _ := serveSignin(t, c, r)
	if got != (signinOutcome{503, "unavailable", "none", false}) || owner.attempts != 0 {
		t.Fatal("a request ended after decoding a malformed body was not unavailable", got)
	}
}

func TestSigninMalformedBodyIsInvalid(t *testing.T) {
	c, owner, _ := fixture(t)
	r := request(`{"flowID":`)
	r.Body = io.NopCloser(strings.NewReader(`{"flowID":`))
	got, _, _ := serveSignin(t, c, r)
	if got != (signinOutcome{400, "invalid_request", "none", false}) || owner.attempts != 0 {
		t.Fatal("a malformed body was not invalid", got)
	}
}

func TestSigninRefusesACommitWithoutASession(t *testing.T) {
	c, native, body := fixture(t)
	native.result = func(_ context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
		result := knobIssuance(t, c, r, issueKnobs{})
		result.Issuance.Session = session.Session{}
		return result, nil
	}
	got, out, _ := serveSignin(t, c, request(body))
	if got.status != 503 || got.code != "unavailable" || got.signedIn || out.SessionID != "" || native.attempts != 1 {
		t.Fatal("a committed sign-in without a session was admitted", got)
	}
}

func TestSendMalformedBodyEndedMidDecodeIsUnavailable(t *testing.T) {
	c, owner, r := sendFixture(t)
	ctx, cancel := context.WithCancel(r.Context())
	t.Cleanup(cancel)
	r = withSendBody(r.WithContext(ctx), `{"flowID":`)
	// DecodeJSON refuses the malformed body with its own error; the request
	// then ends before that error is classified, which must answer
	// unavailable before any command exists, not invalid.
	otphttp.OverrideDecodedStep(t, cancel)
	h, err := otphttp.NewEmailSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	status, out, _ := serveSend(t, h, r)
	if status != 503 || out.Error != "unavailable" || out.CommitOutcome != "none" || out.CommandID != "" || out.Accepted || owner.calls != 0 {
		t.Fatal("a send ended after decoding a malformed body was not unavailable", status, out)
	}
}
