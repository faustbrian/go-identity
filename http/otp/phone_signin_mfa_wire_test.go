package otphttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// oversizedMFAOwner commits a challenge-only result whose proof wire is
// longer than the X-MFA-Token header admits.
type oversizedMFAOwner struct {
	phoneSigninOwner
	wire string
}

func (o *oversizedMFAOwner) Signin(_ context.Context, r otp.SigninRequest) (otp.SigninResult, error) {
	o.attempts++
	var unused string
	fresh := phoneMFAResult(o.t, o.config.Now(), issuance(o.t, o.config, r), false, &unused)
	next, _ := fresh.Continuation.(otp.MFASigninContinuation)
	continuation, _, err := next.Bindings()
	if err != nil {
		o.t.Fatal(err)
	}
	payload, err := continuation.CapabilityPayload("https://issuer.test")
	if err != nil {
		o.t.Fatal(err)
	}
	for i := range 15 {
		payload.Audiences = append(payload.Audiences, strings.Repeat(string(rune('a'+i)), 250))
	}
	signer, err := capability.NewHMACSHA256Signer("test-key", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		o.t.Fatal(err)
	}
	if o.wire, err = capability.Issue(o.t.Context(), payload, signer, capability.DefaultLimits()); err != nil || len(o.wire) <= 4096 {
		o.t.Fatal("oversized proof wire", err, len(o.wire))
	}
	proof, err := capability.ParseProof(o.wire, capability.DefaultLimits())
	if err != nil {
		o.t.Fatal(err)
	}
	b, _ := fresh.Recovery.Bindings()
	result, err := otp.NewMFASigninResult(session.IssueResult{CommandID: b.Attempt.CommandID, CommitOutcome: identity.CommitOutcomeCommitted}, fresh.Recovery, continuation, proof)
	if err != nil {
		o.t.Fatal(err)
	}
	return result, nil
}

func TestPhoneSigninMFARefusesAnOversizedChallengeProof(t *testing.T) {
	c, _, body := fixture(t)
	owner := &oversizedMFAOwner{phoneSigninOwner: phoneSigninOwner{t: t, config: c, channel: otp.ChannelSMS, kind: identity.IdentifierPhone}}
	c.Service, c.Source = owner, owner
	c.MFAContinuation = true
	h, err := otphttp.NewPhoneSigninHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	r := request(body)
	r.URL.Path = "/v1/phone/signin"
	r.RequestURI = r.URL.RequestURI()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out otphttp.SigninResponse
	if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Error != "unavailable" || out.CommitOutcome != "committed" ||
		out.ChallengeRequired || out.ChallengeID != "" || out.SignedIn || w.Header().Get("X-MFA-Token") != "" || strings.Contains(w.Body.String(), owner.wire[:64]) ||
		len(w.Result().Cookies()) != 0 || owner.attempts != 1 {
		t.Fatal("an oversized challenge proof reached the header", w.Code, w.Body.String())
	}
}
