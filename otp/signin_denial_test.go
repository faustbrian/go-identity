package otp_test

import (
	"context"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-identity/otp"
)

// A signin denial with the correct code proposes exactly what a wrong code
// proposes, so a refused factor state is indistinguishable from a wrong code.
func TestSigninDenialChargesLikeAWrongCode(t *testing.T) {
	s, verifier, _ := challengeFixture(t)
	challenge, err := otp.NewChallenge(s)
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := otp.NewAttemptIssuer(1, [32]byte{3})
	correct, _ := auth.NewOneTimeCode("123456")
	wrong, _ := auth.NewOneTimeCode("234567")
	right, _ := issuer.Prepare(context.Background(), s.Continuation, otp.AttemptModeConsume, s.Version, correct)
	bad, _ := issuer.Prepare(context.Background(), s.Continuation, otp.AttemptModeConsume, s.Version, wrong)
	if reserved, err := verifier.EvaluateAttempt(challenge, right, s.IssuedAt); err != nil || reserved.Outcome != otp.AttemptReserved {
		t.Fatal("success control did not reserve", err)
	}
	wrongDecision, err := verifier.EvaluateAttempt(challenge, bad, s.IssuedAt)
	if err != nil || wrongDecision.Outcome != otp.AttemptDenied {
		t.Fatal("wrong-code control did not deny", err)
	}
	for name, attempt := range map[string]otp.AttemptCommand{"correct": right, "wrong": bad} {
		denied, err := verifier.EvaluateSigninDenial(challenge, attempt, s.IssuedAt)
		if err != nil || denied != wrongDecision {
			t.Fatal("a signin denial did not propose exactly the wrong-code charge", name, err, denied, wrongDecision)
		}
	}
	check, _ := issuer.Prepare(context.Background(), s.Continuation, otp.AttemptModeCheck, s.Version, correct)
	if _, err := verifier.EvaluateSigninDenial(challenge, check, s.IssuedAt); err == nil {
		t.Fatal("a signin denial accepted a metered check")
	}
	recovery, recoveryVerifier, recoveryIssuer, code := phoneRecoveryChallenge(t)
	foreign, _ := otp.NewChallenge(recovery)
	attempt, _ := recoveryIssuer.Prepare(context.Background(), recovery.Continuation, otp.AttemptModeConsume, recovery.Version, code)
	if _, err := recoveryVerifier.EvaluateSigninDenial(foreign, attempt, recovery.IssuedAt); err == nil {
		t.Fatal("a signin denial accepted a password-reset challenge")
	}
}
