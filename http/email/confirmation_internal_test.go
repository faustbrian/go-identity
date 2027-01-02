package emailhttp

import (
	"errors"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// Attempt hands middleware a detached copy: editing it never reaches the
// response the handler will write.
func TestConfirmationAttemptIsDetached(t *testing.T) {
	t.Parallel()
	if out, entered := (ConfirmationState{}).Attempt(); out.CommitOutcome != "none" || entered {
		t.Fatal("an empty state reported an attempt")
	}
	attempt := &confirmationAttempt{entered: true, out: ConfirmationResponse{CommitOutcome: "committed",
		Address: &ConfirmedAddress{IdentifierID: "a"}, Recovery: &ConfirmationRecovery{UserID: "u"}, Signin: &VerificationSigninResponse{SessionID: "s"}}}
	out, entered := ConfirmationState{input: &confirmationInput{attempt: attempt}}.Attempt()
	if !entered || out.Address.IdentifierID != "a" || out.Recovery.UserID != "u" || out.Signin.SessionID != "s" {
		t.Fatal("the attempt copy lost its metadata")
	}
	out.Address.IdentifierID, out.Recovery.UserID, out.Signin.SessionID = "x", "x", "x"
	if attempt.out.Address.IdentifierID != "a" || attempt.out.Recovery.UserID != "u" || attempt.out.Signin.SessionID != "s" {
		t.Fatal("middleware edited the handler's response through the copy")
	}
}

func TestConfirmationFailureHelpers(t *testing.T) {
	t.Parallel()
	if got := (failure{403, "invalid_verification", 0}).Error(); got != "identity.http.email.invalid_verification" {
		t.Fatal("failure code lost", got)
	}
	if a := attemptFor(nil); a == nil || a.out.CommitOutcome != "none" || a.entered {
		t.Fatal("a missing request produced an entered attempt")
	}
	limited := rateFailure(identityhttp.AuthRateResult{RetryAfter: 5 * time.Second}, identityhttp.ErrRateLimited)
	var f failure
	if !errors.As(limited, &f) || f.status != 429 || f.code != "rate_limited" || f.retry != 5*time.Second {
		t.Fatal("a rate refusal was not a 429 with its retry", limited)
	}
	if rateFailure(identityhttp.AuthRateResult{}, nil) != identityhttp.ErrUnavailable {
		t.Fatal("a refused admission without an error was not unavailable")
	}
	if _, err := newConfirmationOperation(ConfirmationConfig{}, nil, nil, nil, "identity.email.unknown", nil); err != identityhttp.ErrInvalidInput {
		t.Fatal("an unknown confirmation action was composed", err)
	}
}
