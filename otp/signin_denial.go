package otp

import "time"

// EvaluateSigninDenial proposes one non-consuming denial against the existing
// signin challenge budget, even when the submitted code is correct. The native
// signin owner calls it after a definite refusal of the recipient's factor
// state, such as an enrolled user or a changed or missing factor authority, so
// that refusal spends the budget and answers exactly like a wrong code instead
// of revealing the account's MFA state. Only the signin purpose and Consume
// mode are accepted. It performs the same single bounded comparison and
// scope/version/expiry/key checks as EvaluateAttempt and never certifies a
// match. Errors return a zero proposal.
func (v Verifier) EvaluateSigninDenial(c Challenge, a AttemptCommand, primaryNow time.Time) (AttemptDecision, error) {
	if c.state == nil {
		return AttemptDecision{}, ErrInvalidChallenge
	}
	b, err := c.state.Continuation.Bindings()
	if err != nil {
		return AttemptDecision{}, ErrInvalidChallenge
	}
	if b.Scope.Purpose != PurposeSignin || a.state == nil || a.state.bindings.Mode != AttemptModeConsume {
		return AttemptDecision{}, ErrInvalidAttempt
	}
	return v.evaluateAttempt(c, a, primaryNow, true)
}
