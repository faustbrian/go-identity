package otp

import (
	"time"

	identity "github.com/faustbrian/go-identity"
)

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

// SigninDeniedError is a definite, charged signin denial: the attempt spent
// its budget and its journal ended not committed, whether the code was wrong
// or the recipient's factor state was refused. It wraps NotCommittedError. A
// rollback after a server fault is NotCommitted too but is never this error,
// so transports can answer only the charged denial as a generic refusal.
type SigninDeniedError struct{ CommandID identity.CommandID }

func (SigninDeniedError) Error() string { return "otp: signin denied" }

// Unwrap keeps the not-committed outcome in the error chain.
func (e SigninDeniedError) Unwrap() error { return identity.NotCommittedError{CommandID: e.CommandID} }
