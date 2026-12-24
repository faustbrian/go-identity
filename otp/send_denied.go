package otp

import identity "github.com/faustbrian/go-identity"

// SendDeniedError is a definite risk denial of an OTP send, decided before
// any send effect and journaled as the key's NotCommitted result: a same-key
// retry returns it again. Cause is the owner's journaled refusal; Unwrap
// returns it, or identity.ForbiddenError when it is nil. Nothing was sent.
type SendDeniedError struct {
	Cause error
}

func (SendDeniedError) Error() string { return "otp: send denied" }

// Unwrap exposes the owner's refusal, a definite ForbiddenError.
func (e SendDeniedError) Unwrap() error {
	if e.Cause == nil {
		return identity.ForbiddenError{}
	}
	return e.Cause
}
