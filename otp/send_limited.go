package otp

import (
	"strconv"
	"time"
)

// SendLimitedError is a definite refusal of an OTP send by its send family
// (a code was sent too recently for the resend interval, or the hourly send
// limit is reached) or by the risk policy's throttle. RetryAfter is the remaining wait, at least one second and
// at most an hour; a same-key retry reports the wait remaining then. Nothing
// was sent or charged.
type SendLimitedError struct {
	RetryAfter time.Duration
}

func (e SendLimitedError) Error() string {
	return "otp: send limited; retry after " + strconv.FormatInt(int64(e.RetryAfter/time.Second), 10) + "s"
}

// NewSendLimitedError bounds retry to whole seconds in 1s..1h, rounding up.
func NewSendLimitedError(retry time.Duration) SendLimitedError {
	if retry < time.Second {
		retry = time.Second
	}
	if retry > time.Hour {
		retry = time.Hour
	}
	return SendLimitedError{RetryAfter: (retry + time.Second - 1) / time.Second * time.Second}
}
