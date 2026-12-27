package mfapostgres

import (
	"context"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
)

// OTPStepUpRateSource authenticates the current native session/CSRF and the
// confirmed OTP factor of an active step-up verification without comparing
// a code, issuing proof or reserving or debiting an attempt. It returns the
// fixed startup step-up challenge lifetime and the earliest original
// primary/session deadline, not a renewed lease, so an HTTP owner can bound
// its per-challenge quota before OtpVerify. OtpVerify independently checks
// the original send, current authority and atomic effects.
func (s *OTPActiveStepUpService) OTPStepUpRateSource(ctx context.Context, r mfa.OtpVerifyRequest) (lifetime time.Duration, until time.Time, err error) {
	if ctx == nil || s == nil || s.state == nil || r.StepUp == nil || r.Validate() != nil {
		return 0, time.Time{}, invalidAuthority()
	}
	state := s.state
	if !slices.Contains(state.config.AllowedOrigins, r.Origin) || !state.allows(r.StepUp.Purpose) {
		return 0, time.Time{}, identity.ForbiddenError{}
	}
	ctx, stop := context.WithTimeout(ctx, state.shared.config.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
		if cause := identity.CallerCause(ctx); cause != nil {
			err = cause
		}
		if err != nil {
			lifetime, until = 0, time.Time{}
		}
	}()
	if err = authorizeNativeMFAAction(ctx, state.shared, r.Caller, "identity.mfa.otp-verify"); err != nil {
		return 0, time.Time{}, err
	}
	primary, observed, err := state.config.Primary.PrepareOTPVerify(ctx, r)
	if err != nil {
		return 0, time.Time{}, err
	}
	snapshot, err := state.reader.ReadForStepUp(ctx, observed, string(r.FactorID))
	if err != nil {
		return 0, time.Time{}, err
	}
	meta, err := snapshot.Metadata()
	if err != nil {
		return 0, time.Time{}, err
	}
	until, err = primary.Deadline()
	if err != nil {
		return 0, time.Time{}, err
	}
	if meta.ValidUntil.Before(until) {
		until = meta.ValidUntil
	}
	if !time.Now().Before(until) {
		return 0, time.Time{}, identity.ForbiddenError{}
	}
	return state.config.TTL, until, nil
}
