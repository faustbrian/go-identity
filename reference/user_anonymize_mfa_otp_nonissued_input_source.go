package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// StageMFAOTPNonissuedInputRetirement lends the actual selected password-OTP
// phase to the existing kernel nonissued-input owner. The supplied original
// cascade admission, frozen consumer selection and terminal-denial lineage
// remain mandatory. It does not expose a route, authenticate a new session,
// acknowledge MFA, retire a live preparation or discover missing history.
//
// Install/validate the additive native nonissued-input migration before use.
// The caller owns a bounded primary transaction, must roll back every error,
// and commits the provisional result. The borrowed transaction must belong to
// this graph's identity database. Retained handles deny after graph close.
func (s *UserAnonymizationService) StageMFAOTPNonissuedInputRetirement(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeMFAOTPInputSelection) (kernel.UserAnonymizeMFAOTPInputResult, error) {
	var zero kernel.UserAnonymizeMFAOTPInputResult
	if ctx == nil || tx == nil {
		return zero, identity.InvalidInputError{Field: "reference_mfa_otp_nonissued_input"}
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, identity.InvalidInputError{Field: "reference_mfa_otp_nonissued_input"}
	}
	call, done, _, err := s.enter(ctx, scope.TenantID)
	if err != nil {
		return zero, err
	}
	defer done()
	owner := s.state.features.passwordOTP
	if owner == nil || owner.state == nil {
		return zero, identity.UnavailableError{}
	}
	state := owner.state()
	if state == nil || state.sender == nil {
		return zero, identity.UnavailableError{}
	}
	duration := state.sender.config.MaximumDuration
	if duration <= 0 {
		return zero, identity.UnavailableError{}
	}
	bounded, cancel := context.WithTimeout(call, min(duration, 5*time.Second))
	defer cancel()
	// This is the same real per-operation phase/registry/key composition as
	// OtpVerify/RecoverOtpVerify. compose performs no provider IO or issuance;
	// its request/source fields intentionally remain empty and unused.
	phase := &passwordOTPCompletionPhase{state: state}
	if err := phase.compose(); err != nil {
		return zero, err
	}
	return phase.coordinator.StageUserAnonymizeMFAOTPNonissuedInputErasure(bounded, tx, scope, original, selection)
}
