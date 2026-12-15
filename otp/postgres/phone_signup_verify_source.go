package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
)

// ResolvePhoneSignupVerifySource authenticates the original signup Send and
// actual pre-auth cookie, then requires its current flow and directory authority.
// The redacted projection retains original pre-auth, Send/challenge identities,
// absolute challenge validity and native signup SMS provenance, never a number.
// It is not a discovery endpoint or an authority lease: Verify independently
// rechecks and consumes the original challenge without extending its lifetime.
// No code comparison, attempt debit, command creation, mutation or credential
// delivery occurs.
// Calls borrow the Send pool, honor caller/Send deadlines, retain no request
// state and are concurrent-safe. Zero services and suppressed originals deny.
func (service *PhoneSignupVerifyService) ResolvePhoneSignupVerifySource(ctx context.Context, r phone.SignupVerifySourceRequest) (result phone.SignupVerifySource, err error) {
	s := service.state()
	if ctx == nil || s == nil {
		return result, ErrInvalidCommand
	}
	if err := r.Validate(); err != nil {
		return result, err
	}
	ctx, stop := context.WithTimeout(ctx, s.sender.timeout)
	defer stop()
	defer func() {
		if recover() != nil {
			result, err = phone.SignupVerifySource{}, ErrUnavailable
		}
	}()
	original, custody, flow, err := s.source(ctx, r.TenantID, r.Caller, r.Flow, r.SendCommandID)
	if err != nil {
		return result, err
	}
	spec, _ := original.Feature()
	issued, err := custody.challenge.Bindings()
	if err != nil {
		return result, identity.ForbiddenError{}
	}
	continuation, err := issued.Continuation.Bindings()
	if err != nil || continuation.Scope.Channel != otp.ChannelSMS || continuation.Scope.Purpose != otp.PurposePhoneVerification {
		return result, identity.ForbiddenError{}
	}
	preauth, signup := phoneSignupContinuation(issued.Continuation)
	bound, err := preauth.Bindings()
	if !signup || err != nil {
		return result, identity.ForbiddenError{}
	}
	if err := s.requireCurrent(ctx, spec.Binding, custody.authority, flow); err != nil {
		return result, err
	}
	return phone.NewSignupVerifySource(phone.SignupVerifySourceBindings{TenantID: spec.Binding.TenantID, PreAuthTransactionID: bound.Binding.ID,
		SendCommandID: spec.Binding.CommandID, ChallengeID: continuation.Scope.ChallengeID, Purpose: continuation.Scope.Purpose,
		Channel: continuation.Scope.Channel, Signup: signup, IssuedAt: issued.IssuedAt, ExpiresAt: issued.ExpiresAt})
}
