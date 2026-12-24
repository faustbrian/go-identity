package postgres

import (
	"context"

	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/phone"
)

// KeyedSendReplay reports whether r's idempotency key already maps, under the
// exact intent Send would resolve, to a committed send command. A transport may
// then skip its destination budget (never its IP budget), because Send of the
// same request only replays that immutable receipt: a committed journal record
// never executes again, issues no new code and creates no delivery. Suppressed sends for absent or
// unregistered destinations commit their own no-op command, so this answer
// does not depend on whether the destination exists.
//
// It reads only: no transaction, preparation, debit, journal write or code. An
// absent key, a changed intent, a record that is not committed (refused,
// released, in progress or unknown) and every error return false; callers must
// then admit the request normally. True grants no authority: Send still
// authenticates and replays the original request itself.
func (s *SendService) KeyedSendReplay(ctx context.Context, r otp.SendRequest) (bool, error) {
	if r.Validate() != nil {
		return false, ErrInvalidCommand
	}
	return s.keyedReplay(ctx, r, nil)
}

// keyedReplay reads the committed state of the key send resolves for r and
// email, without preparing, debiting or writing anything.
func (s *SendService) keyedReplay(ctx context.Context, r otp.SendRequest, email *otp.EmailVerificationSendRequest) (bool, error) {
	if ctx == nil || s == nil || s.owner == nil || s.coordinator == nil || email != nil && (s.owner.store.emailVerification == nil || email.Validate() != nil) {
		return false, ErrInvalidCommand
	}
	ctx, stop := context.WithTimeout(ctx, s.timeout)
	defer stop()
	k, err := s.sendKey(r, email)
	if err != nil {
		return false, err
	}
	// A suppressed send journals its own no-op operation under the same key;
	// counting it keeps the answer independent of the destination.
	return s.coordinator.ReadCommittedPreparedRequestKey(ctx, k.scope, r.IdempotencyKey, k.intent, k.caller, k.feature, s.owner,
		k.feature.Operation, suppressedSendOperation(k.feature.Operation.SubjectRequirement))
}

// KeyedSendSigninReplay is KeyedSendReplay for the request SendSignin builds
// from a phone signin send. The same immutability and enumeration-parity
// guarantees apply.
func (s *PhoneSigninService) KeyedSendSigninReplay(ctx context.Context, request phone.SigninSendRequest) (bool, error) {
	r, err := s.signinSendRequest(request)
	if err != nil {
		return false, err
	}
	return s.sender.KeyedSendReplay(ctx, r)
}

// KeyedEmailVerificationSendReplay is KeyedSendReplay for the request
// SendEmailVerification builds. The key binds the authenticated user, the
// original session flow bearer and the exact pending address version, so only
// the caller's own committed send matches; the same immutability guarantee
// applies.
func (s *EmailVerificationService) KeyedEmailVerificationSendReplay(ctx context.Context, r otp.EmailVerificationSendRequest) (bool, error) {
	if ctx == nil || s == nil || s.sender == nil || s.profile == nil {
		return false, ErrInvalidCommand
	}
	if err := r.Validate(); err != nil {
		return false, err
	}
	return s.sender.keyedReplay(ctx, emailVerificationSendRequest(r), &r)
}
