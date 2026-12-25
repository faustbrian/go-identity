package otp

import (
	"context"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
)

// NewDecoyChallenge builds an issued challenge for a suppressed send whose
// code is drawn exactly like a real one but is never rendered, sealed or
// returned: only its scoped digest survives the generation callback. The
// challenge is indistinguishable in shape from a real issuance; its storage
// owner marks it as a decoy so it can never verify. Inputs follow the real
// issuance bounds.
func NewDecoyChallenge(ctx context.Context, verifier Verifier, continuation Continuation, policy AttemptPolicy, issuedAt, expiresAt time.Time) (Challenge, error) {
	profile, _, err := policy.Bindings()
	bindings, bindingErr := continuation.Bindings()
	if ctx == nil || err != nil || bindingErr != nil || profile.Purpose != bindings.Scope.Purpose || verifier.current == 0 ||
		!challengeTime(issuedAt) || !challengeTime(expiresAt) || !expiresAt.After(issuedAt) || expiresAt.Sub(issuedAt) > profile.TTL {
		return Challenge{}, ErrInvalidGeneration
	}
	scope, err := continuation.DigestScope()
	if err != nil {
		return Challenge{}, ErrInvalidGeneration
	}
	var out Challenge
	err = policy.profile.Generate(ctx, func(_ context.Context, raw []byte) error {
		code, err := auth.NewOneTimeCode(string(raw))
		if err != nil {
			return ErrInvalidGeneration
		}
		digest, err := verifier.Digest(scope, code)
		if err != nil {
			return err
		}
		out, err = NewChallenge(ChallengeSpec{Continuation: continuation, Policy: policy, Digest: digest.Storage(), IssuedAt: issuedAt, ExpiresAt: expiresAt, State: ChallengeIssued, Version: 1})
		return err
	})
	if err != nil {
		return Challenge{}, err
	}
	return out, nil
}
