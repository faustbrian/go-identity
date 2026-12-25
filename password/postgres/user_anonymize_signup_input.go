package passwordpostgres

import (
	"context"
	"crypto/sha256"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// PrepareUserAnonymizeSignupInputProof seals only the original browser proof
// from an authorized native custody observation. Call after closing the read
// transaction; the caller owns the original and returned ciphertext and must
// clear both. StageUserAnonymizeSignupInputErasure rechecks exact source bytes,
// hold and generation before installing this proof while erasing the input.
// Preparation never recovers a command or renews the flow.
func (s *SignupService) PrepareUserAnonymizeSignupInputProof(ctx context.Context, custody kernel.UserAnonymizeSignupInputCustody) (kernel.UserAnonymizeSignupInputProof, error) {
	var zero kernel.UserAnonymizeSignupInputProof
	if ctx == nil || s == nil || s.config == nil || custody.Status != kernel.UserAnonymizeSignupInputRetained || len(custody.Ciphertext) == 0 {
		return zero, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	bounded, cancel := context.WithTimeout(ctx, s.config().Repository.MaximumDuration)
	defer cancel()
	proof, err := s.sealSignupInputRecoveryProof(bounded, custody.Binding, custody.Ciphertext)
	if err != nil || bounded.Err() != nil {
		clear(proof)
		if bounded.Err() != nil {
			return zero, bounded.Err()
		}
		return zero, err
	}
	return kernel.UserAnonymizeSignupInputProof{SourceDigest: sha256.Sum256(custody.Ciphertext), Ciphertext: proof}, nil
}
