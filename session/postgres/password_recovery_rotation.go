package postgres

import (
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// NewPasswordRecoveryRotationExecutor selects completed password/recovery-code
// sessions alongside the ordinary password profile. The exact primary reader
// must admit the original password/MFA record. Execution.Profile must name the
// native password owner used by that reader. Recovery-code consumption and set
// provenance remain historical; current password, confirmed TOTP enrollment,
// factor generation, directory, policy and session authority are fenced in the
// same Work as source CAS, digest retirement, audit, lifecycle and the receipt.
// No code is read, verified or consumed again, and rotation cannot refresh the
// original authentication time, remember policy, absolute expiry or factor state.
//
// Other MFA methods, primary proofs and organization/continuation variants remain
// unselected. Default rotation is unchanged. Install existing MFA and rotation
// migrations first. Construction performs no IO, starts no goroutines and owns
// no pool or transaction. Exact-reader, concurrency, callback and recovery
// semantics match NewRotationExecutor; invalid primary selection fails closed.
func NewPasswordRecoveryRotationExecutor(pool *database.Pool, c RotationExecutorConfig) (*RotationExecutor, error) {
	profile := c.Execution.Profile
	if profile.AuthenticationMethod != "password" || profile.CredentialKind != identity.CredentialPassword || profile.CredentialOwner != "identity/password" {
		return nil, session.ErrInvalidInput
	}
	executor, err := NewRotationExecutor(pool, c)
	if err != nil {
		return nil, err
	}
	executor.owned.native.rotationPasswordRecovery = true
	return executor, nil
}
