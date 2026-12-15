package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// ReadPhoneSignupIdentity performs bounded trusted PRIMARY inspection of the
// original anonymous phone-signup Verify command's retained issuance identity.
// It validates the signup-specific binding, creation transition, actual
// user/session/family and original record digest independently of live payloads.
// Other issuance profiles cannot satisfy this read.
//
// The caller must authenticate original possession, authorize disclosure and
// correlate the sole coordinator receipt before exposing these historical IDs.
// This read proves neither current authority nor the complete command outcome;
// it never reconstructs a session or issues credentials. Missing evidence is
// ErrRecordAbsent, corrupt evidence is ErrInvalidRecord, and operational errors
// retain redacted identity cancellation/deadline/unavailable classifications.
// Errors return zero IDs. Earlier deadlines win; concurrent calls borrow and
// release independent connections without retaining resources.
func (r *Repository) ReadPhoneSignupIdentity(ctx context.Context, b identity.CommandBinding) (OTPSigninIdentity, error) {
	if ctx == nil || r == nil || r.pool == nil || r.pool.Raw() == nil || r.maximumDuration <= 0 || b.ValidateFor(phoneSignupSessionOperation()) != nil {
		return OTPSigninIdentity{}, session.ErrInvalidSessionCommand
	}
	bounded, cancel := context.WithTimeout(ctx, r.maximumDuration)
	defer cancel()
	if err := bounded.Err(); err != nil {
		return OTPSigninIdentity{}, readError(bounded, err)
	}
	conn, err := r.pool.Acquire(bounded)
	if err != nil {
		return OTPSigninIdentity{}, readError(bounded, err)
	}
	defer conn.Release()
	transition := kernel.LifecyclePlan{EventType: "identifier.verified.v1", AfterVersion: 1}
	out, status, err := readNativeIssuanceIdentity(bounded, conn, r.schema, b, transition, phoneSignupIssuanceDigest)
	if err != nil || bounded.Err() != nil {
		return OTPSigninIdentity{}, readError(bounded, err)
	}
	if status == kernel.RecoveryNotCommitted {
		return OTPSigninIdentity{}, ErrRecordAbsent
	}
	if status != kernel.RecoveryCommitted {
		return OTPSigninIdentity{}, ErrInvalidRecord
	}
	return out, nil
}
