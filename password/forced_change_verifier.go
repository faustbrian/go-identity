package password

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// VerifyForcedPasswordChangeRequest selects only comparison of an existing
// enabled pending password. Generation is the original observed forced-change
// requirement, not authority to replace it. Verification retains the ordinary
// caller-owned secret, exact tenant/account and optional credential version.
type VerifyForcedPasswordChangeRequest struct {
	Verification VerifyPasswordRequest
	Generation   uint64
}

func (VerifyForcedPasswordChangeRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("password.VerifyForcedPasswordChangeRequest(redacted)"))
}

func (VerifyForcedPasswordChangeRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrPasswordWork
}

func (VerifyForcedPasswordChangeRequest) MarshalText() ([]byte, error) {
	return nil, ErrPasswordWork
}

// ForcedPasswordChangeVerification is deliberately distinct from ordinary
// PasswordVerification. It establishes comparison only, not signin, assurance,
// session or replacement permission. The native owner must fence this exact
// predecessor and original browser, issue a bounded one-use change-only proof,
// and consume that proof atomically with the eligible password successor.
type ForcedPasswordChangeVerification struct {
	Matched           bool
	CredentialVersion uint64
	Generation        uint64
}

// VerifyForcedPasswordChange uses the same bounded primitive/dummy comparison
// and consistent primary reread as ordinary verification, but accepts only the
// exact positive pending generation. Disabled/blocked/expired, changed, cleared,
// foreign or stale credentials return the neutral result. This method neither
// issues a proof nor clears the user-wide requirement. Zero generation is invalid
// and cannot select ordinary verification. Secret lifetime remains caller-owned.
func (v *CredentialVerifier) VerifyForcedPasswordChange(ctx context.Context, request VerifyForcedPasswordChangeRequest) (ForcedPasswordChangeVerification, error) {
	if request.Generation == 0 {
		return ForcedPasswordChangeVerification{}, ErrPasswordWork
	}
	comparison, err := v.verifyPassword(ctx, request.Verification, request.Generation)
	if err != nil || !comparison.Matched {
		return ForcedPasswordChangeVerification{}, err
	}
	return ForcedPasswordChangeVerification{Matched: true, CredentialVersion: comparison.CredentialVersion, Generation: request.Generation}, nil
}

func eligiblePasswordComparison(s CredentialSnapshot, key CredentialKey, generation uint64, now time.Time) bool {
	if generation == 0 {
		return eligiblePasswordSnapshot(s, key, now)
	}
	a := s.Authority()
	return a.Credential.TenantID == key.TenantID && a.Credential.UserID == key.SubjectID && identity.CheckForcedPasswordChangeAuthority(a, a.Credential, a.AuthorityVersion, generation, now) == nil
}
