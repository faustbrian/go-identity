package apikey

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
)

// AdministrativeRevocation targets one exact user-owned key without replacing
// the actual human actor. Native current administrator and target/configuration
// permissions are mandatory. The target owner may be suspended: revocation only
// removes authority. A stable key identifies one original command, never a new
// retry after an uncertain result. Network is trusted transport custody.
type AdministrativeRevocation struct {
	Authentication  Authentication
	UserID          identity.UserID
	IdempotencyKey  identity.IdempotencyKey
	KeyID           KeyID
	ExpectedVersion uint64
	CorrelationID   string
	Network         string
}

// Validate bounds exact scope and CAS input; it grants no permission or proof.
func (r AdministrativeRevocation) Validate() error {
	if !scope(string(r.UserID), 128) {
		return ErrInvalid
	}
	return (Rotation{Authentication: r.Authentication, IdempotencyKey: r.IdempotencyKey, KeyID: r.KeyID, ExpectedVersion: r.ExpectedVersion, CorrelationID: r.CorrelationID, Network: r.Network}).Validate()
}

// AdministrativeRevoker is an additive explicit-target native port. It commits
// terminal deny-all state, credential epochs, required audit, lifecycle and the
// original receipt atomically. Exact retries disclose only that original status
// under current administrator authority. Unknown outcomes remain reconcilable
// by the same original intent; no secret, new key or quota debit is involved.
// Implementations honor bounded contexts and support independent concurrent calls.
type AdministrativeRevoker interface {
	RevokeForUser(context.Context, AdministrativeRevocation) (identity.CommandResult, error)
}

func (AdministrativeRevocation) Format(s fmt.State, _ rune) {
	if _, err := io.WriteString(s, "apikey.AdministrativeRevocation(redacted)"); err != nil {
		return
	}
}
func (AdministrativeRevocation) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
func (AdministrativeRevocation) MarshalText() ([]byte, error) { return nil, ErrDisclosure }
