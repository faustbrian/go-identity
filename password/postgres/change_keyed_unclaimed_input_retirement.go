package passwordpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// StageUnclaimedPasswordChangeInputRetirement authenticates and stages permanent
// refusal and input-only erasure of one exact, never-claimed native keyed
// password change for an ordinary admitted Password anonymization. Use the same
// immutable native configuration and retained local envelope keys as issuance,
// with both kernel retirement migration phases installed. The base owner can
// authenticate inputs sealed by either its bearer or derived cookie profile.
//
// Invoke as the first root/original-locking operation in a fresh finite primary
// transaction on this service's database; carry no locks from prior observation.
// The kernel owns admission, hold, claim arbitration and exact-input matching.
// Staged remains provisional until the caller commits. Roll back on any error
// and retry identical scope/original after an uncertain outer commit. Borrow
// the transaction serially and retain its locks through commit or rollback.
//
// This returns no input, other subject, grant or command receipt and acknowledges
// no Password family or account lifecycle. It creates no execution authority
// and requires no current request, bearer or reauthentication proof.
func (s *KeyedPasswordChangeService) StageUnclaimedPasswordChangeInputRetirement(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, original identity.CommandID) (kernel.UserAnonymizePasswordChangeUnclaimedInputRetirement, error) {
	var zero kernel.UserAnonymizePasswordChangeUnclaimedInputRetirement
	if ctx == nil || s == nil {
		return zero, password.ErrPasswordWork
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if s.native == nil || s.native.source == nil || s.config == nil || s.crypto == nil {
		return zero, password.ErrPasswordWork
	}
	owner := &keyedPasswordChangePhase{service: s, retireCookieInput: s.csrf == nil}
	coordinator, _, err := s.coordinator(owner)
	if err != nil {
		return zero, password.ErrPasswordWork
	}
	return coordinator.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(ctx, tx, scope, selection, original, owner)
}
