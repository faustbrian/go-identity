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
	coordinator, owner, err := s.passwordChangeInputOwner(ctx)
	if err != nil {
		return 0, err
	}
	return coordinator.StageUserAnonymizePasswordChangeUnclaimedInputRetirement(ctx, tx, scope, selection, original, owner)
}

// StageAbortedPasswordChangeCustodyErasure authenticates and stages paired
// erasure of the exact native password-change input and generated output only
// after its profile-4 preparation settled as an audited dependency-failure
// noncommit with no attached command plan. Use the original immutable native
// configuration and retained local envelope keys. The base bearer owner also
// authenticates its derived cookie profile. Install and validate both optional
// kernel aborted-custody migration phases, including their required predecessor
// histories, before use.
//
// Invoke first in a fresh finite primary transaction on this service's database,
// carrying no locks from earlier observation. Borrow the transaction serially;
// the kernel owns admission, current hold, terminal validation and exact-input
// subject matching. Commit only on Staged, which remains provisional until that
// outer commit. Otherwise roll back. After uncertain commit, retry identical
// scope, selection and original; the committed retry needs no input opener.
//
// This never opens generated output, returns input or another subject, changes
// the original command receipt, or acknowledges any Password/account lifecycle.
// It requires no current bearer or reauthentication proof, creates no execution
// authority, and leaves committed and never-claimed cleanup behavior unchanged.
func (s *KeyedPasswordChangeService) StageAbortedPasswordChangeCustodyErasure(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, original identity.CommandID) (kernel.UserAnonymizePasswordChangeAbortedCustodyErasure, error) {
	coordinator, owner, err := s.passwordChangeInputOwner(ctx)
	if err != nil {
		return 0, err
	}
	return coordinator.StageUserAnonymizePasswordChangeAbortedCustodyErasure(ctx, tx, scope, selection, original, owner)
}

// ListUnclaimedPasswordChangeInputCandidates authenticates a bounded page of
// original sealed bearer or browser inputs for the exact pending Password
// admission. The caller owns the finite primary transaction. End it before
// retiring any candidate. An exhausted page neither acknowledges Password
// nor establishes account clearance; no request payload can escape.
func (s *KeyedPasswordChangeService) ListUnclaimedPasswordChangeInputCandidates(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, after identity.CommandID, limit int) (kernel.UserAnonymizePasswordChangeUnclaimedInputCandidates, error) {
	coordinator, owner, err := s.passwordChangeInputOwner(ctx)
	if err != nil {
		return kernel.UserAnonymizePasswordChangeUnclaimedInputCandidates{}, err
	}
	return coordinator.ListUserAnonymizePasswordChangeUnclaimedInputCandidates(ctx, tx, scope, selection, after, limit, owner)
}

// ListAbortedPasswordChangeCustodyCandidates authenticates a bounded page of
// retained native bearer or derived browser password-change inputs whose
// unattached profile-4 preparation settled as an audited dependency-failure
// noncommit. Use the original immutable native configuration, retained local
// envelope keys and validated kernel input-observation/aborted-custody histories.
// Start with an empty cursor and request 1..16 entries; a current hold returns
// neither candidates nor cursor, and skipped same-account inputs may advance
// progress without establishing eligibility or Password clearance.
//
// The caller owns a finite primary transaction on this service's database and
// borrows it serially. Close it before calling StageAbortedPasswordChangeCustodyErasure
// in a fresh transaction, where the kernel independently revalidates the exact
// original. Discovery changes no state, grants no erasure/execution authority,
// opens no generated output and acknowledges no Password/account lifecycle.
func (s *KeyedPasswordChangeService) ListAbortedPasswordChangeCustodyCandidates(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, after identity.CommandID, limit int) (kernel.UserAnonymizePasswordChangeAbortedCustodyCandidates, error) {
	coordinator, owner, err := s.passwordChangeInputOwner(ctx)
	if err != nil {
		return kernel.UserAnonymizePasswordChangeAbortedCustodyCandidates{}, err
	}
	return coordinator.ListUserAnonymizePasswordChangeAbortedCustodyCandidates(ctx, tx, scope, selection, after, limit, owner)
}

func (s *KeyedPasswordChangeService) passwordChangeInputOwner(ctx context.Context) (*kernel.Coordinator, *keyedPasswordChangePhase, error) {
	if ctx == nil || s == nil {
		return nil, nil, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, nil, err
	}
	if s.native == nil || s.native.source == nil || s.config == nil || s.crypto == nil {
		return nil, nil, password.ErrPasswordWork
	}
	owner := &keyedPasswordChangePhase{service: s, cleanupCookieInput: s.csrf == nil}
	coordinator, _, err := s.coordinator(owner)
	if err != nil {
		return nil, nil, password.ErrPasswordWork
	}
	return coordinator, owner, nil
}
