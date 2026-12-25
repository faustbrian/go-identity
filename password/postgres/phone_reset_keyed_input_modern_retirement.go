package passwordpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// ObserveModernResetRequestInputs returns the kernel's bounded snapshot of
// unclaimed modern phone reset-request originals for an admitted Password
// anonymization. Use the same provenance-enabled native request profile and
// request namespace as issuance, with the native recipient index installed.
// The caller owns a finite primary transaction on this service's database.
// A hold prevents mapping inspection. The observation reads no encrypted input,
// changes no custody and proves neither reservation nor family clearance.
//
// Start with an empty cursor. NextAfter counts all inspected mappings, not only
// returned unclaimed originals. Finish the observation transaction before any
// retirement and retry a failed original before advancing the cursor. Roll back
// on error. Borrowed transactions are serial; each concurrent call needs its
// own transaction. No recipient, input, grant or account acknowledgement is
// returned.
func (s *PhonePasswordResetRequestService) ObserveModernResetRequestInputs(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizePhoneResetRequestInputSelection, after identity.CommandID, limit int) (kernel.UserAnonymizePhoneResetRequestModernInputPage, error) {
	coordinator, _, err := s.modernResetRequestInputCoordinator(ctx)
	if err != nil {
		return kernel.UserAnonymizePhoneResetRequestModernInputPage{}, err
	}
	return coordinator.ObserveUserAnonymizePhoneResetRequestModernInputs(ctx, tx, scope, selection, after, limit)
}

// StageModernResetRequestInputRetirement authenticates and stages permanent
// refusal and input-only erasure of one exact unclaimed, modern recipient-
// provenanced phone reset request. Use the same selected native profile and
// retained envelope keys as issuance, with the modern kernel retirement
// migration installed. The native Password owner authenticates the original
// sealed binding and recipient; callers cannot supply a codec or substitute
// database provenance for that authentication.
//
// This must be the first original/root-locking operation in a fresh finite
// primary transaction on this service's database. Prior observations reserve
// nothing. Current holds prevent input inspection; holds and other recipients
// leave no speculative refusal. Staged is provisional until the caller commits
// its outer transaction. Roll back on error and retry identical scope/original
// after uncertain commit. Exact same-admission disposal retries do not reopen
// erased input. This acknowledges no Password family or account lifecycle and
// creates no grant, delivery or command receipt. Borrow the transaction serially.
func (s *PhonePasswordResetRequestService) StageModernResetRequestInputRetirement(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizePhoneResetRequestInputSelection, original identity.CommandID) (kernel.UserAnonymizePhoneResetRequestModernInputRetirement, error) {
	coordinator, owner, err := s.modernResetRequestInputCoordinator(ctx)
	if err != nil {
		return 0, err
	}
	return coordinator.StageUserAnonymizePhoneResetRequestModernInputRetirement(ctx, tx, scope, selection, original, owner)
}

func (s *PhonePasswordResetRequestService) modernResetRequestInputCoordinator(ctx context.Context) (*kernel.Coordinator, *phoneResetKeyPhase, error) {
	if ctx == nil || s == nil || s.read == nil {
		return nil, nil, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, nil, err
	}
	native := s.read()
	if native == nil || native.primary == nil || native.source == nil || native.crypto == nil || !native.c.RequestKeys.PhonePasswordResetRequestPreparationProvenance {
		return nil, nil, password.ErrPasswordWork
	}
	owner := &phoneResetKeyPhase{service: native}
	coordinator, err := native.coordinator(owner, nil)
	if err != nil {
		return nil, nil, password.ErrPasswordWork
	}
	return coordinator, owner, nil
}
