package passwordpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// ObserveHistoricalResetRequestInputs returns a bounded observation of original,
// unclaimed historical phone reset preparations authenticated for the admitted
// Password anonymization recipient. Use the same immutable native request
// profile, namespace and retained envelope keys as issuance, with the exact
// kernel cutoff, retirement and optional historical range histories installed.
// The native Password owner authenticates sealed inputs; callers cannot supply
// a matcher. A current hold prevents input inspection.
//
// The caller owns a deadline-bounded primary transaction on this service's
// database. Start with a zero cursor. End observation before exact retirement
// in a separate transaction, and finish or retry this page's retirements before
// advancing Next. After process restart, start again with a zero cursor and
// repeat exact idempotent retirements. Roll back on error. Borrow transactions
// serially; concurrent calls require independent transactions.
//
// The observation creates no custody, grant, receipt, persisted cursor or
// acknowledgement. More counts historical mappings, not matches; exhaustion
// proves neither reservation nor Password-family or account clearance.
func (s *PhonePasswordResetRequestService) ObserveHistoricalResetRequestInputs(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizePhoneResetRequestInputSelection, after kernel.UserAnonymizePhoneResetRequestHistoricalInputCursor, limit int) (kernel.UserAnonymizePhoneResetRequestHistoricalInputPage, error) {
	var zero kernel.UserAnonymizePhoneResetRequestHistoricalInputPage
	if ctx == nil || s == nil || s.read == nil {
		return zero, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}

	native := s.read()
	if native == nil || native.primary == nil || native.source == nil || native.crypto == nil {
		return zero, password.ErrPasswordWork
	}
	owner := &phoneResetKeyPhase{service: native}
	coordinator, err := native.coordinator(owner, nil)
	if err != nil {
		return zero, password.ErrPasswordWork
	}
	return coordinator.ObserveUserAnonymizePhoneResetRequestHistoricalInputs(ctx, tx, scope, selection, after, limit, owner)
}
