package passwordpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// StageHistoricalResetRequestInputRetirement authenticates and stages input-only
// retirement of one exact pre-cutoff, unclaimed native phone reset request for
// an admitted Password anonymization. Use the same immutable native profile and
// retained envelope keys as issuance, with both kernel retirement migrations
// installed. The caller supplies its trusted dispatch scope and frozen Password
// contract, and owns a finite primary transaction on this service's database.
//
// Invoke before acquiring original/root/mapping locks in that transaction;
// never carry locks from a prior Match observation into retirement. The kernel
// arbitrates its existing global command-ID key before locking admission and
// original input. A current hold prevents input inspection. Other recipients
// and holds stage no refusal or erasure; failures require caller rollback.
// Exact retries verify immutable same-admission disposal before attempting
// native decryption.
//
// Staged is provisional until the caller commits the outer transaction. Roll
// back on error, and retry identical scope/original after an uncertain commit.
// This returns no payload, recipient, grant or command receipt and acknowledges
// no Password family or account lifecycle. Borrowed transactions are serial;
// concurrent calls require independent caller-owned transactions.
func (s *PhonePasswordResetRequestService) StageHistoricalResetRequestInputRetirement(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizePhoneResetRequestInputSelection, original identity.CommandID) (kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirement, error) {
	if ctx == nil || s == nil || s.read == nil {
		return 0, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return 0, err
	}
	native := s.read()
	if native == nil || native.primary == nil || native.source == nil || native.crypto == nil {
		return 0, password.ErrPasswordWork
	}
	owner := &phoneResetKeyPhase{service: native}
	coordinator, err := native.coordinator(owner, nil)
	if err != nil {
		return 0, password.ErrPasswordWork
	}
	return coordinator.StageUserAnonymizePhoneResetRequestHistoricalInputRetirement(ctx, tx, scope, selection, original, owner)
}
