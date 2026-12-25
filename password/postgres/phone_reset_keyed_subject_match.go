package passwordpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// ObserveHistoricalResetRequestInput attributes one original, unclaimed phone
// reset preparation to the subject of an admitted Password anonymization. Use
// the same native request owner and retained local envelope keys as issuance.
// The caller owns a bounded primary transaction on this service's database.
// Retain the admission and row locks until commit or rollback; roll back on
// error. The kernel requires the shared disposition and explicit allocation
// cutoff histories. A legal hold prevents ciphertext inspection.
//
// The result is provisional and reveals no input or other user identity. It
// neither prepares a request nor grants cleanup, retirement or execution.
func (s *PhonePasswordResetRequestService) ObserveHistoricalResetRequestInput(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizePhoneResetRequestInputSelection, original identity.CommandID) (kernel.UserAnonymizePhoneResetRequestHistoricalInputObservation, error) {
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
	return coordinator.ObserveUserAnonymizePhoneResetRequestHistoricalInput(ctx, tx, scope, selection, original, owner)
}

// MatchPhonePasswordResetRequestKeySubject authenticates the original sealed
// request under its exact preparation binding and retained native profile.
// The supplied subject must already be admitted by the caller. A false result
// without error proves a different original recipient; absent, malformed or
// unauthenticated custody fails with ErrPasswordWork. Cancellation is preserved.
// No subject or plaintext is returned, and no authority, lifetime or custody is
// changed. Concurrent calls borrow the native owner's immutable configuration.
func (p *phoneResetKeyPhase) MatchPhonePasswordResetRequestKeySubject(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte, subject identity.UserID) (bool, error) {
	if ctx == nil {
		return false, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return false, err
	}
	if p == nil || p.service == nil || p.service.primary == nil || p.service.crypto == nil {
		return false, password.ErrPasswordWork
	}
	if _, err := identity.ParseIdentifierID(string(subject)); err != nil {
		return false, password.ErrPasswordWork
	}

	original, err := p.service.openOriginalInput(ctx, k, wire)
	defer clear(original.FactorEnvelope)
	if canceled := identity.CallerCause(ctx); canceled != nil {
		return false, canceled
	}
	if err != nil {
		return false, err
	}
	return original.Spec.Binding.UserID == subject, nil
}
