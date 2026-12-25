package passwordpostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// MatchPasswordChangeRequestKeySubject attributes one original sealed input
// under its exact preparation binding and retained native configuration. The
// caller must already have admitted the supplied subject and cleanup scope.
// A false result without error proves a different original subject; unavailable,
// malformed or unauthenticated custody fails closed. Cancellation is preserved.
// This authenticates immutable custody, not a current caller, bearer or proof.
// It returns no plaintext or other subject, changes no state and grants no
// execution or retirement authority. Configuration is borrowed immutably.
func (p *keyedPasswordChangePhase) MatchPasswordChangeRequestKeySubject(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte, subject identity.UserID) (bool, error) {
	if ctx == nil {
		return false, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return false, err
	}
	if p == nil || p.service == nil || p.service.config == nil || p.service.crypto == nil {
		return false, password.ErrPasswordWork
	}
	if _, err := identity.ParseIdentifierID(string(subject)); err != nil {
		return false, password.ErrPasswordWork
	}

	input, err := p.openOriginalInput(ctx, k, wire)
	if err != nil && p.cleanupCookieInput && identity.CallerCause(ctx) == nil {
		// Only cleanup tries the one cookie identity derived from this
		// immutable bearer owner. Ordinary change never switches profiles.
		browser := *p.service
		browser.identity = passwordChangeCookieIdentity(browser.identity)
		input, err = (&keyedPasswordChangePhase{service: &browser}).openOriginalInput(ctx, k, wire)
	}
	defer input.clearTemporaryCustody()
	if canceled := identity.CallerCause(ctx); canceled != nil {
		return false, canceled
	}
	if err != nil {
		return false, err
	}
	// Keyed change is self-service: PrepareRequestKey binds the original
	// session user to the user actor selected by KeyedPasswordChangeService.
	if input.Binding.ActorKind != authorization.SubjectUser || input.Binding.ActorID != identity.ActorID(input.Binding.UserID) {
		return false, password.ErrPasswordWork
	}
	return input.Binding.UserID == subject, nil
}
