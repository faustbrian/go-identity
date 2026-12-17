package mfapostgres

import (
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// FeaturePreparationSubject identifies only the native original session's
// subject for direct active-step-up preparation. It is not current authority:
// the Coordinator must still run this owner's existing AdmitFeaturePreparation
// in the same Work before committing any new association. It performs no IO,
// ciphertext inspection, generation or expiry renewal. It cannot identify
// historical preparation whose native original custody is unavailable.
func (p *activeStepUpPhase) FeaturePreparationSubject(c identity.Command) (identity.UserID, error) {
	if p == nil || p.input == nil || p.primary == nil || c != p.command {
		return "", invalidAuthority()
	}
	spec, ok := c.Feature()
	b := p.input.Binding
	if !ok || spec.Operation != activeStepUpOperation() || spec.Binding != b || b.ValidateFor(activeStepUpOperation()) != nil {
		return "", invalidAuthority()
	}
	if b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(b.UserID) {
		return "", invalidAuthority()
	}
	original, err := p.primary.Original()
	if err != nil {
		return "", err
	}
	s, err := original.Bindings()
	if err != nil || s.Authentication.Kind == session.AuthenticationAnonymous || s.TenantID != b.TenantID || s.UserID != b.UserID {
		return "", invalidAuthority()
	}
	meta := p.input.Factor
	if meta.Factor.TenantID != s.TenantID || meta.Factor.UserID != s.UserID || meta.Factor.FactorID != b.RecordID || meta.SessionID != s.SessionID || meta.SessionVersion != s.Version {
		return "", invalidAuthority()
	}
	return s.UserID, nil
}
