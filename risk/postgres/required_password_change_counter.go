package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// PrepareRequiredPasswordChangeCommandCounters selects only the dedicated
// original/generated joint-custody password-change profile. The native owner
// authenticates capabilityID and subject.User from the real original grant and
// supplies trusted Network. No ordinary session is inferred or fabricated.
// Original policy limits and time remain owned by the shared counter engine;
// this pure mapping is neither proof authentication nor transactional allowance.
func (r *Repository) PrepareRequiredPasswordChangeCommandCounters(c identity.Command, subject risk.Subject, capabilityID string, at time.Time) (identity.Command, kernel.CommandCounterPlan, error) {
	s, ok := c.RequiredPasswordChangeInputFeature()
	if !ok {
		s, ok = c.RequiredPasswordChangeFeature()
	}
	if !ok || s.Operation != identity.RequiredPasswordChangeOperation() || capabilityID == "" {
		return identity.Command{}, kernel.CommandCounterPlan{}, risk.ErrInvalidCounterCommand
	}
	return r.prepareCommandCounters(c, subject, capabilityID, "", at)
}
