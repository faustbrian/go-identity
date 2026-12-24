package magiclinkpostgres

import (
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// requestRiskRefusal is a definite risk refusal of a request before the
// generation start marker: a Deny decision, or a Throttle naming its wait (at
// least one second). Any other decision is not a refusal here.
func requestRiskRefusal(d risk.Decision) error {
	switch d.Action {
	case risk.Deny:
		return kernel.PreparationDeniedError{}
	case risk.Throttle:
		return kernel.PreparationDeniedError{RetryAfter: max(d.RetryAfter, time.Second)}
	case risk.Allow, risk.StepUp:
		return nil
	default:
		return nil
	}
}

// JournalsDeniedPreparation opts the request this service selected, ordinary
// or CAPTCHA, into journaling a pre-start risk refusal as the key's terminal
// result. The refusal depends only on the request's risk subject, so a known
// and an absent recipient journal and answer alike.
func (p *requestPhase) JournalsDeniedPreparation(op identity.FeatureOperation) bool {
	return p != nil && p.service != nil && op == p.operation()
}

var _ kernel.FeatureAdmissionDenialContributor = (*requestPhase)(nil)

// RiskRefusal reports the risk policy's journaled pre-start refusal of a
// request: a throttle's remaining wait, or zero for a denial. The same
// refusal returns on every same-key replay.
func (s *RequestService) RiskRefusal(err error) (time.Duration, bool) {
	var denied kernel.PreparationDeniedError
	if s == nil || !errors.As(err, &denied) {
		return 0, false
	}
	return denied.RetryAfter, true
}
