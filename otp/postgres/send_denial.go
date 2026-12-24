package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// sendRiskRefusal is a definite risk refusal of a send before the generation
// start marker: a Deny decision, or a Throttle naming its wait (at least one
// second). Any other decision is not a refusal here.
func sendRiskRefusal(d risk.Decision) error {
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

// JournalsDeniedPreparation opts the issued and suppressed sends, for a user
// or an anonymous flow, into journaling a pre-start risk refusal as the key's
// terminal result, so every same-key retry replays it. The suppressed sends
// journal exactly as the issued ones, so the refusal reveals no recipient.
func (p *authenticationSendContributor) JournalsDeniedPreparation(op identity.FeatureOperation) bool {
	if p == nil || p.store == nil || p.store.send == nil {
		return false
	}
	for _, subject := range []identity.FeatureSubjectRequirement{identity.FeatureSubjectUser, identity.FeatureSubjectAnonymousFlow} {
		if op == issuanceOperation(subject) || op == suppressedSendOperation(subject) {
			return true
		}
	}
	return false
}

var _ kernel.FeatureAdmissionDenialContributor = (*authenticationSendContributor)(nil)
