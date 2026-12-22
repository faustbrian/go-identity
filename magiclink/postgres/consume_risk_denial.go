package magiclinkpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
	"github.com/faustbrian/go-identity/risk"
)

// Kernel preparationAdmissionError deliberately redacts errors through its
// abortClassification. Preserve only this invocation's fresh local refusal
// when that same pre-generation abort returns the bare sanitized Forbidden and
// no receipt. Other authority failures and durable outcomes are not evidence
// of a risk decision; never reinterpret them or a cancelled invocation.
func (p *consumePhase) consumePreparationError(ctx context.Context, result identity.CommandResult, cause error) error {
	//glippy:ignore error-type-assertion -- only the kernel's bare sanitized Forbidden is evidence of this refusal; a wrapped Forbidden must not be reinterpreted.
	_, sanitized := cause.(identity.ForbiddenError)
	if p.riskRefused && sanitized && result.Outcome == identity.CommitOutcomeInvalid && ctx.Err() == nil {
		return magiclink.RiskDeniedError{}
	}
	return cause
}

// Used only for the concrete evaluator's fresh local return, after original
// callback admission. It is not a classifier for arbitrary custody errors or
// caller-created EvaluateResult values; those cannot supply risk permission.
func consumeRiskDecision(action risk.DecisionAction) error {
	switch action {
	case risk.Allow:
		return nil
	case risk.Deny, risk.Throttle, risk.StepUp:
		return magiclink.RiskDeniedError{}
	default:
		return identity.UnavailableError{}
	}
}
