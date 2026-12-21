package magiclinkpostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/magiclink"
	"github.com/faustbrian/go-identity/risk"
)

func TestConsumeRiskRefusalSurvivesOnlyItsOwnPreparationAbort(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, test := range map[string]struct {
		ctx     context.Context
		refused bool
		outcome identity.CommitOutcome
		cause   error
		want    bool
	}{
		"own sanitized refusal": {context.Background(), true, identity.CommitOutcomeInvalid, identity.ForbiddenError{}, true},
		"ordinary authority":    {context.Background(), false, identity.CommitOutcomeInvalid, identity.ForbiddenError{}, false},
		"unavailable":           {context.Background(), true, identity.CommitOutcomeInvalid, identity.UnavailableError{}, false},
		"nil failure":           {context.Background(), true, identity.CommitOutcomeInvalid, nil, false},
		"mixed failure":         {context.Background(), true, identity.CommitOutcomeInvalid, errors.Join(identity.ForbiddenError{}, identity.UnavailableError{}), false},
		"unknown receipt":       {context.Background(), true, identity.CommitOutcomeUnknown, identity.ForbiddenError{}, false},
		"committed receipt":     {context.Background(), true, identity.CommitOutcomeCommitted, identity.ForbiddenError{}, false},
		"terminal receipt":      {context.Background(), true, identity.CommitOutcomeNotCommitted, identity.ForbiddenError{}, false},
		"cancelled":             {cancelled, true, identity.CommitOutcomeInvalid, identity.ForbiddenError{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			phase := &consumePhase{riskRefused: test.refused}
			err := phase.consumePreparationError(test.ctx, identity.CommandResult{Outcome: test.outcome}, test.cause)
			var denied magiclink.RiskDeniedError
			if errors.As(err, &denied) != test.want {
				t.Fatal("risk refusal was lost or inferred from unrelated failure", err)
			}
			if !test.want && err != test.cause {
				t.Fatal("nonlocal preparation failure was replaced")
			}
		})
	}
}

func TestConsumeRiskDecisionKeepsUnavailableDistinct(t *testing.T) {
	if err := consumeRiskDecision(risk.Allow); err != nil {
		t.Fatal("allow decision was turned into a policy refusal", err)
	}
	for _, action := range []risk.DecisionAction{risk.Deny, risk.Throttle, risk.StepUp} {
		err := consumeRiskDecision(action)
		var denied magiclink.RiskDeniedError
		if !errors.As(err, &denied) {
			t.Fatal("fresh restrictive decision lost typed risk refusal", action, err)
		}
	}
	err := consumeRiskDecision(risk.DecisionAction("unexpected"))
	var denied magiclink.RiskDeniedError
	var unavailable identity.UnavailableError
	if errors.As(err, &denied) || !errors.As(err, &unavailable) {
		t.Fatal("unknown risk result was guessed to be a policy decision", err)
	}
}
