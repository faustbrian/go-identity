package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// QueryRequiredPasswordChangeSignin reads authorized original anonymous-signin
// history and its distinct restricted-child discriminator through the existing
// command query owner. Only committed history projects the original child
// metadata; no bearer, current authority, reconciliation or renewal is returned.
func (c *Coordinator) QueryRequiredPasswordChangeSignin(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (CapabilityPlan, CommandRecord, bool, error) {
	if q.OperationID != "identity.password.signin" || q.UserID != "" || q.AnonymousFlowID == "" || q.RecordID != "" {
		return CapabilityPlan{}, CommandRecord{}, false, identity.InvalidInputError{Field: "password_required_change_query"}
	}
	var child CapabilityPlan
	var selected bool
	receipt, err := c.queryCommandReceiptChecked(ctx, q, caller, func(observed commandObservation) error {
		binding, feature, err := commandObservationScope(q, observed, nil)
		if err != nil || feature == nil || len(observed.fingerprint) != 32 {
			return identity.UnavailableError{}
		}
		plan, err := decodeFeaturePlan(binding, [32]byte(observed.fingerprint), observed.plan)
		if err != nil {
			return err
		}
		if !requiredPasswordChangeIssuanceSelected(plan) {
			return nil
		}
		if !validRequiredPasswordChangeIssuance(binding, plan) {
			return identity.UnavailableError{}
		}
		selected = true
		child = plan.CapabilityIssuance.Grants[0]
		return nil
	})
	if receipt.Outcome != identity.CommitOutcomeCommitted {
		child = CapabilityPlan{}
	}
	return child, commandRecord(receipt), selected, err
}
