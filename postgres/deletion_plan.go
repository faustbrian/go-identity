package postgres

import identity "github.com/faustbrian/go-identity"

func validDeletionRequestIssuance(b identity.CommandBinding, p CommandPlan) bool {
	i := p.CapabilityIssuance
	return b.OperationID == identity.DeletionRequestOperation && (identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeUnknown}).Validate() == nil &&
		p.Capability == nil && p.Lifecycle == nil && i != nil && len(i.Grants) == 1 && i.Grants[0].Purpose == identity.DeletionConfirmOperation &&
		i.RegistrationUserID == "" && i.ResetRecipientUserID == "" && i.MagicLinkRecipientUserID == "" && i.MFAContinuationUserID == ""
}
