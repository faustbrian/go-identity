package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// The capability owner has already authenticated the same signed envelope.
// Its issuance purpose names the future use, not the operation that produced
// it. Only the original committed password journal establishes that origin.
func (c *Coordinator) requirePrivacyExportPasswordOrigin(ctx context.Context, request identity.PrivacyExportRequestCommand, origin identity.CommandID, replayVersion uint32) error {
	read := c.commandRead
	if read == nil {
		read = c.readCommand
	}
	observed, err := read(ctx, origin)
	return checkPrivacyExportPasswordOrigin(request, origin, replayVersion, observed, err)
}

func checkPrivacyExportPasswordOrigin(request identity.PrivacyExportRequestCommand, origin identity.CommandID, replayVersion uint32, observed commandObservation, readErr error) error {
	if _, err := identity.ParseCommandID(string(origin)); err != nil || origin == request.Binding.CommandID || replayVersion == 0 ||
		request.Binding.ActorKind != authorization.SubjectUser || string(request.Binding.ActorID) != string(request.Binding.UserID) {
		return identity.ForbiddenError{}
	}
	query := identity.RecoveryQuery{
		CommandID: origin, TenantID: request.Binding.TenantID, UserID: request.Binding.UserID,
		ActorID: request.Binding.ActorID, ActorKind: authorization.SubjectUser,
		OperationID: "identity.password.verify", RecordID: string(origin),
	}
	result, err := commandReceipt(query, observed, readErr)
	if err != nil {
		return err
	}
	if result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil {
		return identity.ForbiddenError{}
	}
	operation := identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.verify", SchemaID: "password-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	plan, preparationOnly, err := observedCommandPlan(result.Binding, &result.Feature.Operation, observed)
	if err != nil {
		return identity.UnavailableError{}
	}
	if preparationOnly || result.Feature.Operation != operation || plan.Feature == nil ||
		*plan.Feature != (FeatureRegistration{Operation: operation, Contributor: ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password.reauthentication", Version: 1}}) ||
		plan.SubjectType != "proof" || plan.Lifecycle == nil || *plan.Lifecycle != (LifecyclePlan{EventType: "password.verified.v1", AfterVersion: 1}) ||
		len(plan.Audits) != 1 || plan.Audits[0].EventType != operation.OperationID || plan.Audits[0].RetentionClass != "protected" || !plan.Audits[0].Required {
		return identity.ForbiddenError{}
	}
	issuance := plan.CapabilityIssuance
	if !validCapabilityIssuancePlan(issuance) || len(issuance.Grants) != 1 ||
		issuance.RegistrationUserID != "" || issuance.ResetRecipientUserID != "" || issuance.MagicLinkRecipientUserID != "" || issuance.MFAContinuationUserID != "" {
		return identity.ForbiddenError{}
	}
	grant, signed := issuance.Grants[0], request.Proof.Payload()
	if grant.Purpose != privacyExportRequestOperation || grant.CapabilityID != signed.ID ||
		grant.ProofFingerprint != request.Proof.EnvelopeDigest() || grant.ReplayKeyVersion != replayVersion ||
		grant.MaxUses != signed.MaxUses || !grant.ExpiresAt.Equal(signed.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}
