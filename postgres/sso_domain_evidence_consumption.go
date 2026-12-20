package postgres

import (
	"context"
	"math"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func ssoDomainEvidenceDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}
}

func validSSODomainEvidenceBinding(b identity.CommandBinding) bool {
	return b.ValidateFor(ssoDomainEvidenceOperation()) == nil && b.ActorKind == authorization.SubjectUser && string(b.ActorID) == string(b.UserID)
}

func validSSODomainEvidencePlan(b identity.CommandBinding, p CommandPlan) bool {
	if !validSSODomainEvidenceBinding(b) || p.Feature == nil || *p.Feature != (FeatureRegistration{Operation: ssoDomainEvidenceOperation(), Contributor: ssoDomainEvidenceDescriptor()}) ||
		p.SubjectType != "organization" || p.Lifecycle == nil || p.Lifecycle.EventType != "domain_claim.verified.v1" || p.Lifecycle.EventIndex != 0 || p.Lifecycle.BeforeVersion == 0 || p.Lifecycle.BeforeVersion == math.MaxUint64 || p.Lifecycle.AfterVersion != p.Lifecycle.BeforeVersion+1 ||
		len(p.Audits) != 1 || p.Audits[0].EventType != "identity.organization.verify_domain" || p.Audits[0].RetentionClass != "protected" {
		return false
	}
	return validProtectedSingleProofPlan(b, p)
}

// SSODomainEvidenceConsumptionContributor is the existing Organization proof
// owner explicitly selected for original SSO capability consumption. Validation
// must match its opaque Kernel-issued preparation, exact original proof command
// and current claim/generation. It may not replace the ordinary proof writer.
type SSODomainEvidenceConsumptionContributor interface {
	FeatureCommitContributor
	ValidateSSODomainEvidenceConsumption(identity.Command, CapabilityPlan) error
}

func validateSSODomainEvidenceConsumption(owner FeatureExecutionContributor, command identity.Command, plan CommandPlan) error {
	native, ok := owner.(SSODomainEvidenceConsumptionContributor)
	spec, feature := command.Feature()
	if !ok || !feature || !validSSODomainEvidencePlan(spec.Binding, plan) || spec.Operation != plan.Feature.Operation {
		return invalidPlan()
	}
	return native.ValidateSSODomainEvidenceConsumption(command, *plan.Capability)
}

// RequireSSODomainEvidenceConsumption fences the original opaque proof command
// and its authenticated preparation during Apply or the synchronous final check.
// It performs no IO, consumes no proof and grants no Organization ownership.
// The native SSO owner must still SHARE-lock the exact current selected slot,
// claim identity and original expiry in this same Work before proof commitment.
func (w Work) RequireSSODomainEvidenceConsumption(ctx context.Context, owner SSODomainEvidenceConsumptionContributor, command identity.Command, prepared SSODomainChallengeConsumption, selected SSODomainChallengeIssuanceSelection) error {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}
	binding, feature, lifecycle, err := w.FeatureScope(owner)
	if err != nil || feature != (FeatureRegistration{Operation: ssoDomainEvidenceOperation(), Contributor: ssoDomainEvidenceDescriptor()}) ||
		w.state.subjectType != "organization" || lifecycle.BeforeVersion != selected.Intent.OwnershipVersion || lifecycle.BeforeVersion == math.MaxUint64 || lifecycle.AfterVersion != lifecycle.BeforeVersion+1 || lifecycle.EventType != "domain_claim.verified.v1" ||
		!prepared.Matches(binding, selected) {
		return w.fail(ctx, invalidWork())
	}
	plan, err := prepared.Plan()
	if err != nil || w.state.execution == nil || w.state.execution.reservation == nil || w.state.execution.reservation.plan == nil || w.state.execution.reservation.plan.capability == nil || *w.state.execution.reservation.plan.capability != plan {
		return w.fail(ctx, invalidPlan())
	}
	return nil
}
