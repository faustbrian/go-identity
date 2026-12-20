package postgres

import (
	"context"
	"fmt"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// SSODomainChallengeConsumptionPreparer is the same registered native issuer,
// additionally able to authenticate its original retained grant for one exact
// Organization proof command. It borrows ciphertext only for this bounded call;
// it must neither retain nor reveal it, reissue proof, renew time or perform SQL.
// The return is metadata from the actual capability owner, not a proof write.
type SSODomainChallengeConsumptionPreparer interface {
	SSODomainChallengeIssuanceContributor
	PrepareSSODomainChallengeConsumption(context.Context, identity.CommandBinding, identity.CommandBinding, SSODomainChallengeIssuanceSelection, []byte) (CapabilityPlan, error)
}

// SSODomainChallengeConsumption authenticates original native preparation for
// one exact future proof command. It is not consumed, current claim authority,
// external publication evidence, a verified domain or a committed result.
// Zero is invalid; only the operation-owned Kernel read constructs its state.
type SSODomainChallengeConsumption struct {
	state *ssoDomainChallengeConsumption
}

type ssoDomainChallengeConsumption struct {
	binding  identity.CommandBinding
	selected SSODomainChallengeIssuanceSelection
	issuance SSODomainChallengeIssuance
	plan     CapabilityPlan
}

func (SSODomainChallengeConsumption) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("postgres.SSODomainChallengeConsumption(redacted)"))
}
func (SSODomainChallengeConsumption) MarshalJSON() ([]byte, error) { return nil, invalidPreparation() }
func (SSODomainChallengeConsumption) MarshalText() ([]byte, error) { return nil, invalidPreparation() }

// Matches compares only authenticated immutable preparation, not current
// authorization, selected-slot expiry or external evidence. Native Work must
// still fence those facts and atomically consume Plan with the proof write.
func (p SSODomainChallengeConsumption) Matches(binding identity.CommandBinding, selected SSODomainChallengeIssuanceSelection) bool {
	return p.state != nil && p.state.binding == binding && p.state.selected == selected && p.state.issuance.Matches(selected)
}

// Plan returns copied original capability metadata, never its secret proof.
// A caller cannot turn this projection back into authenticated preparation.
func (p SSODomainChallengeConsumption) Plan() (CapabilityPlan, error) {
	if p.state == nil {
		return CapabilityPlan{}, invalidPreparation()
	}
	return p.state.plan, nil
}

func ssoDomainEvidenceOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "organization", OperationID: "identity.organization.domain.evidence.apply", SchemaID: "organization-domain-evidence", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func validSSODomainConsumptionBinding(binding identity.CommandBinding, selected SSODomainChallengeIssuanceSelection) bool {
	return validSSODomainChallengeIssuanceSelection(selected) && binding.ValidateFor(ssoDomainEvidenceOperation()) == nil &&
		binding.ActorKind == authorization.SubjectUser && string(binding.ActorID) == string(binding.UserID) &&
		binding.TenantID == selected.TenantID && binding.UserID == selected.IssuerID &&
		binding.RecordID == selected.Intent.OrganizationID && binding.CommandID != selected.CommandID
}

func validSSODomainConsumptionPreparedPlan(binding identity.CommandBinding, selected SSODomainChallengeIssuanceSelection, original CommandPlan, prepared CapabilityPlan) bool {
	return validSSODomainConsumptionBinding(binding, selected) && original.Feature != nil &&
		*original.Feature == (FeatureRegistration{Operation: SSODomainChallengeOperation(), Contributor: SSODomainChallengeDescriptor()}) &&
		original.Lifecycle != nil && *original.Lifecycle == SSODomainChallengeLifecycle(selected.Intent.Generation) &&
		original.CapabilityIssuance != nil && len(original.CapabilityIssuance.Grants) == 1 &&
		prepared == original.CapabilityIssuance.Grants[0] && prepared.Purpose == "identity.sso.domain-verify" &&
		prepared.MaxUses == 1 && prepared.ProofFingerprint == selected.Digest && prepared.ExpiresAt.Equal(selected.ExpiresAt) && validCapabilityConsumptionInput(prepared)
}

// PrepareSSODomainChallengeConsumption authenticates only the original committed
// issuance and exact original retained output before the native owner prepares
// its proof for the consuming command. The returned plan must equal every field
// of the sole original issued grant. No generic lookup, ciphertext getter,
// current authorization or proof commitment is provided by this read.
func (c *Coordinator) PrepareSSODomainChallengeConsumption(ctx context.Context, binding identity.CommandBinding, selected SSODomainChallengeIssuanceSelection, owner SSODomainChallengeConsumptionPreparer) (SSODomainChallengeConsumption, error) {
	if !validSSODomainConsumptionBinding(binding, selected) || nilQueryDependency(owner) {
		return SSODomainChallengeConsumption{}, invalidPreparation()
	}
	out, err := c.observeSSODomainChallengeIssuance(ctx, selected, owner, &binding)
	if err != nil {
		return SSODomainChallengeConsumption{}, err
	}
	return SSODomainChallengeConsumption{state: &ssoDomainChallengeConsumption{binding: binding, selected: selected, issuance: out.issuance, plan: out.plan}}, nil
}
