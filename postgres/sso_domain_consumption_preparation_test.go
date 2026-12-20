package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

type domainChallengeConsumptionDenyOwner struct {
	domainChallengeIssuanceDenyOwner
	prepared bool
}

func (p *domainChallengeConsumptionDenyOwner) PrepareSSODomainChallengeConsumption(context.Context, identity.CommandBinding, identity.CommandBinding, SSODomainChallengeIssuanceSelection, []byte) (CapabilityPlan, error) {
	p.prepared = true
	return CapabilityPlan{}, identity.ForbiddenError{}
}

func TestSSODomainConsumptionPreparationRequiresCommittedOriginalBeforeNativeProof(t *testing.T) {
	spec, intent := domainChallengeCommandFixture(t)
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	selected := SSODomainChallengeIssuanceSelection{TenantID: spec.Binding.TenantID, IssuerID: spec.Binding.UserID, CommandID: spec.Binding.CommandID, Intent: intent, Fingerprint: [32]byte{1}, PreparationGeneration: 1, Digest: [32]byte{2}, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	binding := spec.Binding
	binding.OperationID, binding.SchemaID, binding.RecordID = "identity.organization.domain.evidence.apply", "organization-domain-evidence", intent.OrganizationID
	binding.CommandID, _ = identity.NewCommandID()
	owner := &domainChallengeConsumptionDenyOwner{domainChallengeIssuanceDenyOwner: domainChallengeIssuanceDenyOwner{domainChallengeOwner{scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}}}}
	registry, err := NewContributorRegistry([]Contributor{owner})
	if err != nil {
		t.Fatal(err)
	}
	coordinator := &Coordinator{registry: registry, maximumDuration: time.Second, commandRead: func(context.Context, identity.CommandID) (commandObservation, error) {
		return commandObservation{}, identity.ForbiddenError{}
	}}
	preparation, err := coordinator.PrepareSSODomainChallengeConsumption(t.Context(), binding, selected, owner)
	plan, planErr := preparation.Plan()
	if err == nil || preparation.Matches(binding, selected) || planErr == nil || plan != (CapabilityPlan{}) || owner.prepared {
		t.Fatal("missing committed issuance reached native proof preparation")
	}
}

func TestSSODomainConsumptionPreparedPlanMustEqualSoleOriginalGrant(t *testing.T) {
	spec, intent := domainChallengeCommandFixture(t)
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	selected := SSODomainChallengeIssuanceSelection{TenantID: spec.Binding.TenantID, IssuerID: spec.Binding.UserID, CommandID: spec.Binding.CommandID, Intent: intent, Fingerprint: [32]byte{1}, PreparationGeneration: 1, Digest: [32]byte{2}, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	binding := spec.Binding
	binding.OperationID, binding.SchemaID, binding.RecordID = "identity.organization.domain.evidence.apply", "organization-domain-evidence", intent.OrganizationID
	binding.CommandID, _ = identity.NewCommandID()
	original := CommandPlan{Feature: &FeatureRegistration{Operation: SSODomainChallengeOperation(), Contributor: SSODomainChallengeDescriptor()}, Lifecycle: &LifecyclePlan{EventType: "sso.domain_challenge.issued.v1", BeforeVersion: intent.Generation - 1, AfterVersion: intent.Generation}, CapabilityIssuance: issuanceTestPlan()}
	grant := &original.CapabilityIssuance.Grants[0]
	grant.Purpose, grant.ProofFingerprint, grant.ExpiresAt = "identity.sso.domain-verify", selected.Digest, selected.ExpiresAt
	expected := *grant
	if !validSSODomainConsumptionPreparedPlan(binding, selected, original, expected) {
		t.Fatal("exact original grant denied consumption preparation")
	}
	for _, mutate := range []func(*identity.CommandBinding, *SSODomainChallengeIssuanceSelection, *CapabilityPlan){
		func(b *identity.CommandBinding, _ *SSODomainChallengeIssuanceSelection, _ *CapabilityPlan) {
			b.RecordID = "foreign-organization"
		},
		func(b *identity.CommandBinding, _ *SSODomainChallengeIssuanceSelection, _ *CapabilityPlan) {
			b.UserID = "foreign-actor"
		},
		func(b *identity.CommandBinding, _ *SSODomainChallengeIssuanceSelection, _ *CapabilityPlan) {
			b.OperationID = "identity.organization.domain.evidence.revoke"
		},
		func(b *identity.CommandBinding, s *SSODomainChallengeIssuanceSelection, _ *CapabilityPlan) {
			b.CommandID = s.CommandID
		},
		func(_ *identity.CommandBinding, s *SSODomainChallengeIssuanceSelection, _ *CapabilityPlan) {
			s.Digest[0]++
		},
		func(_ *identity.CommandBinding, s *SSODomainChallengeIssuanceSelection, _ *CapabilityPlan) {
			s.Intent.Generation++
		},
		func(_ *identity.CommandBinding, _ *SSODomainChallengeIssuanceSelection, p *CapabilityPlan) {
			p.CapabilityID = "substituted-grant"
		},
		func(_ *identity.CommandBinding, _ *SSODomainChallengeIssuanceSelection, p *CapabilityPlan) {
			p.ReplayKeyVersion++
		},
		func(_ *identity.CommandBinding, _ *SSODomainChallengeIssuanceSelection, p *CapabilityPlan) {
			p.ReplayDigest[0]++
		},
		func(_ *identity.CommandBinding, _ *SSODomainChallengeIssuanceSelection, p *CapabilityPlan) {
			p.ExpiresAt = p.ExpiresAt.Add(time.Second)
		},
	} {
		changedBinding, changedSelection, changedPlan := binding, selected, expected
		mutate(&changedBinding, &changedSelection, &changedPlan)
		if validSSODomainConsumptionPreparedPlan(changedBinding, changedSelection, original, changedPlan) {
			t.Fatal("changed verification binding or original grant admitted")
		}
	}
}
