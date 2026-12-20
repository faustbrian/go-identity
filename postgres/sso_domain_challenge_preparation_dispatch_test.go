package postgres

import (
	"testing"

	"github.com/faustbrian/go-audit"
	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
)

type incompleteDomainPreparation struct{ outputPreparationParticipant }

func (*incompleteDomainPreparation) Descriptor() ContributorDescriptor {
	return SSODomainChallengeDescriptor()
}

func TestSSODomainChallengePreparationRejectsMissingNativeIssuanceOwner(t *testing.T) {
	c, _, _ := featurePlanFixture(t)
	spec, _ := domainChallengeCommandFixture(t)
	owner := &incompleteDomainPreparation{outputPreparationParticipant{scopeFeatureParticipant{operations: []identity.FeatureOperation{spec.Operation}}}}
	registry, err := NewContributorRegistry([]Contributor{c.registry.state.entries[0].contributor, c.registry.state.entries[1].contributor, c.registry.state.entries[2].contributor, owner})
	if err != nil {
		t.Fatal(err)
	}
	c.registry = registry
	plan, _ := domainPreparationPlans(t)
	command, err := identity.NewFeatureSessionCommand(spec, authentication.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.PrepareFeaturePreparationPlan(command, plan); err == nil {
		t.Fatal("descriptor-equivalent preparation without native issuance/current authority was admitted")
	}
}

func domainPreparationPlans(t *testing.T) (CommandPlan, CommandPlan) {
	t.Helper()
	_, _, original := featurePlanFixture(t)
	spec, intent := domainChallengeCommandFixture(t)
	original.Feature = &FeatureRegistration{Operation: spec.Operation, Contributor: SSODomainChallengeDescriptor()}
	original.Contributors[3] = original.Feature.Contributor
	original.SubjectType = "sso_domain_challenge"
	lifecycle := SSODomainChallengeLifecycle(intent.Generation)
	original.Lifecycle = &lifecycle
	original.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{1}}
	original.Audits[0].EventType = "identity.sso.issue_domain_challenge"
	original.Audits[0].RetentionClass = "protected"
	original.Audits[0].BindingDigest = securityAuditScopeDigest(spec.Binding, &spec.Operation, original.SubjectType, spec.Binding.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	final := original
	final.CapabilityIssuance = issuanceTestPlan()
	final.CapabilityIssuance.Grants[0].Purpose = "identity.sso.domain-verify"
	final.Contributors = append(append([]ContributorDescriptor(nil), original.Contributors...), final.CapabilityIssuance.Contributor)
	return original, final
}

func TestSSODomainChallengePreparationClosedFinalDeclaration(t *testing.T) {
	spec, _ := domainChallengeCommandFixture(t)
	original, final := domainPreparationPlans(t)
	if !preparationFinalDeclaration(spec.Binding, original, final) {
		t.Fatal("exact native domain challenge cannot retain its sole verification issuance")
	}
	for _, name := range []string{"missing issuance", "wrong purpose", "second grant", "alternate recipient", "missing counters", "counter drift", "generation drift", "organization success audit", "extra reservation", "operation alias", "schema alias", "owner alias", "unmatched contributor", "command drift", "claim drift", "tenant drift", "actor drift", "missing audit", "audit binding drift"} {
		t.Run(name, func(t *testing.T) {
			original, final := domainPreparationPlans(t)
			binding := spec.Binding
			switch name {
			case "missing issuance":
				final.CapabilityIssuance = nil
			case "wrong purpose":
				final.CapabilityIssuance.Grants[0].Purpose = "identity.identifier.verify"
			case "second grant":
				final.CapabilityIssuance.Grants = append(final.CapabilityIssuance.Grants, final.CapabilityIssuance.Grants[0])
			case "alternate recipient":
				final.CapabilityIssuance.ResetRecipientUserID = "other"
			case "missing counters":
				original.CommandCounters, final.CommandCounters = nil, nil
			case "counter drift":
				v := *final.CommandCounters
				v.Fingerprint[0]++
				final.CommandCounters = &v
			case "generation drift":
				v := *final.Lifecycle
				v.AfterVersion++
				final.Lifecycle = &v
			case "organization success audit":
				final.Audits = append([]AuditPlan(nil), final.Audits...)
				final.Audits[0].EventType = "identity.organization.verify_domain"
			case "extra reservation":
				original.RiskEvidence, final.RiskEvidence = &RiskEvidencePlan{}, &RiskEvidencePlan{}
			case "operation alias":
				binding.OperationID = "identity.sso.alias"
			case "schema alias":
				binding.SchemaID = "identity.sso.alias"
			case "owner alias":
				v := *final.Feature
				v.Contributor.ContractID = "sso.alias"
				final.Feature = &v
			case "unmatched contributor":
				final.Contributors = final.Contributors[:len(final.Contributors)-1]
			case "command drift":
				binding.CommandID = "018e014b-3333-7111-8111-111111111111"
			case "claim drift":
				binding.RecordID = "other-claim"
			case "tenant drift":
				binding.TenantID = "other-tenant"
			case "actor drift":
				binding.ActorID = "other-user"
			case "missing audit":
				original.Audits, final.Audits = nil, nil
			case "audit binding drift":
				final.Audits = append([]AuditPlan(nil), final.Audits...)
				final.Audits[0].BindingDigest[0]++
			}
			if preparationFinalDeclaration(binding, original, final) {
				t.Fatal("domain preparation widened original closed declaration")
			}
		})
	}
}
