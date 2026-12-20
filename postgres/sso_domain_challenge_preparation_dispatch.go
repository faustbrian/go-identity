package postgres

import (
	"reflect"
	"slices"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// Match either reserved discriminator so a partial alias never falls through
// to generic preparation or generic final-declaration equality.
func ssoDomainChallengePreparationClaimed(binding identity.CommandBinding, original, final CommandPlan) bool {
	op := SSODomainChallengeOperation()
	if binding.OperationID == op.OperationID || binding.SchemaID == op.SchemaID {
		return true
	}
	for _, p := range [...]CommandPlan{original, final} {
		if p.Feature != nil && (p.Feature.Operation.OperationID == op.OperationID || p.Feature.Operation.SchemaID == op.SchemaID) {
			return true
		}
	}
	return false
}

func validSSODomainChallengePreparationBase(b identity.CommandBinding, p CommandPlan) bool {
	op := SSODomainChallengeOperation()
	if b.ValidateFor(op) != nil || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) || p.Feature == nil || *p.Feature != (FeatureRegistration{Operation: op, Contributor: SSODomainChallengeDescriptor()}) ||
		p.SubjectType != "sso_domain_challenge" || p.Lifecycle == nil || p.Lifecycle.AfterVersion == 0 || *p.Lifecycle != SSODomainChallengeLifecycle(p.Lifecycle.AfterVersion) ||
		p.CommandCounters == nil || p.CommandCounters.PolicyVersion == 0 || p.CommandCounters.Fingerprint == ([32]byte{}) || len(p.Audits) != 1 {
		return false
	}
	a := p.Audits[0]
	digest := securityAuditScopeDigest(b, &op, p.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	if a.EventType != "identity.sso.issue_domain_challenge" || a.SchemaVersion != 1 || a.EventIndex != 0 || a.BindingDigest != digest ||
		a.RetentionClass != "protected" || a.RetentionPolicyVersion == 0 || !a.Required || a.RequiredRecordCount != 1 || a.MaxRecordBytes != 16384 || a.MaxAggregateBytes != 16384 {
		return false
	}
	// This allowlist rejects every unrelated reservation and extension, including
	// ones added to CommandPlan later. Digest is derived, not declaration input.
	closed := CommandPlan{Contributors: p.Contributors, Audits: p.Audits, Feature: p.Feature, SubjectType: p.SubjectType,
		Lifecycle: p.Lifecycle, CommandCounters: p.CommandCounters}
	p.Digest = [32]byte{}
	return reflect.DeepEqual(p, closed)
}

func validSSODomainChallengePreparationPlan(b identity.CommandBinding, p CommandPlan) bool {
	i := p.CapabilityIssuance
	if !validCapabilityIssuancePlan(i) || len(i.Grants) != 1 || i.Grants[0].Purpose != "identity.sso.domain-verify" ||
		i.RegistrationUserID != "" || i.ResetRecipientUserID != "" || i.MagicLinkRecipientUserID != "" || i.MagicLinkRecipientClass != MagicLinkRecipientClassUnspecified || i.MFAContinuationUserID != "" ||
		len(p.Contributors) == 0 || p.Contributors[len(p.Contributors)-1] != i.Contributor {
		return false
	}
	p.CapabilityIssuance = nil
	p.Contributors = p.Contributors[:len(p.Contributors)-1]
	return validSSODomainChallengePreparationBase(b, p)
}

func ssoDomainChallengePreparationFinal(b identity.CommandBinding, original, final CommandPlan) bool {
	if !validSSODomainChallengePreparationBase(b, original) || !validSSODomainChallengePreparationPlan(b, final) ||
		len(final.Contributors) != len(original.Contributors)+1 || !slices.Equal(original.Contributors, final.Contributors[:len(original.Contributors)]) {
		return false
	}
	final.CapabilityIssuance = nil
	final.Contributors = final.Contributors[:len(final.Contributors)-1]
	original.Digest, final.Digest = [32]byte{}, [32]byte{}
	return reflect.DeepEqual(original, final)
}

func (c *Coordinator) validSSODomainChallengePreparationOwner(original identity.Command, p CommandPlan, phase FeaturePreparationContributor) bool {
	i, ok := SSODomainChallengeCommandIntent(original)
	s, _ := original.Feature()
	if !ok || !validSSODomainChallengePreparationBase(s.Binding, p) || *p.Lifecycle != SSODomainChallengeLifecycle(i.Generation) {
		return false
	}
	if _, ok := phase.(SSODomainChallengeIssuanceContributor); !ok {
		return false
	}
	// Entropy requires the actual registered issuance participant, not only a
	// descriptor which could otherwise fail after retaining generated secrets.
	descriptor := ContributorDescriptor{Owner: "capability/postgres", ContractID: "capability.issuance", Version: 1}
	entries, err := c.registry.selectContributors([]ContributorDescriptor{descriptor})
	if err != nil || len(entries) != 1 {
		return false
	}
	_, ok = entries[0].contributor.(CapabilityIssuanceContributor)
	return ok
}
