package postgres

import (
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func adminMFARecoveryIssuePlanFixture(t *testing.T) (identity.CommandBinding, CommandPlan, CommandPlan) {
	t.Helper()
	_, _, original := featurePlanFixture(t)
	op := adminMFARecoveryIssueOperation()
	b := codecBinding()
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	b.RecordID = string(b.UserID)
	registration := FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: op}
	original.Feature = &registration
	original.SubjectType = "factor"
	original.Lifecycle = &LifecyclePlan{EventType: "factor.recovery_capability_issued.v1", BeforeVersion: 7, AfterVersion: 7}
	original.Audits[0].EventType = op.OperationID
	original.Audits[0].EventIndex = 0
	original.Audits[0].RetentionClass = "protected"
	original.Contributors[1].ContractID = "identity.security_audit"
	original.Contributors[3] = registration.Contributor
	original.Contributors = append(original.Contributors, ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1})
	original.CommandCounters = &CommandCounterPlan{PolicyVersion: 1, Fingerprint: [32]byte{9}}
	final := original
	final.CapabilityIssuance = issuanceTestPlan()
	final.CapabilityIssuance.Grants[0].Purpose = adminMFARecoveryIssuePurpose
	final.Delivery = deliveryTestPlan()
	final.Delivery.Intents[0].Purpose = b.OperationID
	final.Delivery.Intents[0].SubjectID = string(b.UserID)
	final.Delivery.Intents[0].ExpiresAt = final.CapabilityIssuance.Grants[0].ExpiresAt
	final.Contributors = append(append([]ContributorDescriptor(nil), original.Contributors...), final.CapabilityIssuance.Contributor, final.Delivery.Contributor)
	return b, original, final
}

func TestAdminMFARecoveryIssuePreparationAddsOnlyOriginalIssuanceAndDelivery(t *testing.T) {
	b, original, final := adminMFARecoveryIssuePlanFixture(t)
	if preparationProtected(original) || !preparationFinalDeclaration(b, original, final) || !validAdminMFARecoveryIssuePlan(b, final) {
		t.Fatal("original preparation cannot attach its sole issuance and delivery")
	}
	if validAdminMFARecoveryIssuePlan(b, original) || preparationFinalDeclaration(b, original, original) {
		t.Fatal("preparation without issued effects admitted as execution")
	}
	for name, mutate := range map[string]func(*CommandPlan){
		"factor changed":         func(p *CommandPlan) { p.Lifecycle.BeforeVersion++; p.Lifecycle.AfterVersion++ },
		"factor mutation":        func(p *CommandPlan) { p.Lifecycle.AfterVersion++ },
		"factor zero":            func(p *CommandPlan) { p.Lifecycle.BeforeVersion = 0; p.Lifecycle.AfterVersion = 0 },
		"capture lifecycle":      func(p *CommandPlan) { p.Lifecycle.EventType = "factor.recovery_issue_approval_recorded.v1" },
		"session lifecycle":      func(p *CommandPlan) { p.Lifecycle.EventType = "session.created.v1" },
		"lifecycle index":        func(p *CommandPlan) { p.Lifecycle.EventIndex++ },
		"audit omitted":          func(p *CommandPlan) { p.Audits = nil },
		"audit optional":         func(p *CommandPlan) { p.Audits[0].Required = false },
		"audit unprotected":      func(p *CommandPlan) { p.Audits[0].RetentionClass = "standard" },
		"missing counters":       func(p *CommandPlan) { p.CommandCounters = nil },
		"changed counters":       func(p *CommandPlan) { p.CommandCounters.Fingerprint[0]++ },
		"phone risk":             func(p *CommandPlan) { p.RiskEvidence = &RiskEvidencePlan{} },
		"predecessor capability": func(p *CommandPlan) { p.Capability = &CapabilityPlan{} },
		"missing issuance":       func(p *CommandPlan) { p.CapabilityIssuance = nil },
		"missing delivery":       func(p *CommandPlan) { p.Delivery = nil },
		"grant purpose":          func(p *CommandPlan) { p.CapabilityIssuance.Grants[0].Purpose = "identity.mfa.complete" },
		"grant uses":             func(p *CommandPlan) { p.CapabilityIssuance.Grants[0].MaxUses++ },
		"extra grant": func(p *CommandPlan) {
			p.CapabilityIssuance.Grants = append(p.CapabilityIssuance.Grants, p.CapabilityIssuance.Grants[0])
		},
		"signup override":       func(p *CommandPlan) { p.CapabilityIssuance.RegistrationUserID = b.UserID },
		"reset override":        func(p *CommandPlan) { p.CapabilityIssuance.ResetRecipientUserID = b.UserID },
		"magic link override":   func(p *CommandPlan) { p.CapabilityIssuance.MagicLinkRecipientUserID = b.UserID },
		"continuation override": func(p *CommandPlan) { p.CapabilityIssuance.MFAContinuationUserID = b.UserID },
		"delivery recipient":    func(p *CommandPlan) { p.Delivery.Intents[0].SubjectID = "other" },
		"delivery purpose":      func(p *CommandPlan) { p.Delivery.Intents[0].Purpose = "identity.identifier.verify" },
		"delivery expiry":       func(p *CommandPlan) { p.Delivery.Intents[0].ExpiresAt = p.Delivery.Intents[0].ExpiresAt.Add(1) },
		"extra delivery":        func(p *CommandPlan) { p.Delivery.Intents = append(p.Delivery.Intents, p.Delivery.Intents[0]) },
		"extra participant":     func(p *CommandPlan) { p.Contributors = append(p.Contributors, p.Contributors[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := final
			life, counters := *final.Lifecycle, *final.CommandCounters
			changed.Lifecycle, changed.CommandCounters = &life, &counters
			changed.Audits = append([]AuditPlan(nil), final.Audits...)
			changed.Contributors = append([]ContributorDescriptor(nil), final.Contributors...)
			changed.CapabilityIssuance = cloneCapabilityIssuancePlan(final.CapabilityIssuance)
			changed.Delivery = cloneDeliveryPlan(final.Delivery)
			mutate(&changed)
			if preparationFinalDeclaration(b, original, changed) {
				t.Fatal("restoration changed the frozen declaration or widened its effects")
			}
		})
	}
}

func TestAdminMFARecoveryIssueCodecRetainsUnchangedFactorGeneration(t *testing.T) {
	b, original, final := adminMFARecoveryIssuePlanFixture(t)
	for _, p := range []CommandPlan{original, final} {
		wire, err := encodeFeaturePlan(b, [32]byte{1}, p)
		if err != nil {
			t.Fatal("closed issue declaration rejected", err)
		}
		decoded, err := decodeFeaturePlan(b, [32]byte{1}, wire)
		if err != nil {
			t.Fatal("original issue declaration lost", err)
		}
		p.Digest = decoded.Digest
		if !reflect.DeepEqual(p, decoded) {
			t.Fatal("frozen issue declaration changed")
		}
	}
	for _, change := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.RecordID = "other" },
		func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
		func(b *identity.CommandBinding) { b.UserID = "" },
		func(b *identity.CommandBinding) { b.SchemaID = "mfa-admin-recovery-issue-approval" },
	} {
		other := b
		change(&other)
		if _, err := encodeFeaturePlan(other, [32]byte{1}, final); err == nil {
			t.Fatal("foreign issue scope encoded")
		}
	}
}

func TestAdminMFARecoveryIssueCommandBindsOriginalFactorGeneration(t *testing.T) {
	b, original, final := adminMFARecoveryIssuePlanFixture(t)
	spec := identity.FeatureCommandSpec{Binding: b, Operation: adminMFARecoveryIssueOperation(), Fields: []identity.FeatureField{
		{Name: "admin.mfa.recovery.issue.intent.digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: append([]byte{1}, make([]byte, 31)...)}},
		{Name: adminMFARecoveryIssueFactorGenerationField, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 7}},
	}}
	command := featureCodecCommand(t, spec)
	if !validAdminMFARecoveryIssueCommand(command, original) || !validAdminMFARecoveryIssueCommand(command, final) {
		t.Fatal("original factor generation rejected")
	}
	for _, version := range []uint64{0, 6, 8} {
		spec.Fields[1].Value.Uint64 = version
		if validAdminMFARecoveryIssueCommand(featureCodecCommand(t, spec), final) {
			t.Fatal("different current factor generation admitted")
		}
	}
	spec.Fields = spec.Fields[:1]
	if validAdminMFARecoveryIssueCommand(featureCodecCommand(t, spec), final) {
		t.Fatal("missing current factor generation admitted")
	}
	if validAdminMFARecoveryIssueOwner(nil) || validAdminMFARecoveryIssueOwner(featureRegistryInput()) {
		t.Fatal("missing native admission/commit owners accepted")
	}
}
