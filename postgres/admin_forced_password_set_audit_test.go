package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

type forcedAdminAuditMapping struct{ adminPasswordMappingPhase }

func (p forcedAdminAuditMapping) AdminForcedPasswordSet(c identity.Command) (CredentialReplacementIntent, error) {
	return p.AdminPasswordSet(c)
}

// Pure native-mapping and canonical audit tests. This fixture is not a Work,
// authenticated administrator or evidence that password mutation may execute.
func TestForcedAdminPasswordSetAuditRequiresExactRegisteredNativeMapping(t *testing.T) {
	i := replacementIntentFixture()
	s := featureCodecSpec()
	s.Operation = identity.AdminPasswordSetOperation()
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	s.Binding.TenantID, s.Binding.UserID, s.Binding.RecordID = i.Credential.TenantID, i.Credential.UserID, string(i.Credential.ID)
	s.Fields, _ = CredentialReplacementFields(i)
	s.Fields = append(s.Fields, identity.FeatureField{Name: "admin.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "mandatory password renewal"}}, identity.FeatureField{Name: "admin.force-change", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}}, identity.FeatureField{Name: "admin.session-disposition", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "revoke-all"}})
	c, err := identity.NewFeatureAdminPasswordSetCommand(s, "synthetic-audit-hash")
	if err != nil {
		t.Fatal(err)
	}
	d := ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
	f := &FeatureRegistration{Contributor: d, Operation: s.Operation}
	native := forcedAdminAuditMapping{adminPasswordMappingPhase{replacementMappingPhase{intent: i}}}
	entries := []registeredContributor{{descriptor: d, contributor: native}}
	reason, present, err := selectedAdminPasswordSetCommandReason(entries, f, c)
	if err != nil || !present || reason != "mandatory password renewal" {
		t.Fatal("selected original forced reason lost", err)
	}
	if _, _, err := adminPasswordSetCommandReason(c); err == nil {
		t.Fatal("generic scalar audit parser widened to force=true")
	}
	for name, entries := range map[string][]registeredContributor{
		"unregistered":       nil,
		"legacy owner":       {{descriptor: d, contributor: native.adminPasswordMappingPhase}},
		"foreign descriptor": {{descriptor: ContributorDescriptor{Owner: "other", ContractID: d.ContractID, Version: 1}, contributor: native}},
		"crossed target":     {{descriptor: d, contributor: forcedAdminAuditMapping{adminPasswordMappingPhase{replacementMappingPhase{intent: func() CredentialReplacementIntent { x := i; x.ExpectedAuthorityVersion++; return x }()}}}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := selectedAdminPasswordSetCommandReason(entries, f, c); err == nil {
				t.Fatal("unowned forced reason projected")
			}
		})
	}
	p := &admittedKernelPlan{binding: s.Binding, feature: f, subjectType: "credential", contributors: entries, lifecycle: &LifecyclePlan{EventType: "password.changed.v1", BeforeVersion: i.Credential.Version, AfterVersion: i.Credential.Version + 1}, audits: []AuditPlan{{EventType: s.Operation.OperationID, RetentionClass: "protected"}}}
	records, selected, err := adminPasswordSetSuccessAudit(context.Background(), p, c, time.Now().UTC())
	if err != nil || !selected || len(records) != 1 || records[0].Attributes()["admin.reason"] != AuditFreeTextReference {
		t.Fatal("canonical forced audit did not carry the free-text reference", err)
	}
	// With a free-text audit contributor registered, the reference stages and
	// the original reason travels beside the record for the target user.
	registry := &contributorRegistryState{entries: append(append([]registeredContributor(nil), entries...),
		registeredContributor{descriptor: ContributorDescriptor{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1}, contributor: freeTextAuditFixture{}})}
	work := Work{state: &workState{binding: s.Binding, feature: f, counterCommand: &c, registry: registry}}
	if !validAdminPasswordSetStagedReason(work, AuditFreeTextReference) || validAdminPasswordSetStagedReason(work, "mandatory password renewal") {
		t.Fatal("only the reference may stage, and only with a free-text contributor")
	}
	free, err := stagedAuditFreeText(work, records[0])
	if err != nil || len(free) != 1 || free[0] != (AuditFreeText{Key: "admin.reason", SubjectID: s.Binding.UserID, Text: "mandatory password renewal"}) {
		t.Fatal("staged free text lost the original reason or its subject", free, err)
	}
}

type freeTextAuditFixture struct{}

func (freeTextAuditFixture) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1}
}
func (freeTextAuditFixture) PersistAudits(context.Context, Work) error { return nil }
func (freeTextAuditFixture) PersistsAuditFreeText()                    {}
