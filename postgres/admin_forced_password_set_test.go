package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestForcedAdminPasswordSetRequiresExplicitNativeGenerationOwner(t *testing.T) {
	i := replacementIntentFixture()
	s := featureCodecSpec()
	s.Operation = identity.AdminPasswordSetOperation()
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	s.Binding.TenantID, s.Binding.UserID, s.Binding.RecordID = i.Credential.TenantID, i.Credential.UserID, string(i.Credential.ID)
	s.Fields, _ = CredentialReplacementFields(i)
	s.Fields = append(s.Fields, identity.FeatureField{Name: "admin.force-change", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}})
	c, err := identity.NewFeatureAdminPasswordSetCommand(s, "synthetic-admin-hash")
	if err != nil {
		t.Fatal(err)
	}
	legacy := adminPasswordMappingPhase{replacementMappingPhase{intent: i}}
	plan := CommandPlan{SubjectType: "credential", Feature: &FeatureRegistration{Operation: s.Operation}, Lifecycle: &LifecyclePlan{EventType: "password.changed.v1", BeforeVersion: i.Credential.Version, AfterVersion: i.Credential.Version + 1}, Audits: []AuditPlan{{RetentionClass: "protected"}}}
	if _, err := replacementCommand(legacy, c, plan); err == nil {
		t.Fatal("legacy non-forced owner silently accepted force-change=true")
	}
}
