package postgres

import (
	"bytes"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

type adminPasswordMappingPhase struct{ replacementMappingPhase }

func (p adminPasswordMappingPhase) AdminPasswordSet(c identity.Command) (CredentialReplacementIntent, error) {
	return p.CredentialReplacement(c)
}

func TestAdminPasswordSetRequiresDistinctNativeMappingAndHashIntent(t *testing.T) {
	i := replacementIntentFixture()
	s := featureCodecSpec()
	s.Operation = identity.AdminPasswordSetOperation()
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	s.Binding.TenantID, s.Binding.UserID, s.Binding.RecordID = i.Credential.TenantID, i.Credential.UserID, string(i.Credential.ID)
	s.Fields, _ = CredentialReplacementFields(i)
	c, err := identity.NewFeatureAdminPasswordSetCommand(s, "synthetic-admin-hash")
	if err != nil {
		t.Fatal(err)
	}
	p := adminPasswordMappingPhase{replacementMappingPhase{intent: i}}
	plan := CommandPlan{SubjectType: "credential", Feature: &FeatureRegistration{Operation: s.Operation}, Lifecycle: &LifecyclePlan{EventType: "password.changed.v1", BeforeVersion: i.Credential.Version, AfterVersion: i.Credential.Version + 1}, Audits: []AuditPlan{{RetentionClass: "protected"}}}
	if got, err := replacementCommand(p, c, plan); err != nil || got != i {
		t.Fatal("typed admin mapping rejected", err)
	}
	if _, err := replacementCommand(p.replacementMappingPhase, c, plan); err == nil {
		t.Fatal("self-change participant acquired admin transition")
	}
	plain, _ := identity.NewFeatureCommand(s)
	if _, err := replacementCommand(p, plain, plan); err == nil {
		t.Fatal("scalar-only admin command omitted verifier")
	}
	first, err := prepareClaim(c, [32]byte{1})
	if err != nil {
		t.Fatal("admin custody not encoded", err)
	}
	other, _ := identity.NewFeatureAdminPasswordSetCommand(s, "different-admin-hash")
	second, err := prepareClaim(other, [32]byte{1})
	if err != nil || bytes.Equal(first.canonical, second.canonical) {
		t.Fatal("changed admin verifier lost from keyed intent", err)
	}
}
