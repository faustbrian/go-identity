package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestDisableSessionEffectAcceptsOnlyItsExactScope(t *testing.T) {
	_, input := mfaActionSessionFixture(t)
	b, _ := input.Command.Feature()
	b.Binding.OperationID, b.Binding.SchemaID = "identity.mfa.disable", "mfa-disable"
	b.Binding.RecordID = string(b.Binding.UserID)
	f := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: identity.FeatureOperation{Owner: "identity/mfa", OperationID: b.Binding.OperationID, SchemaID: b.Binding.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}}
	l := kernel.LifecyclePlan{EventType: "factor.removed.v1", BeforeVersion: 4, AfterVersion: 5}
	e := &MFARecoverySessionEffect{disable: true}
	if !e.acceptsScope(b.Binding, f, l) {
		t.Fatal("exact native disable session effect denied")
	}
	for _, event := range []string{"factor.changed.v1", "factor.updated.v1", "factor.reset.v1"} {
		bad := l
		bad.EventType = event
		if e.acceptsScope(b.Binding, f, bad) {
			t.Fatal("disable effect broadened lifecycle scope")
		}
	}
	if (&MFARecoverySessionEffect{factorManagement: true}).acceptsScope(b.Binding, f, l) {
		t.Fatal("old factor-update owner borrowed disable authority")
	}
}

// The factor-management session effect admits the security-key removal
// schema only for a removal, never as an update or under another owner's
// effect.
func TestFactorUpdateSessionEffectAdmitsOnlySecurityKeyRemoval(t *testing.T) {
	_, input := mfaActionSessionFixture(t)
	b, _ := input.Command.Feature()
	b.Binding.OperationID, b.Binding.SchemaID = "identity.mfa.factor-update", "mfa-security-key-remove"
	b.Binding.RecordID = string(b.Binding.UserID)
	f := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: identity.FeatureOperation{Owner: "identity/mfa", OperationID: b.Binding.OperationID, SchemaID: b.Binding.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}}
	l := kernel.LifecyclePlan{EventType: "factor.removed.v1", BeforeVersion: 4, AfterVersion: 5}
	e := &MFARecoverySessionEffect{factorManagement: true}
	if !e.acceptsScope(b.Binding, f, l) {
		t.Fatal("exact security-key removal session effect denied")
	}
	for _, event := range []string{"factor.updated.v1", "factor.changed.v1", "factor.reset.v1"} {
		bad := l
		bad.EventType = event
		if e.acceptsScope(b.Binding, f, bad) {
			t.Fatal("security-key removal broadened lifecycle scope:", event)
		}
	}
	other := b.Binding
	other.RecordID = "AQEBAQEBAQEBAQEBAQEBAQ"
	if e.acceptsScope(other, f, l) {
		t.Fatal("security-key removal admitted another record")
	}
	for _, borrowed := range []*MFARecoverySessionEffect{{disable: true}, {}} {
		if borrowed.acceptsScope(b.Binding, f, l) {
			t.Fatal("another session effect borrowed security-key removal authority")
		}
	}
}

// The disable session effect admits the security-key disable schema only as
// a removal of the caller's own record, and the factor-management effect
// never borrows it.
func TestDisableSessionEffectAdmitsSecurityKeyDisable(t *testing.T) {
	_, input := mfaActionSessionFixture(t)
	b, _ := input.Command.Feature()
	b.Binding.OperationID, b.Binding.SchemaID = "identity.mfa.disable", "mfa-security-key-disable"
	b.Binding.RecordID = string(b.Binding.UserID)
	f := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: identity.FeatureOperation{Owner: "identity/mfa", OperationID: b.Binding.OperationID, SchemaID: b.Binding.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}}
	l := kernel.LifecyclePlan{EventType: "factor.removed.v1", BeforeVersion: 4, AfterVersion: 5}
	e := &MFARecoverySessionEffect{disable: true}
	if !e.acceptsScope(b.Binding, f, l) {
		t.Fatal("exact security-key disable session effect denied")
	}
	bad := l
	bad.EventType = "factor.updated.v1"
	if e.acceptsScope(b.Binding, f, bad) {
		t.Fatal("security-key disable broadened lifecycle scope")
	}
	if (&MFARecoverySessionEffect{factorManagement: true}).acceptsScope(b.Binding, f, l) {
		t.Fatal("the factor-management effect borrowed security-key disable authority")
	}
}
