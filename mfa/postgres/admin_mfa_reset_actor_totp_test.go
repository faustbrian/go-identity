package mfapostgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestAdminMFAResetActorTOTPScopeMatchesOnlyExactOriginalRoles(t *testing.T) {
	tests := []struct {
		name string
		op   identity.FeatureOperation
		life kernel.LifecyclePlan
	}{
		{"approval", adminMFAResetApprovalOperation(), kernel.LifecyclePlan{EventType: "factor.reset_approval_recorded.v1", AfterVersion: 1}},
		{"reset", adminMFAResetOperation(), kernel.LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: 7, AfterVersion: 8}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := resetApprovalOriginalFixture(t)
			binding := resetApprovalCommandFixture(original)
			binding.SchemaID, binding.SchemaVersion = tt.op.SchemaID, tt.op.SchemaVersion
			binding.OperationID, binding.CorrelationID = tt.op.OperationID, string(binding.CommandID)
			binding.RecordID = string(binding.UserID)
			if tt.op == adminMFAResetApprovalOperation() {
				binding.ActorID, binding.RecordID = original.intent.Spec().ApproverID, string(binding.CommandID)
			}
			makeCommand := func(b identity.CommandBinding) identity.Command {
				t.Helper()
				command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{
					Binding: b, Operation: tt.op,
					Fields: []identity.FeatureField{{Name: "approval.intent-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{1}}}},
				})
				if err != nil {
					t.Fatal(err)
				}
				return command
			}
			actor := identity.UserID(binding.ActorID)
			registration := kernel.FeatureRegistration{Operation: tt.op, Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}}
			command := makeCommand(binding)
			if !adminMFAResetActorTOTPScopeMatches(command, binding, registration, tt.life, actor) {
				t.Fatal("original actor binding was not selected")
			}
			if adminMFAResetActorTOTPScopeMatches(command, binding, registration, tt.life, "unrelated") {
				t.Fatal("another user supplied the factor")
			}
			changedLife := tt.life
			changedLife.EventIndex++
			if adminMFAResetActorTOTPScopeMatches(command, binding, registration, changedLife, actor) {
				t.Fatal("accepted another declared lifecycle")
			}
			foreign := registration
			foreign.Contributor.Owner = "identity/session/postgres"
			if adminMFAResetActorTOTPScopeMatches(command, binding, foreign, tt.life, actor) {
				t.Fatal("accepted a different native participant")
			}
			alteredRecord := binding
			alteredRecord.RecordID = "unrelated"
			if adminMFAResetActorTOTPScopeMatches(makeCommand(alteredRecord), alteredRecord, registration, tt.life, actor) {
				t.Fatal("accepted a different protected record")
			}
			if tt.op == adminMFAResetApprovalOperation() {
				self := binding
				self.ActorID = identity.ActorID(binding.UserID)
				if adminMFAResetActorTOTPScopeMatches(makeCommand(self), self, registration, tt.life, binding.UserID) {
					t.Fatal("target approved their own reset")
				}
			}
		})
	}
}
