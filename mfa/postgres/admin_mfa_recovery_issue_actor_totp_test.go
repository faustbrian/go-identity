package mfapostgres

import (
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func recoveryIssueActorTOTPIntentFixture(t *testing.T) mfa.AdminMFARecoveryIssueIntent {
	t.Helper()
	intent, err := mfa.NewAdminMFARecoveryIssueIntent(mfa.AdminMFARecoveryIssueIntentSpec{
		TenantID: "tenant", UserID: "target", AdministratorID: "administrator", ApproverID: "approver",
		ResetCommandID: "AAAAAAAAAAAAAAAAAAAAAQ", ResetFactorAuthorityVersion: 8,
		ResetCascadeID: "AAAAAAAAAAAAAAAAAAAABA", ResetCascadeGeneration: 1,
		IdentifierKind: identity.IdentifierEmail, IdentifierID: "verified-channel", IdentifierVersion: 3, VerificationVersion: 5,
		Reason: "separately approved recovery issuance",
	})
	if err != nil {
		t.Fatal(err)
	}
	return intent
}

func recoveryIssueActorTOTPCommandFixture(t *testing.T, intent mfa.AdminMFARecoveryIssueIntent, operation identity.FeatureOperation, mutate func(*identity.FeatureCommandSpec)) (identity.Command, identity.CommandBinding, kernel.FeatureRegistration) {
	t.Helper()
	s := intent.Spec()
	actor, record := s.AdministratorID, string(s.UserID)
	if operation == adminMFARecoveryIssueApprovalActorOperation() {
		actor, record = s.ApproverID, "AAAAAAAAAAAAAAAAAAAABQ"
	}
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAABQ", TenantID: s.TenantID, UserID: s.UserID,
		ActorID: actor, ActorKind: authorization.SubjectUser, OperationID: operation.OperationID,
		SchemaID: operation.SchemaID, SchemaVersion: 1, PolicyID: "recovery", PolicyVersion: 1, CorrelationID: "recovery-source", RecordID: record,
	}
	field, err := AdminMFARecoveryIssueActorIntentField(intent)
	if err != nil {
		t.Fatal(err)
	}
	spec := identity.FeatureCommandSpec{Binding: binding, Operation: operation, Fields: []identity.FeatureField{field}}
	if mutate != nil {
		mutate(&spec)
	}
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	registration := kernel.FeatureRegistration{Operation: operation, Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}}
	return command, spec.Binding, registration
}

// These tests exercise structural scope/digest validation only. They are not
// authenticated cookie/TOTP probes or live native Work/transaction evidence.
func TestAdminMFARecoveryIssueActorTOTPSelectsOnlyExactIndependentRoles(t *testing.T) {
	intent := recoveryIssueActorTOTPIntentFixture(t)
	for _, operation := range []identity.FeatureOperation{adminMFARecoveryIssueApprovalActorOperation(), adminMFARecoveryIssueActorOperation()} {
		command, binding, registration := recoveryIssueActorTOTPCommandFixture(t, intent, operation, nil)
		actor := identity.UserID(binding.ActorID)
		if !adminMFARecoveryIssueActorTOTPScopeMatches(command, binding, registration, intent, actor) {
			t.Fatal("exact native actor scope rejected structurally")
		}
		if adminMFARecoveryIssueActorTOTPScopeMatches(command, binding, registration, intent, "other-actor") {
			t.Fatal("another user supplied original factor scope")
		}
		foreign := registration
		foreign.Contributor.Owner = "identity/session/postgres"
		if adminMFARecoveryIssueActorTOTPScopeMatches(command, binding, foreign, intent, actor) {
			t.Fatal("different participant owner selected")
		}
		for name, mutate := range map[string]func(*identity.FeatureCommandSpec){
			"actor":  func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "other-actor" },
			"target": func(s *identity.FeatureCommandSpec) { s.Binding.UserID = "other-target" },
			"tenant": func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "other-tenant" },
			"record": func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "other-record" },
			"reset command": func(s *identity.FeatureCommandSpec) {
				s.Binding.CommandID = intent.Spec().ResetCommandID
				if operation == adminMFARecoveryIssueApprovalActorOperation() {
					s.Binding.RecordID = string(s.Binding.CommandID)
				}
			},
			"digest": func(s *identity.FeatureCommandSpec) { s.Fields[0].Value.Bytes[0] ^= 1 },
			"missing digest": func(s *identity.FeatureCommandSpec) {
				s.Fields[0].Name = "unrelated.intent.digest"
			},
		} {
			t.Run(operation.OperationID+"/"+name, func(t *testing.T) {
				changed, b, feature := recoveryIssueActorTOTPCommandFixture(t, intent, operation, mutate)
				if adminMFARecoveryIssueActorTOTPScopeMatches(changed, b, feature, intent, identity.UserID(b.ActorID)) {
					t.Fatal("altered protected scope or digest selected")
				}
			})
		}
	}
}

func TestAdminMFARecoveryIssueActorTOTPFullIntentDigestRejectsChangedGenerationsChannelAndReason(t *testing.T) {
	intent := recoveryIssueActorTOTPIntentFixture(t)
	command, binding, registration := recoveryIssueActorTOTPCommandFixture(t, intent, adminMFARecoveryIssueActorOperation(), nil)
	for name, mutate := range map[string]func(*mfa.AdminMFARecoveryIssueIntentSpec){
		"factor successor":   func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetFactorAuthorityVersion++ },
		"cascade":            func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCascadeID = "AAAAAAAAAAAAAAAAAAAABg" },
		"cascade generation": func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCascadeGeneration++ },
		"channel":            func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierKind = identity.IdentifierPhone },
		"identifier":         func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierID = "other-channel" },
		"identifier version": func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierVersion++ },
		"verification":       func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.VerificationVersion++ },
		"reason":             func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.Reason = "other approved reason" },
	} {
		t.Run(name, func(t *testing.T) {
			spec := intent.Spec()
			mutate(&spec)
			changed, err := mfa.NewAdminMFARecoveryIssueIntent(spec)
			if err != nil {
				t.Fatal(err)
			}
			if adminMFARecoveryIssueActorTOTPScopeMatches(command, binding, registration, changed, identity.UserID(binding.ActorID)) {
				t.Fatal("altered exact issuance intent reused actor command binding")
			}
		})
	}
}

func TestAdminMFARecoveryIssueActorTOTPRejectsResetAndMissingWork(t *testing.T) {
	intent := recoveryIssueActorTOTPIntentFixture(t)
	for _, operation := range []identity.FeatureOperation{adminMFAResetOperation(), adminMFAResetApprovalOperation()} {
		command, binding, registration := recoveryIssueActorTOTPCommandFixture(t, intent, operation, nil)
		if adminMFARecoveryIssueActorTOTPScopeMatches(command, binding, registration, intent, identity.UserID(binding.ActorID)) {
			t.Fatal("reset operation selected issue actor guard")
		}
	}
	command, _, _ := recoveryIssueActorTOTPCommandFixture(t, intent, adminMFARecoveryIssueActorOperation(), nil)
	if err := RequireAdminMFARecoveryIssueActorTOTP(context.Background(), kernel.Work{}, nil, command, intent, "administrator", "AAAAAAAAAAAAAAAAAAAABg", TOTPSessionFactorState{EnrollmentVersion: 1, AuthorityVersion: 7}); err == nil {
		t.Fatal("missing live native Work accepted")
	}
	if field, err := AdminMFARecoveryIssueActorIntentField(mfa.AdminMFARecoveryIssueIntent{}); err == nil || field.Name != "" {
		t.Fatal("zero intent emitted command digest field")
	}
}
