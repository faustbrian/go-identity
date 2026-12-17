package mfapostgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Structural command tests are not evidence of live Work, PostgreSQL locking,
// committed reset provenance or complete public issuance.
func TestAdminMFARecoveryIssueTargetFactorRequiresOriginalUnchangedGeneration(t *testing.T) {
	intent := recoveryIssueActorTOTPIntentFixture(t)
	command, binding, registration := recoveryIssueActorTOTPCommandFixture(t, intent, adminMFARecoveryIssueActorOperation(), nil)
	generation := intent.Spec().ResetFactorAuthorityVersion
	life := kernel.LifecyclePlan{BeforeVersion: generation, AfterVersion: generation}
	if !adminMFARecoveryIssueTargetFactorScopeMatches(command, binding, registration, life, intent) {
		t.Fatal("original issuance generation rejected")
	}
	for name, changed := range map[string]kernel.LifecyclePlan{
		"absent":          {},
		"initial":         {BeforeVersion: 1, AfterVersion: 1},
		"predecessor":     {BeforeVersion: generation - 1, AfterVersion: generation - 1},
		"successor":       {BeforeVersion: generation + 1, AfterVersion: generation + 1},
		"factor mutation": {BeforeVersion: generation, AfterVersion: generation + 1},
	} {
		t.Run(name, func(t *testing.T) {
			if adminMFARecoveryIssueTargetFactorScopeMatches(command, binding, registration, changed, intent) {
				t.Fatal("another declared factor generation admitted")
			}
		})
	}
	changedSpec := intent.Spec()
	changedSpec.ResetFactorAuthorityVersion++
	changed, err := mfa.NewAdminMFARecoveryIssueIntent(changedSpec)
	if err != nil {
		t.Fatal(err)
	}
	changedLife := kernel.LifecyclePlan{BeforeVersion: generation + 1, AfterVersion: generation + 1}
	if adminMFARecoveryIssueTargetFactorScopeMatches(command, binding, registration, changedLife, changed) {
		t.Fatal("new typed intent and generation replaced original command digest")
	}
}

func TestAdminMFARecoveryIssueTargetFactorRejectsForeignScope(t *testing.T) {
	intent := recoveryIssueActorTOTPIntentFixture(t)
	generation := intent.Spec().ResetFactorAuthorityVersion
	life := kernel.LifecyclePlan{BeforeVersion: generation, AfterVersion: generation}
	for name, mutate := range map[string]func(*identity.FeatureCommandSpec){
		"tenant":         func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "other-tenant" },
		"target":         func(s *identity.FeatureCommandSpec) { s.Binding.UserID = "other-target" },
		"record":         func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "other-target" },
		"actor":          func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "other-administrator" },
		"reset command":  func(s *identity.FeatureCommandSpec) { s.Binding.CommandID = intent.Spec().ResetCommandID },
		"intent digest":  func(s *identity.FeatureCommandSpec) { s.Fields[0].Value.Bytes[0] ^= 1 },
		"missing intent": func(s *identity.FeatureCommandSpec) { s.Fields[0].Name = "unrelated.intent" },
	} {
		t.Run(name, func(t *testing.T) {
			command, binding, registration := recoveryIssueActorTOTPCommandFixture(t, intent, adminMFARecoveryIssueActorOperation(), mutate)
			if adminMFARecoveryIssueTargetFactorScopeMatches(command, binding, registration, life, intent) {
				t.Fatal("foreign scope selected target generation")
			}
		})
	}
	command, binding, registration := recoveryIssueActorTOTPCommandFixture(t, intent, adminMFARecoveryIssueActorOperation(), nil)
	registration.Contributor.Owner = "identity/session/postgres"
	if adminMFARecoveryIssueTargetFactorScopeMatches(command, binding, registration, life, intent) {
		t.Fatal("foreign registered owner selected target generation")
	}
	for _, operation := range []identity.FeatureOperation{adminMFARecoveryIssueApprovalActorOperation(), adminMFAResetOperation(), adminMFAResetApprovalOperation()} {
		command, binding, registration := recoveryIssueActorTOTPCommandFixture(t, intent, operation, nil)
		if adminMFARecoveryIssueTargetFactorScopeMatches(command, binding, registration, life, intent) {
			t.Fatal("non-issuing operation selected target generation")
		}
	}
	command, binding, registration = recoveryIssueActorTOTPCommandFixture(t, intent, adminMFARecoveryIssueActorOperation(), nil)
	if adminMFARecoveryIssueTargetFactorScopeMatches(command, binding, registration, life, mfa.AdminMFARecoveryIssueIntent{}) {
		t.Fatal("zero typed intent selected authority")
	}
}

func TestAdminMFARecoveryIssueTargetFactorRejectsMissingWorkAndCancellation(t *testing.T) {
	intent := recoveryIssueActorTOTPIntentFixture(t)
	command, _, _ := recoveryIssueActorTOTPCommandFixture(t, intent, adminMFARecoveryIssueActorOperation(), nil)
	for _, ctx := range []context.Context{nil, context.Background()} {
		state, err := RequireAdminMFARecoveryIssueTargetFactor(ctx, kernel.Work{}, nil, command, intent)
		if err == nil || state.Version() != 0 {
			t.Fatal("unknown native authority became positive authority")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	state, err := RequireAdminMFARecoveryIssueTargetFactor(ctx, kernel.Work{}, nil, command, intent)
	if !errors.Is(err, context.Canceled) || state.Version() != 0 {
		t.Fatal("cancelled call returned authority or lost cancellation")
	}
}
