package postgres

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func recoveryIssueExecutionIntent(t *testing.T, spec mfa.AdminMFARecoveryIssueIntentSpec) mfa.AdminMFARecoveryIssueIntent {
	t.Helper()
	intent, err := mfa.NewAdminMFARecoveryIssueIntent(spec)
	if err != nil {
		t.Fatal(err)
	}
	return intent
}

func recoveryIssueExecutionFixture(t *testing.T) (mfa.AdminMFARecoveryIssueIntent, mfa.AdminMFARecoveryIssueApprovalReference, kernel.UserAuthorityAdmission) {
	t.Helper()
	intent := recoveryIssueExecutionIntent(t, mfa.AdminMFARecoveryIssueIntentSpec{
		TenantID: "tenant", UserID: "target", AdministratorID: "administrator", ApproverID: "approver",
		ResetCommandID: "AAAAAAAAAAAAAAAAAAAAAQ", ResetFactorAuthorityVersion: 8,
		ResetCascadeID: "AAAAAAAAAAAAAAAAAAAABA", ResetCascadeGeneration: 1,
		IdentifierKind: identity.IdentifierEmail, IdentifierID: "verified-channel", IdentifierVersion: 3, VerificationVersion: 5,
		Reason: "private recovery reason",
	})
	approval, err := mfa.ParseAdminMFARecoveryIssueApprovalReference("mfa-recovery-issue-approval.v1.AAAAAAAAAAAAAAAAAAAABQ")
	if err != nil {
		t.Fatal(err)
	}
	return intent, approval, kernel.UserAuthorityAdmission{UserAuthorityVersion: 7, IdentifierAuthorityVersion: 11, CredentialAuthorityVersion: 13}
}

func TestAdminMFARecoveryIssueExecutionRequestIntentSeparatesAllOriginalInputs(t *testing.T) {
	intent, approval, _ := recoveryIssueExecutionFixture(t)
	original, err := adminMFARecoveryIssueRequestIntent(intent, approval, "recovery", 17)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := original.Fields()
	for name, mutate := range map[string]func(*mfa.AdminMFARecoveryIssueIntentSpec){
		"tenant":             func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.TenantID = "other-tenant" },
		"target":             func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.UserID = "other-target" },
		"administrator":      func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.AdministratorID = "other-administrator" },
		"approver":           func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ApproverID = "other-approver" },
		"reset":              func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCommandID = "AAAAAAAAAAAAAAAAAAAABg" },
		"factor generation":  func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetFactorAuthorityVersion++ },
		"cascade":            func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCascadeID = "AAAAAAAAAAAAAAAAAAAABg" },
		"cascade generation": func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCascadeGeneration++ },
		"channel kind":       func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierKind = identity.IdentifierPhone },
		"channel":            func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierID = "other-channel" },
		"channel version":    func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierVersion++ },
		"verification":       func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.VerificationVersion++ },
		"reason":             func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.Reason = "other reason" },
	} {
		t.Run(name, func(t *testing.T) {
			spec := intent.Spec()
			mutate(&spec)
			changed, err := adminMFARecoveryIssueRequestIntent(recoveryIssueExecutionIntent(t, spec), approval, "recovery", 17)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := changed.Fields()
			if reflect.DeepEqual(got, want) {
				t.Fatal("changed request would reuse the original keyed intent")
			}
		})
	}
	otherApproval, err := mfa.ParseAdminMFARecoveryIssueApprovalReference("mfa-recovery-issue-approval.v1.AAAAAAAAAAAAAAAAAAAABg")
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct {
		approval mfa.AdminMFARecoveryIssueApprovalReference
		policy   string
		version  uint64
	}{{otherApproval, "recovery", 17}, {approval, "other-policy", 17}, {approval, "recovery", 18}} {
		changed, err := adminMFARecoveryIssueRequestIntent(intent, candidate.approval, candidate.policy, candidate.version)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := changed.Fields()
		if reflect.DeepEqual(got, want) {
			t.Fatal("approval or policy substitution reused original keyed intent")
		}
	}
	for _, field := range want {
		if field.Name == "issue.operation" && field.Value.Text != "identity.admin.mfa-recovery-issue" {
			t.Fatal("request admitted a different operation")
		}
		if bytes.Contains(field.Value.Bytes, []byte(intent.Spec().Reason)) || field.Value.Text == intent.Spec().Reason {
			t.Fatal("request intent disclosed reason")
		}
	}
	copy, _ := original.Fields()
	copy[0].Name = "changed"
	again, _ := original.Fields()
	if !reflect.DeepEqual(again, want) {
		t.Fatal("request intent exposed mutable fields")
	}
}

func TestAdminMFARecoveryIssueExecutionCommandUsesOnlyExactOwnedFields(t *testing.T) {
	intent, approval, target := recoveryIssueExecutionFixture(t)
	binding, err := adminMFARecoveryIssueBinding("AAAAAAAAAAAAAAAAAAAABw", intent, approval, "recovery", 17)
	if err != nil {
		t.Fatal(err)
	}
	if binding.ActorKind != authorization.SubjectUser || binding.ActorID != intent.Spec().AdministratorID || binding.UserID != intent.Spec().UserID || binding.RecordID != string(binding.UserID) || binding.CorrelationID != string(binding.CommandID) {
		t.Fatal("original binding did not retain explicit human/target scope")
	}
	command, channel, err := adminMFARecoveryIssueCommand(binding, intent, approval, target)
	if err != nil {
		t.Fatal(err)
	}
	s := intent.Spec()
	actor, err := mfapg.AdminMFARecoveryIssueActorIntentField(intent)
	if err != nil {
		t.Fatal(err)
	}
	consume, err := mfapg.AdminMFARecoveryIssueApprovalConsumptionField(binding, approval, intent)
	if err != nil {
		t.Fatal(err)
	}
	reset, err := kernel.AdminMFARecoveryIssueOriginalResetField(binding, s.ResetCommandID, s.ResetFactorAuthorityVersion, s.ResetCascadeID, s.ResetCascadeGeneration)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := kernel.AdminMFARecoveryIssueChannelField(channel)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	wantChannel, err := kernel.NewAdminMFARecoveryIssueChannel(s.TenantID, s.UserID, digest, kernel.VerifiedIdentifierAdmission{
		IdentifierID: s.IdentifierID, Kind: s.IdentifierKind, IdentifierVersion: s.IdentifierVersion, VerificationVersion: s.VerificationVersion, User: target,
	})
	if err != nil || channel != wantChannel {
		t.Fatal("command channel was not derived from the exact canonical typed intent and target epochs")
	}
	want := []identity.FeatureField{actor, consume, reset, selected,
		{Name: "admin.mfa.recovery.issue.factor-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 8}}}
	spec, ok := command.Feature()
	if !ok || spec.Binding != binding || spec.Operation != adminMFARecoveryIssueRegistration().Operation || len(spec.Fields) != len(want) {
		t.Fatal("command changed original scope or closed field set")
	}
	for _, expected := range want {
		found := 0
		for _, actual := range spec.Fields {
			if reflect.DeepEqual(actual, expected) {
				found++
			}
		}
		if found != 1 {
			t.Fatal("owned typed field missing, duplicated or changed")
		}
	}
	// The native caller's snapshot cannot mutate the reserved command.
	spec.Fields[0].Value.Bytes[0] ^= 1
	again, _ := command.Feature()
	if reflect.DeepEqual(spec.Fields, again.Fields) {
		t.Fatal("command exposed mutable original fields")
	}
}

func TestAdminMFARecoveryIssueExecutionCommandChangesWithOriginalSelection(t *testing.T) {
	intent, approval, target := recoveryIssueExecutionFixture(t)
	binding, err := adminMFARecoveryIssueBinding("AAAAAAAAAAAAAAAAAAAABw", intent, approval, "recovery", 17)
	if err != nil {
		t.Fatal(err)
	}
	original, _, err := adminMFARecoveryIssueCommand(binding, intent, approval, target)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := original.Feature()
	for name, mutate := range map[string]func(*mfa.AdminMFARecoveryIssueIntentSpec){
		"reset":             func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetCommandID = "AAAAAAAAAAAAAAAAAAAABg" },
		"factor generation": func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ResetFactorAuthorityVersion++ },
		"channel":           func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.IdentifierID = "other-channel" },
		"verification":      func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.VerificationVersion++ },
		"administrator":     func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.AdministratorID = "other-administrator" },
		"approver":          func(s *mfa.AdminMFARecoveryIssueIntentSpec) { s.ApproverID = "other-approver" },
	} {
		t.Run(name, func(t *testing.T) {
			s := intent.Spec()
			mutate(&s)
			changedIntent := recoveryIssueExecutionIntent(t, s)
			changedBinding, err := adminMFARecoveryIssueBinding(binding.CommandID, changedIntent, approval, "recovery", 17)
			if err != nil {
				t.Fatal(err)
			}
			command, _, err := adminMFARecoveryIssueCommand(changedBinding, changedIntent, approval, target)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := command.Feature()
			if reflect.DeepEqual(want.Fields, got.Fields) {
				t.Fatal("changed original selection retained identical command fields")
			}
		})
	}
	otherApproval, err := mfa.ParseAdminMFARecoveryIssueApprovalReference("mfa-recovery-issue-approval.v1.AAAAAAAAAAAAAAAAAAAABg")
	if err != nil {
		t.Fatal(err)
	}
	changed, _, err := adminMFARecoveryIssueCommand(binding, intent, otherApproval, target)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := changed.Feature()
	if reflect.DeepEqual(want.Fields, got.Fields) {
		t.Fatal("approval substitution retained identical command fields")
	}
	for _, epochs := range []kernel.UserAuthorityAdmission{
		{UserAuthorityVersion: 8, IdentifierAuthorityVersion: 11, CredentialAuthorityVersion: 13},
		{UserAuthorityVersion: 7, IdentifierAuthorityVersion: 12, CredentialAuthorityVersion: 13},
		{UserAuthorityVersion: 7, IdentifierAuthorityVersion: 11, CredentialAuthorityVersion: 14},
	} {
		changed, _, err := adminMFARecoveryIssueCommand(binding, intent, approval, epochs)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := changed.Feature()
		if reflect.DeepEqual(want.Fields, got.Fields) {
			t.Fatal("target epoch substitution retained identical command fields")
		}
	}
}

func TestAdminMFARecoveryIssueExecutionCommandRejectsScopeAndMissingAuthority(t *testing.T) {
	intent, approval, target := recoveryIssueExecutionFixture(t)
	binding, err := adminMFARecoveryIssueBinding("AAAAAAAAAAAAAAAAAAAABw", intent, approval, "recovery", 17)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"tenant":      func(b *identity.CommandBinding) { b.TenantID = "other" },
		"target":      func(b *identity.CommandBinding) { b.UserID = "other" },
		"actor":       func(b *identity.CommandBinding) { b.ActorID = "other" },
		"non-human":   func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectAPIKey },
		"operation":   func(b *identity.CommandBinding) { b.OperationID = "identity.admin.mfa-reset" },
		"schema":      func(b *identity.CommandBinding) { b.SchemaID = "mfa-admin-reset" },
		"record":      func(b *identity.CommandBinding) { b.RecordID = "other" },
		"correlation": func(b *identity.CommandBinding) { b.CorrelationID = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := binding
			mutate(&changed)
			command, channel, err := adminMFARecoveryIssueCommand(changed, intent, approval, target)
			if err == nil || command != (identity.Command{}) || channel != (kernel.AdminMFARecoveryIssueChannel{}) {
				t.Fatal("substituted binding produced a command")
			}
		})
	}
	for _, commandID := range []identity.CommandID{"", approval.ID(), intent.Spec().ResetCommandID} {
		if _, err := adminMFARecoveryIssueBinding(commandID, intent, approval, "recovery", 17); err == nil {
			t.Fatal("reset/capture/missing command identity accepted for issuance")
		}
	}
	for _, epochs := range []kernel.UserAuthorityAdmission{{}, {UserAuthorityVersion: 7, IdentifierAuthorityVersion: 11}, {UserAuthorityVersion: 7, CredentialAuthorityVersion: 13}, {IdentifierAuthorityVersion: 11, CredentialAuthorityVersion: 13}} {
		if _, _, err := adminMFARecoveryIssueCommand(binding, intent, approval, epochs); err == nil {
			t.Fatal("missing current target epoch produced a command")
		}
	}
}
