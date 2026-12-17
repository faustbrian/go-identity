package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func issueChannelSelectionFixture(t *testing.T) AdminMFARecoveryIssueChannel {
	t.Helper()
	// Exact canonical issue-intent fixture from the typed MFA donor, not a
	// second runtime digest implementation or evidence of approved intent.
	wire := `{"Version":1,"Operation":"identity.admin.mfa-recovery-issue","Tenant":"tenant","TargetUser":"target","Administrator":"recovery-administrator","Approver":"recovery-approver","ResetCommand":"AAAAAAAAAAAAAAAAAAAAAQ","ResetFactorAuthorityVersion":8,"ResetCascade":"AAAAAAAAAAAAAAAAAAAABA","ResetCascadeGeneration":1,"IdentifierKind":"email","Identifier":"verified-channel","IdentifierVersion":3,"VerificationVersion":5,"Reason":"verified separate recovery request"}`
	digest := sha256.Sum256([]byte(wire))
	expected := VerifiedIdentifierAdmission{IdentifierID: "verified-channel", Kind: identity.IdentifierEmail, IdentifierVersion: 3, VerificationVersion: 5,
		User: UserAuthorityAdmission{UserAuthorityVersion: 7, IdentifierAuthorityVersion: 11, CredentialAuthorityVersion: 13}}
	selected, err := NewAdminMFARecoveryIssueChannel("tenant", "target", digest, expected)
	if err != nil {
		t.Fatal(err)
	}
	return selected
}

func issueChannelCommandFixture(t *testing.T) (AdminMFARecoveryIssueChannel, identity.Command, identity.CommandBinding, FeatureRegistration) {
	t.Helper()
	selected := issueChannelSelectionFixture(t)
	op := adminMFARecoveryIssueOperation()
	binding := identity.CommandBinding{TenantID: "tenant", UserID: "target", ActorID: "recovery-administrator", ActorKind: authorization.SubjectUser,
		CommandID: "AAAAAAAAAAAAAAAAAAAAAg", RecordID: "target", OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1,
		PolicyID: "issue-policy", PolicyVersion: 17, CorrelationID: "issue-channel"}
	field, err := AdminMFARecoveryIssueChannelField(selected)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: []identity.FeatureField{field}})
	if err != nil {
		t.Fatal(err)
	}
	registration := FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: op}
	return selected, command, binding, registration
}

func TestAdminMFARecoveryIssueChannelFreezesCompleteSelectionAndIssueDigest(t *testing.T) {
	original := issueChannelSelectionFixture(t)
	want, err := AdminMFARecoveryIssueChannelField(original)
	if err != nil || len(want.Value.Bytes) != 32 || want.Value.Kind != identity.FeatureBytes || want.Value.Text != "" {
		t.Fatal("selection was not digest-only", err)
	}
	for name, mutate := range map[string]func(*AdminMFARecoveryIssueChannel){
		"tenant":               func(s *AdminMFARecoveryIssueChannel) { s.tenant = "other" },
		"target":               func(s *AdminMFARecoveryIssueChannel) { s.user = "other" },
		"full intent":          func(s *AdminMFARecoveryIssueChannel) { s.intentDigest[0] ^= 1 },
		"kind":                 func(s *AdminMFARecoveryIssueChannel) { s.identifier.Kind = identity.IdentifierPhone },
		"identifier":           func(s *AdminMFARecoveryIssueChannel) { s.identifier.IdentifierID = "other" },
		"identifier version":   func(s *AdminMFARecoveryIssueChannel) { s.identifier.IdentifierVersion++ },
		"verification version": func(s *AdminMFARecoveryIssueChannel) { s.identifier.VerificationVersion++ },
		"user authority":       func(s *AdminMFARecoveryIssueChannel) { s.identifier.User.UserAuthorityVersion++ },
		"identifier authority": func(s *AdminMFARecoveryIssueChannel) { s.identifier.User.IdentifierAuthorityVersion++ },
		"credential authority": func(s *AdminMFARecoveryIssueChannel) { s.identifier.User.CredentialAuthorityVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := original
			mutate(&changed)
			field, err := AdminMFARecoveryIssueChannelField(changed)
			if err != nil || bytes.Equal(field.Value.Bytes, want.Value.Bytes) {
				t.Fatal("changed selection retained original digest", err)
			}
		})
	}
	expected := original.identifier
	frozen, err := NewAdminMFARecoveryIssueChannel(original.tenant, original.user, original.intentDigest, expected)
	if err != nil {
		t.Fatal(err)
	}
	expected.IdentifierVersion++
	again, _ := AdminMFARecoveryIssueChannelField(frozen)
	if !bytes.Equal(again.Value.Bytes, want.Value.Bytes) {
		t.Fatal("caller changed frozen selection")
	}
}

func TestAdminMFARecoveryIssueChannelRejectsMissingOrUnsupportedSelection(t *testing.T) {
	original := issueChannelSelectionFixture(t)
	for name, mutate := range map[string]func(*AdminMFARecoveryIssueChannel){
		"tenant":               func(s *AdminMFARecoveryIssueChannel) { s.tenant = "" },
		"target":               func(s *AdminMFARecoveryIssueChannel) { s.user = "" },
		"intent":               func(s *AdminMFARecoveryIssueChannel) { s.intentDigest = [32]byte{} },
		"identifier":           func(s *AdminMFARecoveryIssueChannel) { s.identifier.IdentifierID = "" },
		"kind absent":          func(s *AdminMFARecoveryIssueChannel) { s.identifier.Kind = "" },
		"kind unsupported":     func(s *AdminMFARecoveryIssueChannel) { s.identifier.Kind = identity.IdentifierUsername },
		"identifier version":   func(s *AdminMFARecoveryIssueChannel) { s.identifier.IdentifierVersion = 0 },
		"verification version": func(s *AdminMFARecoveryIssueChannel) { s.identifier.VerificationVersion = 0 },
		"user authority":       func(s *AdminMFARecoveryIssueChannel) { s.identifier.User.UserAuthorityVersion = 0 },
		"identifier authority": func(s *AdminMFARecoveryIssueChannel) { s.identifier.User.IdentifierAuthorityVersion = 0 },
		"credential authority": func(s *AdminMFARecoveryIssueChannel) { s.identifier.User.CredentialAuthorityVersion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := original
			mutate(&changed)
			selection, err := NewAdminMFARecoveryIssueChannel(changed.tenant, changed.user, changed.intentDigest, changed.identifier)
			if err == nil || selection != (AdminMFARecoveryIssueChannel{}) {
				t.Fatal("invalid selection frozen")
			}
		})
	}
	if _, err := AdminMFARecoveryIssueChannelField(AdminMFARecoveryIssueChannel{}); err == nil {
		t.Fatal("zero selection selected a recipient")
	}
}

func TestAdminMFARecoveryIssueChannelRequiresExactIssuanceScope(t *testing.T) {
	selected, command, binding, registration := issueChannelCommandFixture(t)
	if !adminMFARecoveryIssueChannelCommandMatches(command, binding, registration, selected) {
		t.Fatal("original issuance selection denied")
	}
	for _, operation := range []string{"identity.admin.mfa-reset", "identity.mfa.admin-reset-approval", "identity.password.reset-complete"} {
		changed := binding
		changed.OperationID = operation
		if adminMFARecoveryIssueChannelCommandMatches(command, changed, registration, selected) {
			t.Fatal("other operation inherited issue channel authority")
		}
	}
	changedReg := registration
	changedReg.Contributor.Owner = "identity/session/postgres"
	if adminMFARecoveryIssueChannelCommandMatches(command, binding, changedReg, selected) {
		t.Fatal("foreign contributor admitted")
	}
	changedTarget := selected
	changedTarget.user = "other"
	if adminMFARecoveryIssueChannelCommandMatches(command, binding, registration, changedTarget) {
		t.Fatal("foreign target admitted")
	}
	spec, _ := command.Feature()
	spec.Fields[0].Value.Bytes[0] ^= 1
	changed, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	if adminMFARecoveryIssueChannelCommandMatches(changed, binding, registration, selected) {
		t.Fatal("altered field admitted")
	}
	phone := selected
	phone.identifier.Kind = identity.IdentifierPhone
	if _, err := AdminMFARecoveryIssueChannelField(phone); err != nil {
		t.Fatal("explicit phone structure denied", err)
	}
}

func TestAdminMFARecoveryIssueChannelDeniesZeroWorkAndRedactsSelection(t *testing.T) {
	selected, command, _, _ := issueChannelCommandFixture(t)
	if err := RequireAdminMFARecoveryIssueChannel(context.Background(), Work{}, nil, command, selected); err == nil {
		t.Fatal("zero Work admitted channel")
	}
	if fmt.Sprintf("%+v", selected) != "postgres.AdminMFARecoveryIssueChannel(redacted)" {
		t.Fatal("selection diagnostics leaked")
	}
	if _, err := json.Marshal(selected); err == nil {
		t.Fatal("selection exported through JSON")
	}
}
