package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func resetRecoveryIdentifierFixture() VerifiedIdentifierAdmission {
	return VerifiedIdentifierAdmission{IdentifierID: "verified-channel", Kind: identity.IdentifierEmail, IdentifierVersion: 3, VerificationVersion: 4, User: UserAuthorityAdmission{UserAuthorityVersion: 5, IdentifierAuthorityVersion: 6, CredentialAuthorityVersion: 7}}
}

func TestAdminMFAResetRecoveryChannelRequiresExplicitSupportedOriginal(t *testing.T) {
	for _, kind := range []identity.IdentifierKind{identity.IdentifierEmail, identity.IdentifierPhone} {
		expected := resetRecoveryIdentifierFixture()
		expected.Kind = kind
		selection, err := NewAdminMFAResetRecoveryChannel("tenant", "target", expected)
		if err != nil {
			t.Fatal(err)
		}
		field, err := AdminMFAResetRecoveryChannelField(selection)
		if err != nil || field.Value.Kind != identity.FeatureBytes || len(field.Value.Bytes) != 32 || field.Value.Text != "" {
			t.Fatal("explicit verified selection did not bind digest-only native field", err)
		}
	}
	for name, mutate := range map[string]func(*VerifiedIdentifierAdmission){
		"identifier":           func(e *VerifiedIdentifierAdmission) { e.IdentifierID = "" },
		"absent channel":       func(e *VerifiedIdentifierAdmission) { e.Kind = "" },
		"unsupported channel":  func(e *VerifiedIdentifierAdmission) { e.Kind = identity.IdentifierKind("username") },
		"identifier version":   func(e *VerifiedIdentifierAdmission) { e.IdentifierVersion = 0 },
		"verification version": func(e *VerifiedIdentifierAdmission) { e.VerificationVersion = 0 },
		"user epoch":           func(e *VerifiedIdentifierAdmission) { e.User.UserAuthorityVersion = 0 },
		"identifier epoch":     func(e *VerifiedIdentifierAdmission) { e.User.IdentifierAuthorityVersion = 0 },
		"credential epoch":     func(e *VerifiedIdentifierAdmission) { e.User.CredentialAuthorityVersion = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			expected := resetRecoveryIdentifierFixture()
			mutate(&expected)
			selection, err := NewAdminMFAResetRecoveryChannel("tenant", "target", expected)
			if err == nil || selection != (AdminMFAResetRecoveryChannel{}) {
				t.Fatal("invalid original retained a channel selection")
			}
		})
	}
	if _, err := AdminMFAResetRecoveryChannelField(AdminMFAResetRecoveryChannel{}); err == nil {
		t.Fatal("zero selection inferred a recovery channel")
	}
}

func TestAdminMFAResetRecoveryChannelDigestBindsEveryOriginalField(t *testing.T) {
	base := resetRecoveryIdentifierFixture()
	selected, err := NewAdminMFAResetRecoveryChannel("tenant", "target", base)
	if err != nil {
		t.Fatal(err)
	}
	want, err := AdminMFAResetRecoveryChannelField(selected)
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*VerifiedIdentifierAdmission){
		"identifier":           func(e *VerifiedIdentifierAdmission) { e.IdentifierID = "another-original" },
		"channel":              func(e *VerifiedIdentifierAdmission) { e.Kind = identity.IdentifierPhone },
		"identifier version":   func(e *VerifiedIdentifierAdmission) { e.IdentifierVersion++ },
		"verification version": func(e *VerifiedIdentifierAdmission) { e.VerificationVersion++ },
		"user epoch":           func(e *VerifiedIdentifierAdmission) { e.User.UserAuthorityVersion++ },
		"identifier epoch":     func(e *VerifiedIdentifierAdmission) { e.User.IdentifierAuthorityVersion++ },
		"credential epoch":     func(e *VerifiedIdentifierAdmission) { e.User.CredentialAuthorityVersion++ },
	} {
		t.Run(name, func(t *testing.T) {
			expected := base
			mutate(&expected)
			changed, err := NewAdminMFAResetRecoveryChannel("tenant", "target", expected)
			if err != nil {
				t.Fatal(err)
			}
			got, err := AdminMFAResetRecoveryChannelField(changed)
			if err != nil || bytes.Equal(got.Value.Bytes, want.Value.Bytes) {
				t.Fatal("changed original selection retained the old digest", err)
			}
		})
	}
	for _, scope := range [][2]string{{"other", "target"}, {"tenant", "other"}} {
		changed, err := NewAdminMFAResetRecoveryChannel(identity.TenantID(scope[0]), identity.UserID(scope[1]), base)
		if err != nil {
			t.Fatal(err)
		}
		got, err := AdminMFAResetRecoveryChannelField(changed)
		if err != nil || bytes.Equal(got.Value.Bytes, want.Value.Bytes) {
			t.Fatal("tenant/target were not bound")
		}
	}
	base.IdentifierVersion = 99
	again, _ := AdminMFAResetRecoveryChannelField(selected)
	if !bytes.Equal(again.Value.Bytes, want.Value.Bytes) {
		t.Fatal("caller mutation changed frozen original")
	}
}

func resetRecoveryChannelCommandFixture(t *testing.T) (AdminMFAResetRecoveryChannel, identity.Command, identity.CommandBinding, FeatureRegistration, LifecyclePlan) {
	t.Helper()
	selected, err := NewAdminMFAResetRecoveryChannel("tenant", "target", resetRecoveryIdentifierFixture())
	if err != nil {
		t.Fatal(err)
	}
	field, err := AdminMFAResetRecoveryChannelField(selected)
	if err != nil {
		t.Fatal(err)
	}
	op := adminMFAResetRecoveryChannelOperation()
	binding := identity.CommandBinding{CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant", UserID: "target", ActorID: "administrator", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "recovery", PolicyVersion: 1, CorrelationID: "reset-channel", RecordID: "target"}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: []identity.FeatureField{field}})
	if err != nil {
		t.Fatal(err)
	}
	return selected, command, binding, FeatureRegistration{Contributor: ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: op}, LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: 7, AfterVersion: 8}
}

func TestAdminMFAResetRecoveryChannelRequiresExactResetScopeAndCanonicalField(t *testing.T) {
	selected, command, binding, registration, life := resetRecoveryChannelCommandFixture(t)
	if !adminMFAResetRecoveryChannelCommandMatches(command, binding, registration, life, selected) {
		t.Fatal("exact native reset selection rejected structurally")
	}
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"tenant":            func(b *identity.CommandBinding) { b.TenantID = "other" },
		"target":            func(b *identity.CommandBinding) { b.UserID = "other" },
		"record":            func(b *identity.CommandBinding) { b.RecordID = "other" },
		"non-human":         func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectAPIKey },
		"password reset":    func(b *identity.CommandBinding) { b.OperationID = "identity.password.reset-complete" },
		"approval":          func(b *identity.CommandBinding) { b.OperationID = "identity.mfa.admin-reset-approval" },
		"recovery issuance": func(b *identity.CommandBinding) { b.OperationID = "identity.admin.mfa-recovery-issue" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := binding
			mutate(&changed)
			if adminMFAResetRecoveryChannelCommandMatches(command, changed, registration, life, selected) {
				t.Fatal("foreign operation/subject selected recovery channel")
			}
		})
	}
	for _, before := range []uint64{0, math.MaxUint64} {
		changed := life
		changed.BeforeVersion = before
		if adminMFAResetRecoveryChannelCommandMatches(command, binding, registration, changed, selected) {
			t.Fatal("invalid reset lifecycle accepted")
		}
	}
	field, _ := AdminMFAResetRecoveryChannelField(selected)
	field.Value.Bytes[0] ^= 1
	for _, fields := range [][]identity.FeatureField{nil, {field}} {
		changed, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: registration.Operation, Fields: fields})
		if err == nil && adminMFAResetRecoveryChannelCommandMatches(changed, binding, registration, life, selected) {
			t.Fatal("absent/substituted original channel field accepted")
		}
	}
}

func TestAdminMFAResetRecoveryChannelCannotOperateWithoutOriginalWorkOrExportSelection(t *testing.T) {
	selected, command, _, _, _ := resetRecoveryChannelCommandFixture(t)
	if err := RequireAdminMFAResetRecoveryChannel(context.Background(), Work{}, nil, command, selected); err == nil {
		t.Fatal("missing original Work accepted recovery channel")
	}
	if data, err := json.Marshal(selected); err == nil || len(data) != 0 {
		t.Fatal("selection permitted implicit export")
	}
	if got := fmt.Sprintf("%v", selected); got != "postgres.AdminMFAResetRecoveryChannel(redacted)" {
		t.Fatal("selection did not redact original identifier")
	}
}
