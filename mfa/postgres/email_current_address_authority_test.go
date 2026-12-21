package mfapostgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func currentAddressFactorScope(t *testing.T, op identity.FeatureOperation) (identity.CommandBinding, kernel.FeatureRegistration) {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	b := identity.CommandBinding{CommandID: id, TenantID: "tenant", UserID: "user", ActorKind: authorization.SubjectUser, ActorID: "user", OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, RecordID: "email", PolicyID: "email-policy", PolicyVersion: 1, CorrelationID: "request"}
	f := kernel.FeatureRegistration{Operation: op, Contributor: kernel.ContributorDescriptor{Owner: "identity/email/postgres", ContractID: "identity.email", Version: 1}}
	return b, f
}

func TestCurrentAddressEmailFactorAdmissionSelectsOnlyExactSelfOwner(t *testing.T) {
	for _, op := range []identity.FeatureOperation{kernel.CurrentAddressChangeRequestOperation(), kernel.CurrentAddressChangeConfirmationOperation()} {
		b, f := currentAddressFactorScope(t, op)
		if !managedEmailCurrentAddressFactorsAllowed(b, f) {
			t.Fatal("selected current-address owner cannot retain known-empty MFA admission")
		}
	}
}

func TestCurrentAddressEmailFactorAdmissionDeniesForeignScope(t *testing.T) {
	for _, op := range []identity.FeatureOperation{kernel.CurrentAddressChangeRequestOperation(), kernel.CurrentAddressChangeConfirmationOperation()} {
		for name, mutate := range map[string]func(*identity.CommandBinding, *kernel.FeatureRegistration){
			"foreign actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration) { b.ActorID = "other-user" },
			"service actor": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration) {
				b.ActorKind = authorization.SubjectServiceAccount
			},
			"missing subject": func(b *identity.CommandBinding, _ *kernel.FeatureRegistration) { b.UserID, b.ActorID = "", "" },
			"missing tenant":  func(b *identity.CommandBinding, _ *kernel.FeatureRegistration) { b.TenantID = "" },
			"missing target":  func(b *identity.CommandBinding, _ *kernel.FeatureRegistration) { b.RecordID = "" },
			"foreign contributor": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration) {
				f.Contributor.Owner = "identity/password/postgres"
			},
			"foreign contract":   func(_ *identity.CommandBinding, f *kernel.FeatureRegistration) { f.Contributor.ContractID = "foreign" },
			"future contributor": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration) { f.Contributor.Version++ },
			"foreign owner": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration) {
				f.Operation.Owner = "identity/password"
			},
			"future schema": func(b *identity.CommandBinding, f *kernel.FeatureRegistration) {
				b.SchemaVersion++
				f.Operation.SchemaVersion++
			},
			"other operation": func(b *identity.CommandBinding, f *kernel.FeatureRegistration) {
				b.OperationID = "identity.email.verification-send"
				f.Operation.OperationID = b.OperationID
			},
			"legacy schema": func(b *identity.CommandBinding, f *kernel.FeatureRegistration) {
				b.SchemaID = "identity.email.change-request.native-v1"
				f.Operation.SchemaID = b.SchemaID
			},
			"record policy": func(_ *identity.CommandBinding, f *kernel.FeatureRegistration) {
				f.Operation.RecordRequirement = identity.FeatureRecordOmitted
			},
		} {
			t.Run(op.SchemaID+"/"+name, func(t *testing.T) {
				b, f := currentAddressFactorScope(t, op)
				mutate(&b, &f)
				if managedEmailCurrentAddressFactorsAllowed(b, f) {
					t.Fatal("foreign or unsupported scope borrowed selected factor admission")
				}
			})
		}
	}
	for _, op := range []identity.FeatureOperation{
		{Owner: "identity/email", OperationID: "identity.email.verification-send", SchemaID: "identity.email.verification-send.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
		{Owner: "identity/email", OperationID: "identity.email.change-confirm", SchemaID: "identity.email.change-confirm.managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	} {
		b, f := currentAddressFactorScope(t, op)
		if managedEmailCurrentAddressFactorsAllowed(b, f) {
			t.Fatal("selected extension captured an intentionally separate legacy profile")
		}
	}
}
