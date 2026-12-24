//go:build integration

package passwordpostgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// This authenticates the real password proof owner and one-use Work marker,
// not the organization owner's deletion plan, mutation or cascade policy.
func TestNativeOrganizationDeletionActionPrimary(t *testing.T) {
	base := nativeSelfActionProofHistory()
	selected := OrganizationDeletionReauthenticationMigrationSource{Base: base, AddVersion: 121, ValidateVersion: 122, CutoverVersion: 123}
	testNativeSelfActionPrimary(t, []string{"identity.organization.archive", "identity.organization.restore", organizationDeleteAction}, base, selected)
}

func assertNativeOrganizationDeletionActionScope(t *testing.T, ctx context.Context, source *ActionPrimarySource, request ActionPrimaryRequest, admission ActionPrimaryAdmission, binding identity.CommandBinding) {
	t.Helper()
	for _, change := range []func(*ActionPrimaryRequest){
		func(r *ActionPrimaryRequest) { r.TenantID = "foreign-tenant" },
		func(r *ActionPrimaryRequest) { r.Caller.Request.Subject.ID = "foreign-user" },
		func(r *ActionPrimaryRequest) { r.TargetSubjectID = "foreign-user" },
	} {
		foreign := request
		foreign.Caller = request.Caller.Clone()
		change(&foreign)
		if _, err := source.Prepare(ctx, foreign); err == nil {
			t.Fatal("genuine deletion proof accepted foreign tenant or subject")
		}
	}
	for _, change := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.RecordID = "foreign-organization" },
		func(b *identity.CommandBinding) { b.TenantID = "foreign-tenant" },
		func(b *identity.CommandBinding) { b.UserID = "foreign-user" },
		func(b *identity.CommandBinding) {
			b.OperationID = "identity.organization.archive"
			b.SchemaID = "organization-lifecycle"
		},
	} {
		foreign := binding
		change(&foreign)
		if _, err := admission.Command(foreign, nil); err == nil {
			t.Fatal("genuine original deletion admission changed its consuming target")
		}
	}
}

// The delete purpose extends a predecessor that replaced the lifecycle step
// and stays admitted after a later stacked suffix; a real delete-action proof
// is consumed once in each composed history.
func TestNativeOrganizationDeletionActionPrimaryOverReplacedAndStackedHistories(t *testing.T) {
	phone := PhoneReauthenticationMigrationSource{Base: ActionReauthenticationMigrationSource{Base: EmailReauthenticationMigrationSource{}, Version: 70}, Version: 71}
	for name, selected := range map[string]migrations.Source{
		"anonymous upgrade": OrganizationDeletionReauthenticationMigrationSource{Base: AnonymousUpgradeReauthenticationMigrationSource{Base: phone, Version: 120}, AddVersion: 130, ValidateVersion: 131, CutoverVersion: 132},
		"passkey":           OrganizationDeletionReauthenticationMigrationSource{Base: PasskeyReauthenticationMigrationSource{Base: phone, Version: 120}, AddVersion: 130, ValidateVersion: 131, CutoverVersion: 132},
		"then anonymize":    UserAnonymizeConsumptionMigrationSource{Base: OrganizationDeletionReauthenticationMigrationSource{Base: nativeSelfActionProofHistory(), AddVersion: 130, ValidateVersion: 131, CutoverVersion: 132}, AddVersion: 140, ValidateVersion: 141, CutoverVersion: 142},
	} {
		t.Run(name, func(t *testing.T) {
			testNativeSelfActionPrimary(t, []string{"identity.organization.archive", "identity.organization.restore", organizationDeleteAction}, selected)
		})
	}
}
