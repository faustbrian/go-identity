//go:build integration

package passwordpostgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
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
