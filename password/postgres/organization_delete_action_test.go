package passwordpostgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Original signed custody is synthetic here; the native witness separately
// proves genuine committed reauthentication and atomic one-use consumption.
func TestOrganizationDeleteActionRetainsExactOriginalSelfScope(t *testing.T) {
	const action = "identity.organization.delete"
	source, request, fields, binding := phonePrimaryFixture(t, action)
	request.RecordID, binding.RecordID = "original-organization", "original-organization"
	binding.SchemaID = "organization-deletion"
	admission, err := source.Restore(context.Background(), request, fields)
	if err != nil {
		t.Fatal("original organization deletion-action custody rejected", err)
	}
	command, err := admission.Command(binding, nil)
	if err != nil {
		t.Fatal("exact deletion-action command rejected", err)
	}
	retained, ok := command.Feature()
	if !ok || retained.Binding != binding || retained.Operation.SchemaID != "organization-deletion" {
		t.Fatal("deletion action borrowed archive or restore framing")
	}
	if _, err := source.RestoreCommand(context.Background(), command, request.Caller, request.CSRFToken); err != nil {
		t.Fatal("original deletion-action restart lost exact custody", err)
	}
	for _, change := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.RecordID = "other-organization" },
		func(b *identity.CommandBinding) { b.TenantID = "other-tenant" },
		func(b *identity.CommandBinding) { b.UserID = "other-user" },
		func(b *identity.CommandBinding) { b.ActorID = "other-user" },
		func(b *identity.CommandBinding) { b.SchemaID = "organization-lifecycle" },
		func(b *identity.CommandBinding) { b.OperationID = "identity.organization.archive" },
	} {
		foreign := binding
		change(&foreign)
		if _, err := admission.Command(foreign, nil); err == nil {
			t.Fatal("deletion action accepted substituted organization, tenant, subject or lifecycle")
		}
	}
	for _, other := range []string{"identity.organization.archive", "identity.organization.restore"} {
		otherSource, _, _, _ := phonePrimaryFixture(t, other)
		if _, err := otherSource.RestoreCommand(context.Background(), command, request.Caller, request.CSRFToken); err == nil {
			t.Fatal("archive or restore source accepted deletion-action custody")
		}
	}
}
