package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestOrganizationDeletionFailureCodesBelongOnlyToOrganizationDeletion(t *testing.T) {
	deletion := organizationDeletionOperation()
	for _, code := range []FeatureFailureCode{FeatureFailureOrganizationDeletionHeld, FeatureFailureOrganizationDeletionHoldUninitialized} {
		if !code.valid() || !userFailureCode(code) || !featureFailureCodeAllowed(deletion, code) || userFailureSubject(deletion) != "organization" {
			t.Fatal("organization deletion code not admitted for its own operation", code)
		}
		for _, op := range []identity.FeatureOperation{adminUserDeleteOperation(), adminUserRoleSetOperation(), identity.OTPPasswordResetRequestOperation(),
			{Owner: "organization", OperationID: "identity.organization.archive", SchemaID: "organization-lifecycle", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
			{Owner: "organization", OperationID: "identity.organization.delete", SchemaID: "organization-deletion", SchemaVersion: 2, RecordRequirement: identity.FeatureRecordRequired}} {
			if featureFailureCodeAllowed(op, code) {
				t.Fatal("organization deletion code admitted for another operation", code, op)
			}
		}
	}
	for _, code := range []FeatureFailureCode{FeatureFailureConflict, FeatureFailureAdminDeleteSoleOwner, FeatureFailurePlatformCatalogMoved, FeatureFailureOTPSendLimited} {
		if featureFailureCodeAllowed(deletion, code) {
			t.Fatal("organization deletion admitted an unrelated code", code)
		}
	}
	if (FeatureFailureOrganizationDeletionHoldUninitialized + 1).valid() {
		t.Fatal("an unassigned code became valid")
	}
}
