package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestOrganizationDeletionCloseIsAnOwnedRecordOperation(t *testing.T) {
	reg := OrganizationDeletionCloseRegistration()
	if recordFeatureEvent(reg) != "organization.deletion-closed.v1" || recordFeatureSubject(reg) != "organization" || !featureContributorOwns(reg.Contributor, reg.Operation) {
		t.Fatal("organization deletion closure is not an owned record operation")
	}
	for name, change := range map[string]func(*FeatureRegistration){
		"other contract": func(r *FeatureRegistration) { r.Contributor.ContractID = "organization.invitation" },
		"other owner":    func(r *FeatureRegistration) { r.Contributor.Owner = "identity/postgres" },
		"user subject":   func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectUser },
		"anonymous flow": func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow },
		"other operation": func(r *FeatureRegistration) {
			r.Operation.OperationID, r.Operation.SubjectRequirement = "organization.deletion.reopen", identity.FeatureSubjectUser
		},
		"other schema":     func(r *FeatureRegistration) { r.Operation.SchemaID = "organization-deletion" },
		"omitted record":   func(r *FeatureRegistration) { r.Operation.RecordRequirement = identity.FeatureRecordOmitted },
		"snapshot version": func(r *FeatureRegistration) { r.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport },
	} {
		changed := reg
		change(&changed)
		if recordFeatureEvent(changed) != "" || featureContributorOwns(changed.Contributor, changed.Operation) {
			t.Fatal(name, "acquired the organization deletion closure")
		}
	}
}

func TestOrganizationDeletionCloseQueryRequiresServiceActorOnTheOrganization(t *testing.T) {
	q := identity.RecoveryQuery{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", RecordID: "org-a", ActorID: "reconciler",
		ActorKind: authorization.SubjectServiceAccount, OperationID: OrganizationDeletionCloseRegistration().Operation.OperationID}
	if !validQuerySubject(q) {
		t.Fatal("exact organization deletion closure query rejected")
	}
	for name, change := range map[string]func(*identity.RecoveryQuery){
		"user actor":     func(q *identity.RecoveryQuery) { q.ActorKind = authorization.SubjectUser },
		"user target":    func(q *identity.RecoveryQuery) { q.UserID = "user-a" },
		"anonymous flow": func(q *identity.RecoveryQuery) { q.AnonymousFlowID = "AgICAgICAgICAgICAgICAg" },
		"missing record": func(q *identity.RecoveryQuery) { q.RecordID = "" },
		"link mode":      func(q *identity.RecoveryQuery) { q.LinkMode = 1 },
	} {
		changed := q
		change(&changed)
		if validQuerySubject(changed) {
			t.Fatal(name, "accepted for organization deletion closure")
		}
	}
}

func TestOrganizationDeletionCloseRegistrationPassesRootValidation(t *testing.T) {
	// A stale root pin would refuse the record operation at composition.
	if err := OrganizationDeletionCloseRegistration().Operation.Validate(); err != nil {
		t.Fatal("the pinned root refuses the organization deletion closure", err)
	}
}
