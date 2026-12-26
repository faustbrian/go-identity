package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeSettleIsAnOwnedRecordOperation(t *testing.T) {
	reg := UserAnonymizeSettleRegistration()
	if recordFeatureEvent(reg) != "identity.anonymized.v1" || recordFeatureSubject(reg) != "user" || !featureContributorOwns(reg.Contributor, reg.Operation) {
		t.Fatal("user anonymization settlement is not an owned record operation")
	}
	for name, change := range map[string]func(*FeatureRegistration){
		"other contract": func(r *FeatureRegistration) { r.Contributor.ContractID = "identity.user.anonymize" },
		"other owner":    func(r *FeatureRegistration) { r.Contributor.Owner = "identity/session/postgres" },
		"user subject":   func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectUser },
		"anonymous flow": func(r *FeatureRegistration) { r.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow },
		"other operation": func(r *FeatureRegistration) {
			r.Operation.OperationID, r.Operation.SubjectRequirement = "identity.user.anonymize-reopen", identity.FeatureSubjectUser
		},
		"other schema":     func(r *FeatureRegistration) { r.Operation.SchemaID = "identity-user-anonymize" },
		"omitted record":   func(r *FeatureRegistration) { r.Operation.RecordRequirement = identity.FeatureRecordOmitted },
		"snapshot version": func(r *FeatureRegistration) { r.Operation.VersionPolicy = identity.FeatureVersionSnapshotImport },
	} {
		changed := reg
		change(&changed)
		if recordFeatureEvent(changed) != "" || featureContributorOwns(changed.Contributor, changed.Operation) {
			t.Fatal(name, "acquired the user anonymization settlement")
		}
	}
}

func TestUserAnonymizeSettleQueryRequiresServiceActorOnTheUserRecord(t *testing.T) {
	q := identity.RecoveryQuery{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", RecordID: "user-a", ActorID: "reconciler",
		ActorKind: authorization.SubjectServiceAccount, OperationID: UserAnonymizeSettleRegistration().Operation.OperationID}
	if !validQuerySubject(q) {
		t.Fatal("exact user anonymization settlement query rejected")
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
			t.Fatal(name, "accepted for user anonymization settlement")
		}
	}
}

func TestUserAnonymizeSettleRegistrationPassesRootValidation(t *testing.T) {
	// A stale root pin would refuse the record operation at composition.
	if err := UserAnonymizeSettleRegistration().Operation.Validate(); err != nil {
		t.Fatal("the pinned root refuses the user anonymization settlement", err)
	}
}
