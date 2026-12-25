package mfapostgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestSecurityKeySessionFenceAdmitsRevokeAndRotation(t *testing.T) {
	store := kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}
	none := kernel.LifecyclePlan{}
	revoke := kernel.FeatureRegistration{Contributor: store, Operation: identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.revoke-one"}}
	if !nativeSecurityKeySessionFactorConsumer(identity.CommandBinding{OperationID: "identity.session.revoke-one"}, revoke, none) {
		t.Fatal("native revoke-one refused")
	}
	operation := identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.refresh", SchemaID: "session-refresh", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	refresh := kernel.FeatureRegistration{Contributor: store, Operation: operation}
	binding := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", ActorKind: authorization.SubjectUser,
		OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: 1, RecordID: "session-a", PolicyID: "policy", PolicyVersion: 1, CorrelationID: "c"}
	rotated := kernel.LifecyclePlan{EventType: "session.rotated.v1", BeforeVersion: 4, AfterVersion: 5}
	if !nativeSecurityKeySessionFactorConsumer(binding, refresh, rotated) {
		t.Fatal("native rotation of the self-owned session refused")
	}
	for name, lifecycle := range map[string]kernel.LifecyclePlan{
		"skipped version": {EventType: "session.rotated.v1", BeforeVersion: 4, AfterVersion: 6},
		"other event":     {EventType: "session.revoked.v1", BeforeVersion: 4, AfterVersion: 5},
		"no version":      {EventType: "session.rotated.v1"},
	} {
		if nativeSecurityKeySessionFactorConsumer(binding, refresh, lifecycle) {
			t.Fatal("rotation admitted with", name)
		}
	}
	other := binding
	other.ActorID = "user-b"
	if nativeSecurityKeySessionFactorConsumer(other, refresh, rotated) {
		t.Fatal("rotation by another actor admitted")
	}
	foreign := revoke
	foreign.Contributor.Owner = "identity/mfa/postgres"
	if nativeSecurityKeySessionFactorConsumer(identity.CommandBinding{OperationID: "identity.session.revoke-one"}, foreign, none) {
		t.Fatal("a foreign contributor admitted")
	}
	action := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.disable"}}
	if nativeSecurityKeySessionFactorConsumer(identity.CommandBinding{OperationID: "identity.mfa.disable", SchemaID: "mfa-disable", SchemaVersion: 1}, action, none) {
		t.Fatal("an MFA management action admitted")
	}
}
