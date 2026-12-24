package mfapostgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestSecurityKeySessionFenceAdmitsRevokeOneOnly(t *testing.T) {
	store := kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}
	revoke := kernel.FeatureRegistration{Contributor: store, Operation: identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.revoke-one"}}
	if !nativeSecurityKeySessionFactorConsumer(identity.CommandBinding{OperationID: "identity.session.revoke-one"}, revoke) {
		t.Fatal("native revoke-one refused")
	}
	refresh := revoke
	refresh.Operation.OperationID = "identity.session.refresh"
	if nativeSecurityKeySessionFactorConsumer(identity.CommandBinding{OperationID: "identity.session.refresh"}, refresh) {
		t.Fatal("session rotation admitted")
	}
	foreign := revoke
	foreign.Contributor.Owner = "identity/mfa/postgres"
	if nativeSecurityKeySessionFactorConsumer(identity.CommandBinding{OperationID: "identity.session.revoke-one"}, foreign) {
		t.Fatal("a foreign contributor admitted")
	}
	action := kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}, Operation: identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.disable"}}
	if nativeSecurityKeySessionFactorConsumer(identity.CommandBinding{OperationID: "identity.mfa.disable", SchemaID: "mfa-disable", SchemaVersion: 1}, action) {
		t.Fatal("an MFA management action admitted")
	}
}
