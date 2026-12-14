package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestPhoneSignupSendRegistrationSeparatesAnonymousSignupFromEnrollment(t *testing.T) {
	signup := PhoneSignupSendRegistration()
	enrollment := phoneEnrollmentOperation()
	if signup.Operation.OperationID != enrollment.OperationID ||
		signup.Operation.Owner != enrollment.Owner ||
		signup.Operation.SchemaID == enrollment.SchemaID ||
		signup.Contributor != (ContributorDescriptor{Owner: "identity/phone/postgres", ContractID: "identity.phone", Version: 1}) {
		t.Fatal("signup must select a separate schema under the existing phone send owner")
	}

	flow, err := identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	binding := codecBinding()
	binding.OperationID = signup.Operation.OperationID
	binding.SchemaID = signup.Operation.SchemaID
	binding.SchemaVersion = signup.Operation.SchemaVersion
	binding.RecordID = string(binding.CommandID)
	binding.ActorID = "public-phone-signup"
	binding.ActorKind = authorization.SubjectServiceAccount
	binding.AnonymousFlowID = string(flow)
	binding.UserID = ""
	if err := binding.ValidateFor(signup.Operation); err != nil {
		t.Fatal("original anonymous flow must be eligible for the signup schema", err)
	}
	for name, mutate := range map[string]func(*identity.CommandBinding){
		"missing-original-flow": func(b *identity.CommandBinding) { b.AnonymousFlowID = "" },
		"existing-user":         func(b *identity.CommandBinding) { b.UserID = "registered-user" },
		"missing-record":        func(b *identity.CommandBinding) { b.RecordID = "" },
		"enrollment-schema":     func(b *identity.CommandBinding) { b.SchemaID = enrollment.SchemaID },
	} {
		t.Run(name, func(t *testing.T) {
			other := binding
			mutate(&other)
			if err := other.ValidateFor(signup.Operation); err == nil {
				t.Fatal("the signup schema accepted a different subject or record profile")
			}
		})
	}
	binding.SchemaID = enrollment.SchemaID
	if err := binding.ValidateFor(enrollment); err == nil {
		t.Fatal("the signed-in schema accepted the anonymous signup flow")
	}
}

func TestPhoneSignupSendRegistrationReservesExactContributorAndSchema(t *testing.T) {
	signup := PhoneSignupSendRegistration()
	if !featureContributorOwns(signup.Contributor, signup.Operation) {
		t.Fatal("the existing phone owner could not register its signup schema")
	}
	other := signup.Contributor
	other.ContractID = "identity.phone.alternate"
	if featureContributorOwns(other, signup.Operation) {
		t.Fatal("a different contributor contract registered phone signup")
	}
	operation := signup.Operation
	operation.SubjectRequirement = identity.FeatureSubjectUser
	if featureContributorOwns(signup.Contributor, operation) {
		t.Fatal("an existing-user declaration registered the anonymous signup schema")
	}
	operation = signup.Operation
	operation.OperationID = "identity.phone.verify"
	if featureContributorOwns(signup.Contributor, operation) {
		t.Fatal("an unrelated operation registered the signup schema")
	}
}
