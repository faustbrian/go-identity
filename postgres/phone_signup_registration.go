package postgres

import identity "github.com/faustbrian/go-identity"

// PhoneSignupSendRegistration selects public phone signup under the existing
// phone-verification send owner. The record is the pending challenge and its
// subject is the original anonymous flow, not a user or pending identifier.
// The descriptor neither issues a challenge nor admits a phone for signup.
func PhoneSignupSendRegistration() FeatureRegistration {
	operation := phoneEnrollmentOperation()
	operation.SchemaID = "identity.phone.send-verification.signup.native-v1"
	operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
	return FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "identity/phone/postgres", ContractID: "identity.phone", Version: 1},
		Operation:   operation,
	}
}
