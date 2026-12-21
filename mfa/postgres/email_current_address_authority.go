package mfapostgres

import (
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// The two selected email phases borrow the same known-empty factor lock as
// ordinary managed email. Schema metadata never grants possession or a bypass
// for enrolled factors; RequireManagedEmailFactors still owns Work validation
// and the exact retained generation read.
func managedEmailCurrentAddressFactorsAllowed(b identity.CommandBinding, f kernel.FeatureRegistration) bool {
	if f.Contributor != (kernel.ContributorDescriptor{Owner: "identity/email/postgres", ContractID: "identity.email", Version: 1}) ||
		b.UserID == "" || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) {
		return false
	}
	if f.Operation != kernel.CurrentAddressChangeRequestOperation() && f.Operation != kernel.CurrentAddressChangeConfirmationOperation() {
		return false
	}
	return b.ValidateFor(f.Operation) == nil
}
