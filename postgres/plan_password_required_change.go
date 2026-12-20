package postgres

import identity "github.com/faustbrian/go-identity"

func requiredPasswordChangeBinding(b identity.CommandBinding) bool {
	return b.ValidateFor(identity.RequiredPasswordChangeOperation()) == nil
}

func validRequiredPasswordChangeBase(p CommandPlan) bool {
	op := identity.RequiredPasswordChangeOperation()
	return p.Feature != nil && p.Feature.Operation == op && p.Feature.Contributor == (ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}) && p.SubjectType == "credential" && p.CommandCounters != nil && p.Lifecycle != nil && p.Lifecycle.EventType == "password.changed.v1" && p.Lifecycle.BeforeVersion > 0 && p.Lifecycle.BeforeVersion < ^uint64(0) && p.Lifecycle.AfterVersion == p.Lifecycle.BeforeVersion+1
}

func validRequiredPasswordChangePlan(b identity.CommandBinding, p CommandPlan) bool {
	return requiredPasswordChangeBinding(b) && validRequiredPasswordChangeBase(p) && validProtectedSingleProofPlan(b, p)
}
