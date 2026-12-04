package mfapostgres

import (
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// FeatureScope must first establish the exact live participant. This additional
// audit-only profile owns no session/factor lifecycle; original record identity
// and all live authority checks remain mandatory at each caller.
func auditExportSessionFactorConsumer(binding identity.CommandBinding, feature kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	return feature == kernel.AuditExportRegistration() && binding.ValidateFor(feature.Operation) == nil &&
		binding.ActorKind == authorization.SubjectUser && string(binding.ActorID) == string(binding.UserID) &&
		binding.AnonymousFlowID == "" && identity.InvestigationID(binding.RecordID).Valid() &&
		binding.CorrelationID == string(binding.CommandID) && life == (kernel.LifecyclePlan{})
}
