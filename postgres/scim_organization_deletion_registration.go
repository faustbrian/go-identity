package postgres

import (
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// SCIMConnectionResource is the exact current-authorization resource for one
// SCIM connection a service actor deletes for an organization deletion.
const SCIMConnectionResource = "scim_connection"

// scimOrganizationDeletionOperationID reports whether id is exactly one of
// the SCIM organization deletion operations.
func scimOrganizationDeletionOperationID(id string) bool {
	for _, op := range identity.SCIMConnectionOrganizationDeletionOperations() {
		if op.OperationID == id {
			return true
		}
	}
	return false
}

// scimOrganizationDeletionSubject is the audit subject type of every SCIM
// organization deletion step: the connection being deleted.
const scimOrganizationDeletionSubject = "scim_connection"

// SCIMConnectionOrganizationDeletionDescriptor identifies the SCIM owner's
// service-actor contributor for the connection deletion cascade of a deleted
// organization.
func SCIMConnectionOrganizationDeletionDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion.organization-deletion", Version: 1}
}

// SCIMConnectionOrganizationDeletionRegistrations returns, in cascade order,
// the record-feature registrations of identity's
// SCIMConnectionOrganizationDeletionOperations with the SCIM owner's
// service-actor contributor. Each step records one lifecycle event against
// the connection, named scim.connection.organization_deletion.<step>.v1, and
// one audit whose event type is its operation; admission and settlement
// record the connection's deletion-requested and deleted events. Registration grants no
// authority: the SCIM owner authorizes its service actor and fences the
// pending organization deletion in each step's Work.
func SCIMConnectionOrganizationDeletionRegistrations() []FeatureRegistration {
	ops := identity.SCIMConnectionOrganizationDeletionOperations()
	out := make([]FeatureRegistration, 0, len(ops))
	for _, op := range ops {
		out = append(out, FeatureRegistration{Operation: op, Contributor: SCIMConnectionOrganizationDeletionDescriptor()})
	}
	return out
}

// scimOrganizationDeletionEvent is the lifecycle event of one SCIM
// organization deletion step. Admission and settlement record the
// connection's own deletion-requested and deleted events, exactly as the
// administrator's cascade does; every other step records its own event.
func scimOrganizationDeletionEvent(op identity.FeatureOperation) string {
	step := strings.TrimPrefix(op.OperationID, "identity.scim.connection-delete.organization-deletion.")
	switch step {
	case "admit":
		return scimConnectionDeletionRequestedEvent
	case "settle":
		return scimConnectionDeletedEvent
	}
	return "scim.connection.organization_deletion." + strings.ReplaceAll(step, "-", "_") + ".v1"
}

// scimOrganizationDeletionRecordFeatures are the record-feature table rows of
// the SCIM organization deletion steps.
func scimOrganizationDeletionRecordFeatures() []recordFeature {
	var out []recordFeature
	for _, r := range SCIMConnectionOrganizationDeletionRegistrations() {
		out = append(out, recordFeature{registration: r, event: scimOrganizationDeletionEvent(r.Operation), subject: scimOrganizationDeletionSubject})
	}
	return out
}

// scimOrganizationDeletionStepOperation returns the SCIM organization deletion
// operation of step, or the zero operation for an unknown step.
func scimOrganizationDeletionStepOperation(step string) identity.FeatureOperation {
	for _, op := range identity.SCIMConnectionOrganizationDeletionOperations() {
		if op.OperationID == "identity.scim.connection-delete.organization-deletion."+step {
			return op
		}
	}
	return identity.FeatureOperation{}
}

// scimDeletionStep is one connection deletion step a kernel guard admits:
// the human step and the organization deletion service-actor step it stands
// beside.
type scimDeletionStep struct {
	human      FeatureRegistration
	lifecycle  LifecyclePlan
	subject    string
	serviceKey string
}

// admits reports whether the executing feature is exactly the human step run
// by its user, or exactly its organization deletion variant: the step's
// record operation under the SCIM service-actor contributor, the step's
// event recorded against the connection at its unchanged positive version,
// the connection as audit subject and record, and a service actor with no
// user.
func (s scimDeletionStep) admits(w Work, b identity.CommandBinding, feature FeatureRegistration, transition LifecyclePlan, spec identity.FeatureCommandSpec) bool {
	if spec.Operation == s.human.Operation {
		return feature == s.human && transition == s.lifecycle && w.state.subjectType == s.subject &&
			b.ActorKind == authorization.SubjectUser && b.UserID != "" && b.ActorID == identity.ActorID(b.UserID)
	}
	op := scimOrganizationDeletionStepOperation(s.serviceKey)
	return op != (identity.FeatureOperation{}) && spec.Operation == op &&
		feature == (FeatureRegistration{Contributor: SCIMConnectionOrganizationDeletionDescriptor(), Operation: op}) &&
		transition.EventType == scimOrganizationDeletionEvent(op) && transition.BeforeVersion > 0 && transition.AfterVersion == transition.BeforeVersion &&
		w.state.subjectType == scimOrganizationDeletionSubject && queryScopeText(b.RecordID) &&
		b.ActorKind == authorization.SubjectServiceAccount && b.UserID == "" && b.AnonymousFlowID == "" && b.ActorID != ""
}

// scimDeletionAbortedChildStep is the aborted bulk child settlement step,
// shared by its settlement and its pending group recovery.
func scimDeletionAbortedChildStep() scimDeletionStep {
	return scimDeletionStep{human: FeatureRegistration{Contributor: SCIMDeletionAbortedBulkChildDescriptor(), Operation: SCIMDeletionAbortedBulkChildOperation()},
		lifecycle: LifecyclePlan{EventType: scimDeletionUnstartedBulkChildEvent, AfterVersion: 1}, subject: scimDeletionAbortedBulkChildSubject, serviceKey: "bulk-child-settle-aborted"}
}

// scimDeletionTerminalLifecycle reports whether the executing feature is the
// human admission or settlement run by its user, or its organization deletion
// variant run by a service actor with no user, recording event against the
// connection with a positive sequential version.
func scimDeletionTerminalLifecycle(w Work, human FeatureRegistration, event, serviceStep string) bool {
	feature, lifecycle := w.state.feature, w.state.lifecycle
	if feature == nil || lifecycle == nil || w.state.subjectType != "scim_connection" {
		return false
	}
	binding, plan, op := w.state.binding, lifecycle.plan, feature.Operation
	switch *feature {
	case human:
		if binding.ValidateFor(op) != nil || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(binding.UserID) {
			return false
		}
	case FeatureRegistration{Contributor: SCIMConnectionOrganizationDeletionDescriptor(), Operation: scimOrganizationDeletionStepOperation(serviceStep)}:
		if binding.ValidateFor(op) != nil || binding.ActorKind != authorization.SubjectServiceAccount || binding.UserID != "" {
			return false
		}
	default:
		return false
	}
	if _, err := identity.ParseSubjectID(binding.RecordID); err != nil {
		return false
	}
	return plan.EventType == event && plan.BeforeVersion > 0 && op.ValidateRecordVersions(plan.BeforeVersion, plan.AfterVersion) == nil
}
