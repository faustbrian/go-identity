package postgres

import (
	"context"
	"encoding/base64"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const scimConnectionDeletionAuditSubject = "scim_connection_deletion_audit"

// SCIMConnectionDeletionAuditAcknowledgementOperation identifies the protected
// SCIM audit consumer, distinct from the original deletion command.
func SCIMConnectionDeletionAuditAcknowledgementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete.audit-ack",
		SchemaID: "scim-connection-delete-audit-ack-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		SubjectRequirement: identity.FeatureSubjectUser, VersionPolicy: identity.FeatureVersionSequential}
}

// SCIMConnectionDeletionAuditAcknowledgementDescriptor identifies the exact
// native SCIM consumer allowed to inspect the original protected binding.
func SCIMConnectionDeletionAuditAcknowledgementDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "scim/postgres", ContractID: "scim.connection-deletion-audit-ack", Version: 1}
}

// SCIMConnectionDeletionOriginalAuditScope is the frozen trigger selected by
// the original admission. The SCIM owner must independently lock and prove
// the exact connection, cascade and audit consumer contract in the same Work.
type SCIMConnectionDeletionOriginalAuditScope struct {
	OriginalCommandID identity.CommandID
	ConnectionID      string
	CascadeID         identity.CascadeID
	Generation        uint64
	AggregateVersion  uint64
	TriggerEventID    string
}

// SCIMConnectionDeletionOriginalAuditEvidence is internal adapter evidence
// for validating audit storage. It is not a signed receipt, acknowledgement,
// admission decision or public response. No command inputs are returned.
type SCIMConnectionDeletionOriginalAuditEvidence struct {
	Binding        identity.CommandBinding
	Operation      identity.FeatureOperation
	Audit          AuditPlan
	Lifecycle      LifecyclePlan
	TriggerEventID string
}

// SCIMConnectionDeletionOriginalAudit reads the committed original protected
// declaration in the exact registered audit acknowledgement's Apply and final
// commit check. The native owner must independently authorize the current
// administrator, fence the pending admission, and prove retained audit storage.
// A failed lookup poisons Work. This method never stages or applies an ack.
func (w Work) SCIMConnectionDeletionOriginalAudit(ctx context.Context, owner FeatureExecutionContributor, command identity.Command,
	scope SCIMConnectionDeletionOriginalAuditScope,
) (SCIMConnectionDeletionOriginalAuditEvidence, error) {
	var zero SCIMConnectionDeletionOriginalAuditEvidence
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	binding, feature, lifecycle, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	op := SCIMConnectionDeletionAuditAcknowledgementOperation()
	step := scimDeletionStep{human: FeatureRegistration{Contributor: SCIMConnectionDeletionAuditAcknowledgementDescriptor(), Operation: op},
		lifecycle: LifecyclePlan{EventType: "scim.connection_deletion_audit.acknowledged.v1", AfterVersion: 1}, subject: scimConnectionDeletionAuditSubject, serviceKey: "audit-ack"}
	if err != nil || !ok || spec.Binding != binding || !step.admits(w, binding, feature, lifecycle, spec) || binding.RecordID != scope.ConnectionID ||
		binding.CorrelationID != string(binding.CommandID) || scope.Generation != 1 || scope.AggregateVersion < 2 ||
		scope.OriginalCommandID == binding.CommandID || len(scope.TriggerEventID) != 64 || !scope.matchesFields(spec.Fields) {
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	if _, err := identity.ParseSubjectID(scope.ConnectionID); err != nil {
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	if _, err := identity.ParseCascadeID(string(scope.CascadeID)); err != nil {
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	if _, err := identity.ParseCommandID(string(scope.OriginalCommandID)); err != nil {
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(scope.OriginalCommandID))
	if err != nil {
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	rows, err := w.Query(ctx, retainedCommandObservationSQL, raw)
	if err != nil {
		return zero, w.fail(ctx, err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return zero, w.fail(ctx, err)
		}
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	var observed commandObservation
	defer func() {
		clear(observed.scope)
		clear(observed.result)
		clear(observed.plan)
		clear(observed.fingerprint)
	}()
	if err := observed.scan(rows.Scan); err != nil {
		return zero, w.fail(ctx, err)
	}
	if rows.Next() || rows.Err() != nil {
		return zero, w.fail(ctx, identity.UnavailableError{})
	}
	value, ok := scope.evidence(observed, binding.TenantID)
	if !ok {
		return zero, w.fail(ctx, identity.ForbiddenError{})
	}
	return value, nil
}

func (s SCIMConnectionDeletionOriginalAuditScope) matchesFields(fields []identity.FeatureField) bool {
	prefix := "scim.connection-deletion."
	expected := [...]identity.FeatureField{
		{Name: prefix + "original-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.OriginalCommandID)}},
		{Name: prefix + "connection", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.ConnectionID}},
		{Name: prefix + "cascade", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.CascadeID)}},
		{Name: prefix + "generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.Generation}},
		{Name: prefix + "aggregate-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.AggregateVersion}},
		{Name: prefix + "trigger-event", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.TriggerEventID}},
	}
	var matched int
	for _, field := range fields {
		for _, item := range expected {
			if field.Name == item.Name {
				if field.Value.Kind != item.Value.Kind || field.Value.Text != item.Value.Text || field.Value.Uint64 != item.Value.Uint64 {
					return false
				}
				matched++ // Names were already proven unique by NewFeatureCommand.
				break
			}
		}
	}
	return matched == len(expected)
}

func (s SCIMConnectionDeletionOriginalAuditScope) evidence(observed commandObservation, tenant identity.TenantID) (SCIMConnectionDeletionOriginalAuditEvidence, bool) {
	var zero SCIMConnectionDeletionOriginalAuditEvidence
	service := scimOrganizationDeletionStepOperation("admit")
	if observed.retired || observed.tenant != string(tenant) || observed.purpose != scimConnectionDeletionPurpose && observed.purpose != service.OperationID ||
		observed.state == nil || *observed.state != "committed" || observed.class == nil || *observed.class != "committed" ||
		observed.resultVersion == nil || *observed.resultVersion != 1 || observed.fingerprintKeyVersion <= 0 ||
		observed.until == nil || !postgresExactTime(*observed.until) || !postgresExactTime(observed.now) {
		return zero, false
	}
	binding, operation, err := decodeObservedScope(observed.scope)
	original := identity.FeatureOperation{Owner: "scim", OperationID: scimConnectionDeletionPurpose,
		SchemaID: scimConnectionDeletionPurpose + ".managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	descriptor := ContributorDescriptor{Owner: "scim/postgres", ContractID: "identity.scim.managed-connection-delete", Version: 1}
	// The original admission is the administrator's managed deletion, or the
	// organization deletion service actor's admission of the connection.
	auditEvent := "identity.scim.delete_connection"
	actor := binding.ActorKind == authorization.SubjectUser && binding.UserID != "" && binding.ActorID == identity.ActorID(binding.UserID)
	if operation != nil && *operation == service {
		original, descriptor, auditEvent = service, SCIMConnectionOrganizationDeletionDescriptor(), service.OperationID
		actor = binding.ActorKind == authorization.SubjectServiceAccount && binding.UserID == "" && binding.ActorID != ""
	}
	if err != nil || operation == nil || *operation != original || binding.ValidateFor(original) != nil ||
		binding.CommandID != s.OriginalCommandID || binding.TenantID != tenant || binding.RecordID != s.ConnectionID ||
		!actor || binding.CorrelationID != string(binding.CommandID) {
		return zero, false
	}
	plan, preparationOnly, err := observedCommandPlan(binding, operation, observed)
	if err != nil || preparationOnly || plan.Feature == nil || *plan.Feature != (FeatureRegistration{Contributor: descriptor, Operation: original}) ||
		plan.SubjectType != "scim_connection" || plan.Lifecycle == nil || len(plan.Audits) != 1 {
		return zero, false
	}
	lifecycle, audit := *plan.Lifecycle, plan.Audits[0]
	if lifecycle.EventType != scimConnectionDeletionRequestedEvent || lifecycle.BeforeVersion == 0 || lifecycle.AfterVersion != s.AggregateVersion ||
		original.ValidateRecordVersions(lifecycle.BeforeVersion, lifecycle.AfterVersion) != nil || lifecycleEventID(binding.CommandID, lifecycle.EventIndex) != s.TriggerEventID ||
		audit.EventType != auditEvent || audit.EventIndex != 0 || audit.SchemaVersion != 1 || !audit.Required ||
		audit.RetentionClass != "protected" || audit.RetentionPolicyVersion != 1 || audit.RequiredRecordCount != 1 || audit.BindingDigest == ([32]byte{}) {
		return zero, false
	}
	result, code, err := decodeJournalResultFailure(claimRequest{safeFields: observed.scope, feature: operation}, observed.result, *observed.class)
	if err != nil || code != 0 || result.Binding != binding || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil ||
		*result.Feature != (identity.FeatureReceipt{Operation: original, BeforeVersion: lifecycle.BeforeVersion, AfterVersion: lifecycle.AfterVersion}) {
		return zero, false
	}
	return SCIMConnectionDeletionOriginalAuditEvidence{Binding: binding, Operation: original, Audit: audit, Lifecycle: lifecycle, TriggerEventID: s.TriggerEventID}, true
}
