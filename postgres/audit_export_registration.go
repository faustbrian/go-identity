package postgres

import (
	"reflect"
	"slices"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const (
	auditExportOperationID = "identity.audit.export"
	auditExportSchemaID    = "identity-audit-export-v1"
	auditExportProfile     = "identity-audit-export-plan-v1"
	auditExportSubject     = "audit_investigation"
)

// AuditExportRegistration selects the same protected Audit contributor for
// one owned export. The investigation remains immutable; the export creates
// a distinct keyed artifact, not a lifecycle mutation of the investigation.
// Registration alone grants no read, write, replay or streaming authority.
func AuditExportRegistration() FeatureRegistration {
	return FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		Operation: identity.FeatureOperation{Owner: "audit", OperationID: auditExportOperationID, SchemaID: auditExportSchemaID, SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged},
	}
}

// AuditExportPlan declares the sole protected event before reservation. The
// command, current authority and complete encrypted artifact still have to be
// proven by the exact registered participant in Work; this only declares the
// immutable effects. The caller retains ownership of contributors.
func AuditExportPlan(binding identity.CommandBinding, retentionPolicyVersion uint64, contributors []ContributorDescriptor) (CommandPlan, error) {
	registration := AuditExportRegistration()
	if !validAuditExportBinding(binding) || retentionPolicyVersion == 0 || len(contributors) != 2 || !slices.Contains(contributors, registration.Contributor) {
		return CommandPlan{}, invalidPlan()
	}
	return CommandPlan{Feature: &registration, SubjectType: auditExportSubject, Contributors: slices.Clone(contributors),
		Audits: []AuditPlan{{EventType: auditExportOperationID, SchemaVersion: 1, BindingDigest: auditExportAuditDigest(binding),
			RetentionPolicyVersion: retentionPolicyVersion, RequiredRecordCount: 1, MaxRecordBytes: 16 << 10,
			MaxAggregateBytes: 16 << 10, Required: true, RetentionClass: "protected"}}}, nil
}

func auditExportClaimed(operation, schema string) bool {
	return operation == auditExportOperationID || schema == auditExportSchemaID
}

func auditExportSelected(registration *FeatureRegistration) bool {
	return registration != nil && *registration == AuditExportRegistration()
}

func validAuditExportBinding(binding identity.CommandBinding) bool {
	return binding.ValidateFor(AuditExportRegistration().Operation) == nil && binding.ActorKind == authorization.SubjectUser &&
		string(binding.ActorID) == string(binding.UserID) && identity.InvestigationID(binding.RecordID).Valid() &&
		binding.CorrelationID == string(binding.CommandID)
}

func auditExportAuditDigest(binding identity.CommandBinding) [32]byte {
	operation := AuditExportRegistration().Operation
	return securityAuditScopeDigest(binding, &operation, auditExportSubject, binding.RecordID, audit.ActorHuman, "identity-audit-export-binding-v1")
}

func validAuditExportPlan(binding identity.CommandBinding, plan CommandPlan) bool {
	if !validAuditExportBinding(binding) || !auditExportSelected(plan.Feature) || plan.SubjectType != auditExportSubject || len(plan.Audits) != 1 {
		return false
	}
	event := plan.Audits[0]
	if event.EventType != auditExportOperationID || event.RetentionClass != "protected" || event.EventIndex != 0 || event.BindingDigest != auditExportAuditDigest(binding) {
		return false
	}
	// This profile owns an artifact and its audit only. An unrelated phase or
	// a future plan field may not silently add an effect to the export.
	plan.Feature, plan.Audits, plan.Contributors = nil, nil, nil
	plan.SubjectType, plan.Digest = "", [32]byte{}
	return reflect.ValueOf(plan).IsZero()
}
