package postgres

import identity "github.com/faustbrian/go-identity"

const (
	auditRetentionPolicyUpdateID     = "identity.audit-retention.policy.update"
	auditRetentionPolicyUpdateSchema = "identity-audit-retention-policy-update-v1"
	auditRetentionPolicyUpdateAudit  = "identity.audit_retention.change_policy"
)

// AuditRetentionPolicyUpdateRegistration selects the existing audit owner for
// one closed policy-update feature. The same registered instance must implement
// both FeatureExecutionContributor and AuditContributor; this registration does
// not grant authentication, policy mutation, Work or transaction authority.
// Native execution still requires the ordinary domain fence, lifecycle/outbox,
// and exactly one protected change-policy audit in the original transaction.
// Other operations, schemas and contributor identities cannot share these roles.
func AuditRetentionPolicyUpdateRegistration() FeatureRegistration {
	return FeatureRegistration{
		Contributor: ContributorDescriptor{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1},
		Operation: identity.FeatureOperation{
			Owner: "audit", OperationID: auditRetentionPolicyUpdateID, SchemaID: auditRetentionPolicyUpdateSchema,
			SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired,
		},
	}
}

// auditRetentionOwnedSelected reports the closed same-instance audit-retention
// profiles: the policy update and the three legal-hold mutations.
func auditRetentionOwnedSelected(feature *FeatureRegistration) bool {
	_, ok := auditRetentionOwnedDeclaration(feature)
	return ok
}

// validAuditRetentionOwnedDeclaration pins the profile's subject type,
// lifecycle event and single protected audit action.
func validAuditRetentionOwnedDeclaration(plan CommandPlan) bool {
	profile, ok := auditRetentionOwnedDeclaration(plan.Feature)
	return ok && plan.SubjectType == profile.subject && plan.Lifecycle != nil && plan.Lifecycle.EventType == profile.lifecycle &&
		len(plan.Audits) == 1 && plan.Audits[0].EventType == profile.audit && plan.Audits[0].RetentionClass == "protected"
}
