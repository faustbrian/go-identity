package postgres

const (
	auditRetentionLegalHoldCreateID      = "identity.audit-retention.legal-hold.create"
	auditRetentionLegalHoldCreateSchema  = "identity-audit-retention-legal-hold-create-v1"
	auditRetentionLegalHoldCreateAudit   = "identity.audit_retention.create_legal_hold"
	auditRetentionLegalHoldUpdateID      = "identity.audit-retention.legal-hold.update"
	auditRetentionLegalHoldUpdateSchema  = "identity-audit-retention-legal-hold-update-v1"
	auditRetentionLegalHoldUpdateAudit   = "identity.audit_retention.update_legal_hold"
	auditRetentionLegalHoldReleaseID     = "identity.audit-retention.legal-hold.release"
	auditRetentionLegalHoldReleaseSchema = "identity-audit-retention-legal-hold-release-v1"
	auditRetentionLegalHoldReleaseAudit  = "identity.audit_retention.release_legal_hold"
	auditRetentionLegalHoldSubject       = "audit_retention_legal_hold"
)

// AuditRetentionLegalHoldCreateRegistration selects the existing audit owner
// for one closed legal-hold creation. Like the policy update, the same
// registered instance must implement FeatureExecutionContributor and
// AuditContributor and declare exactly one protected create-legal-hold audit.
// The registration grants no authentication, hold mutation, Work or
// transaction authority.
func AuditRetentionLegalHoldCreateRegistration() FeatureRegistration {
	return auditRetentionLegalHoldRegistration(auditRetentionLegalHoldCreateID, auditRetentionLegalHoldCreateSchema)
}

// AuditRetentionLegalHoldUpdateRegistration selects the existing audit owner
// for one closed version-fenced legal-hold replacement with exactly one
// protected update-legal-hold audit. It grants no other authority.
func AuditRetentionLegalHoldUpdateRegistration() FeatureRegistration {
	return auditRetentionLegalHoldRegistration(auditRetentionLegalHoldUpdateID, auditRetentionLegalHoldUpdateSchema)
}

// AuditRetentionLegalHoldReleaseRegistration selects the existing audit owner
// for one closed version-fenced terminal legal-hold release with exactly one
// protected release-legal-hold audit. It grants no other authority.
func AuditRetentionLegalHoldReleaseRegistration() FeatureRegistration {
	return auditRetentionLegalHoldRegistration(auditRetentionLegalHoldReleaseID, auditRetentionLegalHoldReleaseSchema)
}

func auditRetentionLegalHoldRegistration(operation, schema string) FeatureRegistration {
	r := AuditRetentionPolicyUpdateRegistration()
	r.Operation.OperationID, r.Operation.SchemaID = operation, schema
	return r
}

// auditRetentionOwnedProfile is the fixed declaration of one same-instance
// audit-retention feature: its single protected audit action, subject type
// and lifecycle event.
type auditRetentionOwnedProfile struct{ audit, subject, lifecycle string }

// auditRetentionOwnedDeclaration returns the fixed declaration for an exact
// closed audit-retention registration, or false for any other registration.
func auditRetentionOwnedDeclaration(feature *FeatureRegistration) (auditRetentionOwnedProfile, bool) {
	if feature == nil {
		return auditRetentionOwnedProfile{}, false
	}
	switch *feature {
	case AuditRetentionPolicyUpdateRegistration():
		return auditRetentionOwnedProfile{auditRetentionPolicyUpdateAudit, "audit_retention_policy", "identity.audit_retention.policy_changed.v1"}, true
	case AuditRetentionLegalHoldCreateRegistration():
		return auditRetentionOwnedProfile{auditRetentionLegalHoldCreateAudit, auditRetentionLegalHoldSubject, "identity.audit_retention.legal_hold_created.v1"}, true
	case AuditRetentionLegalHoldUpdateRegistration():
		return auditRetentionOwnedProfile{auditRetentionLegalHoldUpdateAudit, auditRetentionLegalHoldSubject, "identity.audit_retention.legal_hold_updated.v1"}, true
	case AuditRetentionLegalHoldReleaseRegistration():
		return auditRetentionOwnedProfile{auditRetentionLegalHoldReleaseAudit, auditRetentionLegalHoldSubject, "identity.audit_retention.legal_hold_released.v1"}, true
	}
	return auditRetentionOwnedProfile{}, false
}

func auditRetentionLegalHoldClaimed(operation, schema string) bool {
	for _, r := range []FeatureRegistration{AuditRetentionLegalHoldCreateRegistration(), AuditRetentionLegalHoldUpdateRegistration(), AuditRetentionLegalHoldReleaseRegistration()} {
		if operation == r.Operation.OperationID || schema == r.Operation.SchemaID {
			return true
		}
	}
	return false
}
