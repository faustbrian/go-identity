package reference

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// AuditRetentionDeletionConfiguration selects the offline retention
// deletion operator: plan, independent confirmation and bounded deletion of
// one exact tenant's expired audit records. It mounts no HTTP route. Reasons
// is the allowlist of confirmation reason codes. The operator principals
// passed to each step must come from the deployment's authenticated offline
// operator channel; the graph records them but does not authenticate them.
type AuditRetentionDeletionConfiguration struct {
	Reasons []string
}

func (AuditRetentionDeletionConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.AuditRetentionDeletionConfiguration(redacted)"))
}

func (AuditRetentionDeletionConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type auditRetentionDeletionState struct {
	admin   *auditpg.RetentionAdmin
	reasons []string
}

func validateAuditRetentionDeletionSelection(c StoreConfiguration) error {
	selected := c.AuditRetentionDeletion
	if selected == nil {
		return nil
	}
	if len(selected.Reasons) == 0 || len(selected.Reasons) > 32 {
		return identity.InvalidInputError{Field: "reference_audit_retention_deletion"}
	}
	return nil
}

func composeAuditRetentionDeletion(c StoreConfiguration, d ReferenceDependencies) (*auditRetentionDeletionState, error) {
	selected := c.AuditRetentionDeletion
	if selected == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_audit_retention_deletion"}
	// The retention role is separately provisioned; the primary pool never
	// carries deletion authority.
	if d.AuditRetention == nil || d.PostgreSQL == nil || d.AuditRetention == d.PostgreSQL.Raw() || d.AuditRetention == d.AuditReader || d.AuditRetention == d.AuditWriter {
		return nil, invalid
	}
	admin, err := auditpg.NewRetentionAdmin(d.AuditRetention, auditpg.Config{})
	if err != nil {
		return nil, invalid
	}
	return &auditRetentionDeletionState{admin: admin, reasons: slices.Clone(selected.Reasons)}, nil
}

func (f FeatureSet) auditRetentionDeletion(ctx context.Context) (*auditRetentionDeletionState, context.Context, func(), error) {
	if f.state == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	work, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return nil, nil, nil, err
	}
	owner := f.state.features.auditRetentionDeletion
	if owner == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return owner, work, done, nil
}

// AuditRetentionDeletionPlan plans and stores one bounded offline deletion
// of tenant's audit records recorded before cutoff, at most limit records.
// It deletes nothing.
func (f FeatureSet) AuditRetentionDeletionPlan(ctx context.Context, planner string, tenant identity.TenantID, cutoff time.Time, limit uint32) (auditpg.RetentionDeletionPlan, error) {
	owner, work, done, err := f.auditRetentionDeletion(ctx)
	if err != nil {
		return auditpg.RetentionDeletionPlan{}, err
	}
	defer done()
	scope, err := audit.Tenant(string(tenant))
	if err != nil {
		return auditpg.RetentionDeletionPlan{}, identity.InvalidInputError{Field: "audit_retention_deletion_tenant"}
	}
	request, err := audit.NewRetentionRequest(audit.RetentionRequestInput{Tenant: scope, Before: cutoff.UTC(), Limit: limit})
	if err != nil {
		return auditpg.RetentionDeletionPlan{}, identity.InvalidInputError{Field: "audit_retention_deletion_request"}
	}
	return owner.admin.PlanDeletion(work, planner, request)
}

// AuditRetentionDeletionConfirm records the plan's single confirmation by a
// principal other than its planner, with an allowlisted reason, valid until
// expiresAt (at most seven days).
func (f FeatureSet) AuditRetentionDeletionConfirm(ctx context.Context, digest [32]byte, confirmer, reason string, expiresAt time.Time) error {
	owner, work, done, err := f.auditRetentionDeletion(ctx)
	if err != nil {
		return err
	}
	defer done()
	if !slices.Contains(owner.reasons, reason) {
		return identity.InvalidInputError{Field: "audit_retention_deletion_reason"}
	}
	return owner.admin.ConfirmDeletion(work, digest, confirmer, reason, expiresAt)
}

// AuditRetentionDeletionDelete runs the next batch of at most limit
// (1..100) records of a confirmed plan.
func (f FeatureSet) AuditRetentionDeletionDelete(ctx context.Context, digest [32]byte, executor string, limit int) (auditpg.RetentionDeletionBatch, error) {
	owner, work, done, err := f.auditRetentionDeletion(ctx)
	if err != nil {
		return auditpg.RetentionDeletionBatch{}, err
	}
	defer done()
	return owner.admin.DeleteRecords(work, digest, executor, limit)
}
