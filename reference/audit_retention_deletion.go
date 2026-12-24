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
	"github.com/jackc/pgx/v5/pgxpool"
)

// AuditRetentionDeletionConfiguration selects the offline retention
// deletion operator: plan, independent confirmation and bounded deletion of
// one exact tenant's expired audit records. It mounts no HTTP route. Reasons
// is the allowlist of confirmation reason codes. The operator principals
// passed to each step must come from the deployment's authenticated offline
// operator channel; the graph records them but does not authenticate them.
// RetentionRole names the PostgreSQL role the AuditRetention pool must log in
// as directly, not through SET ROLE; the graph verifies the role and its exact
// grants before every operation and in readiness.
type AuditRetentionDeletionConfiguration struct {
	Reasons       []string
	RetentionRole string
}

func (AuditRetentionDeletionConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.AuditRetentionDeletionConfiguration(redacted)"))
}

func (AuditRetentionDeletionConfiguration) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

type auditRetentionDeletionState struct {
	admin   *auditpg.RetentionAdmin
	pool    *pgxpool.Pool
	role    string
	reasons []string
}

// auditRetentionDeletionProbeSQL proves the pool logged in as the named
// role itself, not through SET ROLE, and that the role holds exactly the
// offline deletion authority: migration 14's deletion path, the legal-hold,
// record and policy reads planning needs, and prune_record. Neither the role
// nor any role it can become may be a superuser, create roles, bypass row
// security, append ordinary audit records, change or truncate audit.records,
// or own the audit schema or any of its relations or functions.
const auditRetentionDeletionProbeSQL = `SELECT current_user = $1 AND session_user = current_user
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles AS r WHERE pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER')
  AND (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole
   OR has_function_privilege(r.oid, 'audit.append_record(text, timestamptz, timestamptz, text, smallint, text, text, text, text, smallint, text, bytea, bytea)', 'EXECUTE')
   OR has_function_privilege(r.oid, 'audit.append_identity_record(text, bytea, integer, numeric, bytea, bytea)', 'EXECUTE')
   OR has_table_privilege(r.oid, 'audit.records', 'DELETE') OR has_table_privilege(r.oid, 'audit.records', 'UPDATE')
   OR has_table_privilege(r.oid, 'audit.records', 'TRUNCATE')))
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class AS c JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
  WHERE n.nspname = 'audit' AND pg_catalog.pg_has_role(current_user, c.relowner, 'MEMBER'))
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_proc AS p JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
  WHERE n.nspname = 'audit' AND pg_catalog.pg_has_role(current_user, p.proowner, 'MEMBER'))
 AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace AS n WHERE n.nspname = 'audit' AND pg_catalog.pg_has_role(current_user, n.nspowner, 'MEMBER'))
 AND has_function_privilege('audit.append_retention_deletion_record(text, timestamptz, timestamptz, text, smallint, text, text, text, text, smallint, text, bytea, bytea)', 'EXECUTE')
 AND has_function_privilege('audit.prune_record(text, bytea)', 'EXECUTE')
 AND has_function_privilege('audit.record_legally_held(text, text, timestamptz, text, timestamptz)', 'EXECUTE')
 AND has_table_privilege('audit.records', 'SELECT') AND has_table_privilege('audit.retention_events', 'SELECT')
 AND has_table_privilege('audit.retention_policy', 'SELECT') AND has_table_privilege('audit.retention_policy_revisions', 'SELECT')
 AND has_column_privilege('audit.legal_hold_revisions', 'tenant_id', 'SELECT')
 AND has_column_privilege('audit.legal_hold_revisions', 'accepted_order', 'SELECT')
 AND has_table_privilege('audit.retention_deletion_plans', 'SELECT') AND has_table_privilege('audit.retention_deletion_plans', 'INSERT')
 AND has_table_privilege('audit.retention_deletion_candidates', 'SELECT') AND has_table_privilege('audit.retention_deletion_candidates', 'INSERT')
 AND has_table_privilege('audit.retention_deletion_confirmations', 'SELECT') AND has_table_privilege('audit.retention_deletion_confirmations', 'INSERT')
 AND has_table_privilege('audit.retention_deletion_receipts', 'SELECT') AND has_table_privilege('audit.retention_deletion_receipts', 'INSERT')`

// check verifies the retention pool's role, schema and grants.
func (s *auditRetentionDeletionState) check(ctx context.Context) error {
	var ready bool
	if err := s.pool.QueryRow(ctx, auditRetentionDeletionProbeSQL, s.role).Scan(&ready); err != nil {
		return identity.UnavailableError{}
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

func validateAuditRetentionDeletionSelection(c StoreConfiguration) error {
	selected := c.AuditRetentionDeletion
	if selected == nil {
		return nil
	}
	if len(selected.Reasons) == 0 || len(selected.Reasons) > 32 || selected.RetentionRole == "" || len(selected.RetentionRole) > 63 {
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
	return &auditRetentionDeletionState{admin: admin, pool: d.AuditRetention, role: selected.RetentionRole, reasons: slices.Clone(selected.Reasons)}, nil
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
	// Deletion authority must come from the named retention role, verified
	// on the database, not from which pool object was configured.
	if err := owner.check(work); err != nil {
		done()
		return nil, nil, nil, err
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
