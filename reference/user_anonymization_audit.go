package reference

import (
	"context"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizationAuditConfig holds the signed evidence keys of the audit
// anonymization consumer. It is required with UserAnonymization, because the
// audit store is always composed.
type UserAnonymizationAuditConfig struct {
	CurrentKeyVersion uint32
	RetainedKeys      map[uint32]identity.LifecycleAcknowledgementEvidenceKey
}

// UserAnonymizationAuditWorker borrows the initialized primary graph. It owns
// no background work and does not settle the account. A held audit record
// keeps the consumer pending, so the deployment repeats Contribute on a
// bounded schedule until every selected cascade completes.
type UserAnonymizationAuditWorker struct{ service UserAnonymizationService }

// UserAnonymizationAudit returns the audit consumer's worker. It cannot run
// until the graph's startup has succeeded.
func (f FeatureSet) UserAnonymizationAudit() (*UserAnonymizationAuditWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.userAnonymization == nil || s.userAnonymization.audit == nil {
		return nil, identity.UnavailableError{}
	}
	return &UserAnonymizationAuditWorker{service: UserAnonymizationService(f)}, nil
}

// Contribute erases at most limit free texts about the user and, with the
// final batch, commits the sole audit acknowledgement. Admin password set
// records written before go-audit migration 000016 keep their reason inside
// the digest-bound record; they are counted, not changed, and leave only
// through retention deletion.
func (w *UserAnonymizationAuditWorker) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (auditpg.AuditAnonymizationResult, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return auditpg.AuditAnonymizationResult{}, err
	}
	defer done()
	return state.audit.Contribute(call, scope, limit)
}

// Status reads the original acknowledgement and retained-record count for
// the exact scope without erasing or signing.
func (w *UserAnonymizationAuditWorker) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (auditpg.AuditAnonymizationResult, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return auditpg.AuditAnonymizationResult{}, err
	}
	defer done()
	return state.audit.Status(call, scope)
}

// ApplyToOwner records the original audit acknowledgement with the identity
// owner. It neither erases more nor finalizes the account.
func (w *UserAnonymizationAuditWorker) ApplyToOwner(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeAudit, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeAudit{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(state.auditApplication.Apply(call, scope))
}

// ApplicationStatus reads the retained owner record without reapplying it.
func (w *UserAnonymizationAuditWorker) ApplicationStatus(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (kernel.AppliedUserAnonymizeAudit, error) {
	call, done, state, err := w.enter(ctx, scope.TenantID)
	if err != nil {
		return kernel.AppliedUserAnonymizeAudit{}, err
	}
	defer done()
	return userAnonymizationOwnerApplication(state.auditApplication.Status(call, scope))
}

func (w *UserAnonymizationAuditWorker) enter(ctx context.Context, tenant identity.TenantID) (context.Context, func(), *userAnonymizationState, error) {
	if w == nil {
		return nil, nil, nil, identity.UnavailableError{}
	}
	call, done, state, err := w.service.enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	if state.audit == nil || state.auditApplication == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return call, done, state, nil
}

// userAnonymizationAuditCredentials reads every password credential
// reference of the user, enabled or not. References are disabled, never
// deleted, so a disabled credential's admin password set records are still
// counted.
type userAnonymizationAuditCredentials struct{}

func (userAnonymizationAuditCredentials) UserAnonymizeAuditCredentialIDs(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT credential_id::text FROM identity.credential_references
 WHERE tenant_id=$1 AND user_id=$2 AND kind=1 AND owner='identity/password' ORDER BY credential_id`, string(scope.TenantID), string(scope.UserID))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// composeUserAnonymizationAudit composes the mandatory audit consumer and its
// owner application over the identity primary, which the deployment grants
// go-audit's FreeTextPrivilegeSQL eraser and UserAnonymizeAuditPrivilegeSQL.
// The audit store is always composed, so a user anonymization graph without
// its keys is refused: every cascade would otherwise stay pending on audit.
func composeUserAnonymizationAudit(d ReferenceDependencies, n *UserAnonymizationConfiguration, maximum time.Duration) (*auditpg.UserAnonymizeAuditContributor, *kernel.UserAnonymizeAuditApplication, error) {
	invalid := identity.InvalidInputError{Field: "reference_user_anonymization_audit"}
	keys := n.Audit
	if keys == nil || d.PostgreSQL == nil {
		return nil, nil, invalid
	}
	native, err := auditpg.NewUserAnonymizeAuditContributor(d.PostgreSQL.Raw(), auditpg.UserAnonymizeAuditConfig{
		MaximumDuration: min(maximum, 5*time.Second), ConsumerContract: n.ConsumerContracts["audit"], RetentionPolicyVersion: n.RetentionPolicyVersion,
		CurrentKeyVersion: keys.CurrentKeyVersion, RetainedKeys: keys.RetainedKeys, Credentials: userAnonymizationAuditCredentials{},
	})
	if err != nil {
		return nil, nil, invalid
	}
	application, err := kernel.NewUserAnonymizeAuditApplication(d.PostgreSQL, kernel.UserAnonymizeAuditApplicationConfig{
		ConsumerContract: n.ConsumerContracts["audit"], RetentionPolicyVersion: n.RetentionPolicyVersion, MaximumDuration: maximum, Completion: native,
	})
	if err != nil {
		return nil, nil, invalid
	}
	return native, application, nil
}

// requireUserAnonymizationAuditPrivileges refuses startup when the identity
// primary lacks the audit erasure grants, so a missing grant fails readiness
// instead of every cascade at run time.
func (s StoreSet) requireUserAnonymizationAuditPrivileges(ctx context.Context) error {
	return requireAuditErasurePrivileges(ctx, s.state.pool.Raw())
}

type auditPrivilegeReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

// requireAuditErasurePrivileges needs schema USAGE as well: function and
// table privileges are granted independently of it, and without it every
// call into the audit schema fails. The qualified lookups below would also
// raise without it; the explicit term states the requirement.
func requireAuditErasurePrivileges(ctx context.Context, q auditPrivilegeReader) error {
	var ok bool
	err := q.QueryRow(ctx, `SELECT
 has_schema_privilege('audit','USAGE') AND
 has_function_privilege('audit.erase_record_free_text(text,text,integer)','EXECUTE') AND
 has_function_privilege('audit.count_retained_admin_reasons(text,text[])','EXECUTE') AND
 has_table_privilege('audit.user_anonymize_audit','SELECT,INSERT,UPDATE')`).Scan(&ok)
	if err != nil || !ok {
		return identity.UnavailableError{}
	}
	return nil
}
