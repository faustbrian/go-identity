package impersonationpostgres

import (
	"context"
	"fmt"
	"strconv"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// NewServiceWithStatusRevocation explicitly selects fixed-one status-origin
// revocation and its safe current-state readers, alongside existing ordinary
// operations. Install StatusRevocationMigrationSource and the published Kernel
// status/checkpoint histories first. It applies no DDL and owns no new session,
// administrator, worker, transaction or result journal.
func NewServiceWithStatusRevocation(pool *database.Pool, config Config, active ActivationConfig) (*Service, error) {
	return newServiceWithStatusRevocation(pool, config, active, singleApprovalStorage)
}

// NewConfigurableQuorumServiceWithStatusRevocation selects status-origin
// revocation for a policy requiring 2..32 independent reviewers. Install
// StatusRevocationMigrationSource, whose widening steps admit quorum
// versions, before serving.
func NewConfigurableQuorumServiceWithStatusRevocation(pool *database.Pool, config Config, active ActivationConfig) (*Service, error) {
	return newServiceWithStatusRevocation(pool, config, active, configurableApprovalStorage)
}

// NewDirectStartServiceWithStatusRevocation selects status-origin revocation
// for the no-approval direct-start profile. Install
// StatusRevocationMigrationSource before serving.
func NewDirectStartServiceWithStatusRevocation(pool *database.Pool, config Config, active ActivationConfig) (*Service, error) {
	return newServiceWithStatusRevocation(pool, config, active, directStartStorage)
}

func newServiceWithStatusRevocation(pool *database.Pool, config Config, active ActivationConfig, profile approvalStorageProfile) (*Service, error) {
	s, err := newServiceWithDenial(pool, config, active, profile)
	if err != nil {
		return nil, err
	}
	s.statusRevocation = true
	return s, nil
}

// StatusRevocationContributor is the same-primary native grant participant.
// Only an original selected Kernel suspend/ban Work can invoke its mutation.
// The service owns fixed-one grant/session authority; Kernel owns the original
// status source, command replay/recovery and checkpoint after this effect.
type StatusRevocationContributor struct{ service *Service }

var _ kernel.StatusImpersonationContributor = (*StatusRevocationContributor)(nil)

// NewStatusRevocationContributor borrows an already-selected fixed-one service.
// Register this exact instance and select it in StatusUnitOfWorkConfig with
// kernel.StatusImpersonationContract. Ordinary service constructors stay off.
func NewStatusRevocationContributor(service *Service) (*StatusRevocationContributor, error) {
	p := &StatusRevocationContributor{service: service}
	if !p.valid() {
		return nil, impersonation.ErrInvalidInput
	}
	return p, nil
}

func (p *StatusRevocationContributor) valid() bool {
	if p == nil || p.service == nil || !p.service.statusRevocation || !p.service.revocation || p.service.activation == nil ||
		p.service.pool == nil || p.service.pool.Raw() == nil || p.service.directory == nil {
		return false
	}
	_, ok := p.profileFamily()
	return ok
}

// profileFamily validates the service's own profile and returns its
// family for the lineage check: 0 for direct start, 1 for approval-based
// (fixed-one or a 2..32 quorum). Approval-based grants of any N are revoked
// together, so a quorum change never delays a status change.
func (p *StatusRevocationContributor) profileFamily() (int16, bool) {
	required := p.service.config.Policy.RequiredApprovals()
	switch p.service.quorumMode {
	case singleApprovalStorage:
		return 1, required == 1
	case configurableApprovalStorage:
		return 1, required >= 2 && required <= 32
	case directStartStorage:
		return 0, p.service.config.Policy.AllowsDirectActivation()
	}
	return 0, false
}

// Descriptor is the closed public Kernel semantic-consumer registration.
func (*StatusRevocationContributor) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/impersonation", ContractID: "identity.impersonation.status", Version: 1}
}

func (StatusRevocationContributor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("impersonation.StatusRevocationContributor(redacted)"))
}

// ApplyStatusImpersonation revokes existing fixed-one authority without acting
// as an administrator. Every write and the later Kernel acknowledgement use
// this exact original Work. Other nonterminal profiles or malformed lineage
// abort the whole source rather than silently omitting their authority.
//
// The status Work locks the user before the grants, while approve, start and
// deny lock a grant before its users. A concurrent pair can therefore hit a
// PostgreSQL deadlock or serialization failure, which surfaces as
// identity.UnavailableError. That error does not prove the status change was
// not committed: resolve it with RecoverUserStatus for the same command
// rather than retrying blindly.
func (p *StatusRevocationContributor) ApplyStatusImpersonation(ctx context.Context, w kernel.Work) error {
	if !p.valid() || ctx == nil {
		return impersonation.ErrInvalidInput
	}
	scope, err := w.StatusImpersonationScope(ctx, p)
	if err != nil {
		return err
	}
	// Only authority still live when the original status change occurred is
	// revoked. Naturally expired grants and sessions keep their Expired state
	// and never block the status change, whatever their profile.
	args := []any{string(scope.TenantID), string(scope.UserID), scope.OccurredAt}
	// Start/approval/ordinary terminal owners serialize on these original rows.
	// Re-read active state in the next statement after a possible lock wait;
	// the acquiring statement's join snapshot cannot prove a concurrent start.
	rows, err := w.Query(ctx, statusRevocationLockSQL, args...)
	if err != nil {
		return err
	}
	var locked int64
	if !rows.Next() || rows.Scan(&locked) != nil || rows.Next() || rows.Err() != nil {
		rows.Close()
		return storageReadError(ctx)
	}
	rows.Close()
	family, _ := p.profileFamily()
	rows, err = w.Query(ctx, statusRevocationScopeSQL, append(args, family)...)
	if err != nil {
		return err
	}
	var grants, active int64
	var valid bool
	if !rows.Next() || rows.Scan(&grants, &active, &valid) != nil || rows.Next() || rows.Err() != nil {
		rows.Close()
		return storageReadError(ctx)
	}
	rows.Close()
	if !valid || grants != locked {
		return identity.ConflictError{CommandID: scope.CommandID}
	}
	intent := append(args, string(scope.CascadeID), string(scope.CommandID), scope.EventID,
		strconv.FormatUint(scope.AggregateVersion, 10), strconv.FormatUint(scope.AuthorityVersion, 10))
	inserted, err := w.Exec(ctx, statusRevocationInsertSQL, intent...)
	if err != nil {
		return err
	}
	if inserted != grants {
		return identity.ConflictError{CommandID: scope.CommandID}
	}
	changed, err := w.Exec(ctx, statusRevocationActiveSQL, string(scope.TenantID), string(scope.CommandID), string(scope.UserID), scope.OccurredAt)
	if err != nil {
		return err
	}
	if changed != active {
		return identity.ConflictError{CommandID: scope.CommandID}
	}
	rows, err = w.Query(ctx, statusRevocationRemainingSQL, args...)
	if err != nil {
		return err
	}
	var remaining bool
	if !rows.Next() || rows.Scan(&remaining) != nil || rows.Next() || rows.Err() != nil {
		rows.Close()
		return storageReadError(ctx)
	}
	rows.Close()
	if remaining {
		return identity.ConflictError{CommandID: scope.CommandID}
	}
	return nil
}

// RecoverParticipant reads only the native original-command marker. An absent
// effect is negative evidence, not proof the complete status command failed;
// Kernel still requires every original participant and owns the final receipt.
func (p *StatusRevocationContributor) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if !p.valid() || ctx == nil {
		return kernel.RecoveryUnknown, impersonation.ErrInvalidInput
	}
	binding, err := w.Scope()
	if err != nil || binding.SchemaID != "identity-lifecycle" || binding.SchemaVersion != 1 ||
		binding.OperationID != "identity.user.suspend" && binding.OperationID != "identity.admin.user-ban" &&
			binding.OperationID != "identity.user.restore" && binding.OperationID != "identity.admin.user-unban" {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	rows, err := w.Query(ctx, statusRevocationRecoverySQL, string(binding.TenantID), string(binding.CommandID), string(binding.UserID))
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	var exists bool
	if !rows.Next() || rows.Scan(&exists) != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, storageReadError(ctx)
	}
	if exists {
		return kernel.RecoveryCommitted, nil
	}
	return kernel.RecoveryNotCommitted, nil
}

const statusRevocationEligibleSQL = `
 WHERE g.tenant_id=$1 AND (g.requester_id=$2 OR g.target_id=$2)
 AND CASE WHEN EXISTS(SELECT 1 FROM identity_impersonation.active_grants l WHERE l.tenant_id=g.tenant_id AND l.grant_id=g.grant_id)
  THEN EXISTS(SELECT 1 FROM identity_impersonation.active_grants l WHERE l.tenant_id=g.tenant_id AND l.grant_id=g.grant_id AND l.expires_at>$3)
  ELSE g.expires_at>$3 END
 AND NOT EXISTS(SELECT 1 FROM identity_impersonation.revocations r WHERE r.tenant_id=g.tenant_id AND r.grant_id=g.grant_id)
 AND NOT EXISTS(SELECT 1 FROM identity_impersonation.denials d WHERE d.tenant_id=g.tenant_id AND d.grant_id=g.grant_id)
 AND NOT EXISTS(SELECT 1 FROM identity_impersonation.stops s WHERE s.tenant_id=g.tenant_id AND s.grant_id=g.grant_id)
 AND NOT EXISTS(SELECT 1 FROM identity_impersonation.status_revocations z WHERE z.tenant_id=g.tenant_id AND z.grant_id=g.grant_id)
 AND NOT EXISTS(SELECT 1 FROM identity_impersonation.active_grants t WHERE t.tenant_id=g.tenant_id AND t.grant_id=g.grant_id AND t.state<>'active')`

const statusRevocationLockSQL = `SELECT count(*) FROM (
 SELECT g.grant_id FROM identity_impersonation.grants g` + statusRevocationEligibleSQL + `
 ORDER BY g.grant_id FOR UPDATE OF g) locked`

// statusRevocationScopeSQL proves each reached grant's whole lineage within
// the service's profile family ($4: 0 direct start, 1 approval-based). An
// approval-based grant is checked against its own required approvals N, so a
// grant created before a quorum change is still revoked: pending at version v
// it carries exactly the approvals 1..v-1, approved it carries 1..N, and its
// activation names approval N at version N+2 (fixed-one is N=1). A direct
// start has no approvals and its activation carries no reviewer. A grant of
// the other family makes the whole source invalid.
const statusRevocationScopeSQL = `SELECT count(*),count(a.grant_id),coalesce(bool_and(CASE WHEN $4=0 THEN
  g.required_approvals=0 AND g.state='requested' AND g.version=1 AND q.approvals=0
  AND (a.grant_id IS NULL OR (a.state='active' AND a.version=1 AND a.approval_command_id IS NULL AND a.approver_id IS NULL
   AND a.actor_id=g.requester_id AND a.target_id=g.target_id AND a.request_digest=g.request_digest
   AND a.started_at=g.requested_at AND a.expires_at=g.expires_at))
 ELSE
  g.required_approvals BETWEEN 1 AND 32 AND q.consistent AND (
   (g.state='pending_approval' AND g.version BETWEEN 1 AND g.required_approvals AND q.approvals=g.version-1 AND q.highest=g.version-1 AND a.grant_id IS NULL)
   OR (g.state='approved' AND g.version=g.required_approvals+1 AND q.approvals=g.required_approvals AND q.highest=g.required_approvals AND l.grant_id IS NOT NULL
    AND (a.grant_id IS NULL OR (a.state='active' AND a.version=g.required_approvals+2 AND a.actor_id=g.requester_id AND a.target_id=g.target_id
     AND a.request_digest=g.request_digest AND a.approval_command_id=l.command_id AND a.approver_id=l.approver_id
     AND a.started_at>=l.decided_at AND a.started_at<g.expires_at))))
 END),true)
 FROM identity_impersonation.grants g
 CROSS JOIN LATERAL (SELECT count(*) AS approvals,coalesce(max(p.request_version),0) AS highest,coalesce(bool_and(
  p.requester_id=g.requester_id AND p.target_id=g.target_id AND p.request_digest=g.request_digest
  AND p.request_version>=1 AND p.decided_at>=g.requested_at AND p.decided_at<g.expires_at),true) AS consistent
  FROM identity_impersonation.approvals p WHERE p.tenant_id=g.tenant_id AND p.grant_id=g.grant_id) q
 LEFT JOIN identity_impersonation.approvals l ON l.tenant_id=g.tenant_id AND l.grant_id=g.grant_id AND l.request_version=g.required_approvals
 LEFT JOIN identity_impersonation.active_grants a ON a.tenant_id=g.tenant_id AND a.grant_id=g.grant_id` + statusRevocationEligibleSQL

const statusRevocationInsertSQL = `INSERT INTO identity_impersonation.status_revocations
 (tenant_id,grant_id,requester_id,target_id,request_digest,before_version,after_version,
 cascade_id,consumer_id,source_user_id,source_command_id,source_event_id,user_version,authority_version,revoked_at)
 SELECT g.tenant_id,g.grant_id,g.requester_id,g.target_id,g.request_digest,coalesce(a.version,g.version),coalesce(a.version,g.version)+1,
 $4,'identity/impersonation',$2,$5,$6,$7::text::numeric,$8::text::numeric,$3
 FROM identity_impersonation.grants g
 LEFT JOIN identity_impersonation.active_grants a ON a.tenant_id=g.tenant_id AND a.grant_id=g.grant_id` + statusRevocationEligibleSQL

const statusRevocationActiveSQL = `UPDATE identity_impersonation.active_grants a SET state='revoked',version=a.version+1
 FROM identity_impersonation.status_revocations r
 WHERE r.tenant_id=$1 AND r.source_command_id=$2 AND r.source_user_id=$3
 AND a.tenant_id=r.tenant_id AND a.grant_id=r.grant_id AND a.actor_id=r.requester_id AND a.target_id=r.target_id
 AND a.request_digest=r.request_digest AND a.state='active' AND a.version=r.before_version AND a.expires_at>$4`

const statusRevocationRemainingSQL = `SELECT EXISTS(SELECT 1 FROM identity_impersonation.active_grants
 WHERE tenant_id=$1 AND (actor_id=$2 OR target_id=$2) AND state='active' AND expires_at>$3)`

const statusRevocationRecoverySQL = `SELECT EXISTS(SELECT 1 FROM identity_impersonation.status_revocations
 WHERE tenant_id=$1 AND source_command_id=$2 AND source_user_id=$3)`
