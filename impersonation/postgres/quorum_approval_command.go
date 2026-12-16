package impersonationpostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func configurableApprovalLifecycle(required int, before uint64) kernel.LifecyclePlan {
	event := "impersonation.approval-recorded.v1"
	if approvals, ok := approvalsVersion(required); ok && before == approvals {
		event = "impersonation.approved.v1"
	}
	return kernel.LifecyclePlan{EventType: event, BeforeVersion: before, AfterVersion: before + 1}
}

func configurableDenialLifecycle(before uint64) kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "impersonation.denied.v1", BeforeVersion: before, AfterVersion: before + 1}
}

func configurableStopLifecycle(before uint64) kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "impersonation.stopped.v1", BeforeVersion: before, AfterVersion: before + 1}
}

const configurableRecoveryQuorumSQL = `SELECT required_approvals FROM identity_impersonation.grants
 WHERE tenant_id=$1 AND grant_id=$2 AND target_id=$3`

// Every non-request command was prepared against an existing grant. Read its
// immutable quorum, not the current policy or the grant's mutable version. A
// missing grant is unknown evidence, never proof that the command did not run.
func readConfigurableRecoveryQuorum(ctx context.Context, w kernel.RecoveryWork, b identity.CommandBinding) (int, error) {
	if ctx == nil || !validStoredGrantKey(b.TenantID, impersonation.GrantID(b.RecordID)) {
		return 0, invalidStorageInput()
	}
	rows, err := w.Query(ctx, configurableRecoveryQuorumSQL, string(b.TenantID), b.RecordID, string(b.UserID))
	if err != nil {
		return 0, err
	}
	return decodeConfigurableRecoveryQuorum(ctx, rows)
}

func decodeConfigurableRecoveryQuorum(ctx context.Context, rows storedGrantRows) (int, error) {
	defer rows.Close()
	var required int16
	if !rows.Next() || rows.Scan(&required) != nil || required < 1 || required > 32 || rows.Next() || rows.Err() != nil || ctx.Err() != nil {
		return 0, storageReadError(ctx)
	}
	return int(required), nil
}

// The original approval retains its own ordinal after later decisions arrive.
// Match the exact command and decision rather than recomputing its lifecycle
// from the current grant version.
const configurableApprovalRecoverySQL = `SELECT 1
 FROM identity_impersonation.approvals a
 JOIN identity_impersonation.grants g ON g.tenant_id=a.tenant_id AND g.grant_id=a.grant_id
 WHERE a.tenant_id=$1 AND a.grant_id=$2 AND a.command_id=$3
 AND a.approver_id=$4 AND a.target_id=$5 AND a.request_version=$6
 AND g.required_approvals=$7 AND a.requester_id=g.requester_id AND a.request_digest=g.request_digest`

func recoverConfigurableApproval(ctx context.Context, w kernel.RecoveryWork, b identity.CommandBinding, lifecycle kernel.LifecyclePlan, required int) (kernel.RecoveryStatus, error) {
	if required < 1 || required > 32 || lifecycle.BeforeVersion < 1 || lifecycle.BeforeVersion > uint64(required) ||
		lifecycle != configurableApprovalLifecycle(required, lifecycle.BeforeVersion) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	if b.OperationID != approveAction || !validStoredGrantKey(b.TenantID, impersonation.GrantID(b.RecordID)) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	_, args, err := grantRecoveryQuery(b)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	rows, err := w.Query(ctx, configurableApprovalRecoverySQL, append(args, versionArgument(lifecycle.BeforeVersion), countArgument(required))...)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	return decodeGrantEffect(ctx, rows)
}
