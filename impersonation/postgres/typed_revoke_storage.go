package impersonationpostgres

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

const revocationResultMarkerSQL = `SELECT requester_id,request_digest,revoked_at FROM identity_impersonation.revocations
 WHERE tenant_id=$1 AND grant_id=$2 AND command_id=$3 AND revoker_id=$4 AND target_id=$5 AND policy_id=$6
 AND policy_version=$7::text::numeric AND before_version=$8 AND after_version=$9`

const revocationResultActivationSQL = `SELECT activation_command_id,approval_command_id,actor_id,target_id,approver_id,request_digest,
 scope,policy_id,policy_version::text,target_version::text,parent_id,parent_version::text,started_at,expires_at,state,version
 FROM identity_impersonation.active_grants WHERE tenant_id=$1 AND grant_id=$2`

type retainedRevokedGrant struct {
	grant     grantRecord
	active    *retainedResultActivation
	approvals []approvalRecord
}

type retainedResultActivation struct {
	bindings      impersonation.ActiveBindings
	policyID      string
	policyVersion uint64
	command       identity.CommandID
	approval      identity.CommandID
	approver      identity.UserID
	digest        [32]byte
	status        impersonation.Status
	version       uint64
}

// readRevokedGrant reads encrypted and nonsecret binding material only. The
// caller must authorize private disclosure before decrypting any reason.
func (s *Service) readRevokedGrant(ctx context.Context, receipt identity.CommandResult) (retainedRevokedGrant, error) {
	var zero retainedRevokedGrant
	b := receipt.Binding
	lifecycle := kernel.LifecyclePlan{BeforeVersion: receipt.Feature.BeforeVersion, AfterVersion: receipt.Feature.AfterVersion}
	var requester string
	var digest []byte
	var revokedAt time.Time
	err := s.pool.Raw().QueryRow(ctx, revocationResultMarkerSQL, revocationRecoveryArgs(b, lifecycle)...).Scan(&requester, &digest, &revokedAt)
	if err != nil {
		return zero, storageReadError(ctx)
	}
	g, err := s.readTerminalOriginalGrant(ctx, b, requester, digest, revokedAt)
	if err != nil {
		return zero, err
	}
	active, err := s.readRevokedActivation(ctx, b, g, lifecycle)
	if err != nil {
		return zero, err
	}

	// The immutable predecessor advances once for each decision and once
	// more for an approved activation. A direct activation starts at v1.
	// At most 32 approvals and the activation precede a revocation.
	if lifecycle.BeforeVersion > 34 {
		return zero, storageReadError(ctx)
	}
	count := int(lifecycle.BeforeVersion) - 1
	if active != nil && lifecycle.BeforeVersion != 1 {
		count--
	}
	if count < 0 || count > 32 {
		return zero, storageReadError(ctx)
	}
	var approvals []approvalRecord
	switch count {
	case 0:
	case 1:
		approval, err := observeRetainedApproval(ctx, s.pool, g)
		if err != nil {
			return zero, storageReadError(ctx)
		}
		approvals = []approvalRecord{approval}
	default:
		approvals, err = s.readTerminalApprovalOrdinals(ctx, g, count)
		if err != nil {
			return zero, err
		}
	}
	if active != nil && count > 0 {
		last := approvals[count-1]
		if active.approval != last.commandID || active.approver != last.approver {
			return zero, storageReadError(ctx)
		}
	}
	for _, approval := range approvals {
		if approval.commandID == b.CommandID || active != nil && approval.commandID == active.command {
			return zero, storageReadError(ctx)
		}
	}
	return retainedRevokedGrant{grant: g, active: active, approvals: approvals}, nil
}

func (s *Service) readRevokedActivation(ctx context.Context, b identity.CommandBinding, g grantRecord, lifecycle kernel.LifecyclePlan) (*retainedResultActivation, error) {
	row, err := s.readResultActivation(ctx, g.tenant, g.id)
	if err != nil || row == nil {
		return nil, err
	}
	a := &row.bindings
	if a.ActorID != g.requester || a.TargetID != g.target || row.digest != g.digest || row.status != impersonation.StatusRevoked ||
		row.version != lifecycle.AfterVersion || row.command == b.CommandID || row.approval == b.CommandID {
		return nil, storageReadError(ctx)
	}
	if lifecycle.BeforeVersion == 1 && row.approval != "" || lifecycle.BeforeVersion != 1 && (lifecycle.BeforeVersion < 3 || row.approval == "") {
		return nil, storageReadError(ctx)
	}
	a.GrantVersion = lifecycle.BeforeVersion
	return row, nil
}

// readResultActivation borrows immutable lineage from the exact activation
// row. Each result owner must bind that row to its own historical command and
// version; neither current state nor this read grants impersonation authority.
func (s *Service) readResultActivation(ctx context.Context, tenant identity.TenantID, grantID impersonation.GrantID) (*retainedResultActivation, error) {
	var row retainedResultActivation
	a := &row.bindings
	var command, actor, target, policyVersion, targetVersion, parentVersion, status string
	var approval, approver *string
	var digest, rawScope []byte
	var version int16
	err := s.pool.Raw().QueryRow(ctx, revocationResultActivationSQL, string(tenant), string(grantID)).Scan(&command, &approval, &actor, &target, &approver, &digest,
		&rawScope, &row.policyID, &policyVersion, &targetVersion, &a.ParentSessionID, &parentVersion, &a.StartedAt, &a.ExpiresAt, &status, &version)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return nil, nil
	}
	a.StartedAt, a.ExpiresAt = a.StartedAt.UTC(), a.ExpiresAt.UTC()
	if err != nil || !validStorageID(actor) || !validStorageID(target) || actor == target || len(digest) != 32 || version < 1 || version > 35 ||
		!storageExactTime(a.StartedAt) || !storageExactTime(a.ExpiresAt) || !validStorageID(row.policyID) {
		return nil, storageReadError(ctx)
	}
	row.digest, row.status, row.version = [32]byte(digest), impersonation.Status(status), uint64(version)
	switch row.status {
	case impersonation.StatusActive, impersonation.StatusStopped, impersonation.StatusRevoked, impersonation.StatusExpired:
	default:
		return nil, storageReadError(ctx)
	}
	if row.command, err = identity.ParseCommandID(command); err != nil || command == string(grantID) || (approval == nil) != (approver == nil) {
		return nil, storageReadError(ctx)
	}
	if approval != nil {
		if !validStorageID(*approver) {
			return nil, storageReadError(ctx)
		}
		if row.approval, err = identity.ParseCommandID(*approval); err != nil || row.approval == row.command {
			return nil, storageReadError(ctx)
		}
		row.approver = identity.UserID(*approver)
	}
	for _, item := range []struct {
		text string
		dest *uint64
	}{{policyVersion, &row.policyVersion}, {targetVersion, &a.TargetVersion}, {parentVersion, &a.ParentSessionVersion}} {
		if *item.dest, err = strconv.ParseUint(item.text, 10, 64); err != nil || *item.dest == 0 {
			return nil, storageReadError(ctx)
		}
	}
	var permissions []string
	if len(rawScope) > maximumRequestPlaintext || json.Unmarshal(rawScope, &permissions) != nil {
		return nil, storageReadError(ctx)
	}
	if a.Scope, err = impersonation.NewScope(permissions); err != nil || !slices.Equal(permissions, a.Scope.Permissions()) {
		return nil, storageReadError(ctx)
	}
	a.GrantID, a.TenantID, a.ActorID, a.TargetID = grantID, tenant, identity.UserID(actor), identity.UserID(target)
	return &row, nil
}

func (s *Service) restoreRevokedGrant(ctx context.Context, retained retainedRevokedGrant, before uint64) (impersonation.Grant, error) {
	g := retained.grant
	original, err := openRequest(ctx, s.config.Envelopes, g.tenant, g.id, g.requester, g.target, g.digest, g.payload)
	if err != nil {
		return impersonation.Grant{}, storageReadError(ctx)
	}
	history := impersonation.RevocationHistory{GrantID: g.id, Request: original.request, RequestedAt: g.requestedAt, BeforeVersion: before}
	if active := retained.active; active != nil {
		policy := original.request.Policy()
		if active.policyID != policy.ID() || active.policyVersion != policy.Version() {
			return impersonation.Grant{}, storageReadError(ctx)
		}
		bindings := active.bindings
		bindings.Policy = policy
		history.Activation = &bindings
	}
	history.Approvals, err = s.openTerminalApprovalInputs(ctx, g, original.request, retained.approvals)
	if err != nil {
		return impersonation.Grant{}, err
	}
	revoked, err := impersonation.RestoreRevokedGrant(history)
	if err != nil || !revoked.ExpiresAt().Equal(g.expiresAt) {
		return impersonation.Grant{}, storageReadError(ctx)
	}
	return revoked, nil
}
