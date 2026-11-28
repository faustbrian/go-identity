package impersonationpostgres

import (
	"bytes"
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
	active    *retainedRevokedActivation
	approvals []approvalRecord
}

type retainedRevokedActivation struct {
	bindings      impersonation.ActiveBindings
	policyID      string
	policyVersion uint64
	command       identity.CommandID
	approval      identity.CommandID
	approver      identity.UserID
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
	if err != nil || !validStorageID(requester) || requester == string(b.UserID) || len(digest) != 32 || !storageExactTime(revokedAt.UTC()) {
		return zero, storageReadError(ctx)
	}
	g := grantRecord{tenant: b.TenantID, id: impersonation.GrantID(b.RecordID), requester: identity.UserID(requester), target: b.UserID, digest: [32]byte(digest)}
	err = s.pool.Raw().QueryRow(ctx, grantRequestOriginalSQL, string(g.tenant), string(g.id), requester, string(g.target)).
		Scan(&digest, &g.payload, &g.requestedAt, &g.expiresAt)
	g.requestedAt, g.expiresAt = g.requestedAt.UTC(), g.expiresAt.UTC()
	if err != nil || !bytes.Equal(digest, g.digest[:]) || !validGrantIntent(g) || !g.requestedAt.Before(g.expiresAt) || revokedAt.Before(g.requestedAt) {
		return zero, storageReadError(ctx)
	}
	active, err := s.readRevokedActivation(ctx, b, g, lifecycle)
	if err != nil {
		return zero, err
	}

	// The immutable predecessor advances once for each decision and once
	// more for an approved activation. A direct activation starts at v1.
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
		rows, err := s.pool.Raw().Query(ctx, configurableRetainedApprovalsSQL, string(g.tenant), string(g.id))
		if err != nil {
			return zero, storageReadError(ctx)
		}
		approvals, err = decodeRetainedApprovalCount(ctx, rows, g, count)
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

func (s *Service) readRevokedActivation(ctx context.Context, b identity.CommandBinding, g grantRecord, lifecycle kernel.LifecyclePlan) (*retainedRevokedActivation, error) {
	var row retainedRevokedActivation
	a := &row.bindings
	var command, actor, target, policyVersion, targetVersion, parentVersion, status string
	var approval, approver *string
	var digest, rawScope []byte
	var version int16
	err := s.pool.Raw().QueryRow(ctx, revocationResultActivationSQL, string(g.tenant), string(g.id)).Scan(&command, &approval, &actor, &target, &approver, &digest,
		&rawScope, &row.policyID, &policyVersion, &targetVersion, &a.ParentSessionID, &parentVersion, &a.StartedAt, &a.ExpiresAt, &status, &version)
	if errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		return nil, nil
	}
	a.StartedAt, a.ExpiresAt = a.StartedAt.UTC(), a.ExpiresAt.UTC()
	if err != nil || actor != string(g.requester) || target != string(g.target) || !bytes.Equal(digest, g.digest[:]) ||
		impersonation.Status(status) != impersonation.StatusRevoked || int64(version) != int64(lifecycle.AfterVersion) ||
		!storageExactTime(a.StartedAt) || !storageExactTime(a.ExpiresAt) || !validStorageID(row.policyID) {
		return nil, storageReadError(ctx)
	}
	if row.command, err = identity.ParseCommandID(command); err != nil || command == string(g.id) || row.command == b.CommandID {
		return nil, storageReadError(ctx)
	}
	if lifecycle.BeforeVersion == 1 {
		if approval != nil || approver != nil {
			return nil, storageReadError(ctx)
		}
	} else {
		if lifecycle.BeforeVersion < 3 || approval == nil || approver == nil || !validStorageID(*approver) {
			return nil, storageReadError(ctx)
		}
		if row.approval, err = identity.ParseCommandID(*approval); err != nil || row.approval == row.command || row.approval == b.CommandID {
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
	a.GrantID, a.GrantVersion, a.TenantID, a.ActorID, a.TargetID = g.id, lifecycle.BeforeVersion, g.tenant, g.requester, g.target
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
	for i, approval := range retained.approvals {
		actor, err := impersonation.NewActor(g.tenant, approval.approver)
		if err != nil {
			return impersonation.Grant{}, storageReadError(ctx)
		}
		reason, err := openRevocationApprovalReason(ctx, s.config.Envelopes, g, approval)
		if err != nil {
			return impersonation.Grant{}, storageReadError(ctx)
		}
		history.Approvals = append(history.Approvals, impersonation.ApprovalInput{GrantID: g.id, ExpectedVersion: uint64(i + 1),
			Request: original.request, Approver: actor, Reason: reason, At: approval.decidedAt})
	}
	revoked, err := impersonation.RestoreRevokedGrant(history)
	if err != nil || !revoked.ExpiresAt().Equal(g.expiresAt) {
		return impersonation.Grant{}, storageReadError(ctx)
	}
	return revoked, nil
}
