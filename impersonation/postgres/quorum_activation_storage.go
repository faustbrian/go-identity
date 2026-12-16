package impersonationpostgres

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

// The active row anchors the last ordinal, not the complete approval set. The
// caller must verify that set and its current authority in the same Work. The
// original immutable grant owns the threshold and its derived lifecycle version.
const configurableActivationInsertSQL = `INSERT INTO identity_impersonation.active_grants
 (tenant_id,grant_id,activation_command_id,approval_command_id,actor_id,target_id,approver_id,
 request_digest,scope,policy_id,policy_version,actor_version,target_version,approver_version,
 approver_authority_version,authority_namespace,parent_id,parent_version,parent_digest_key,
 parent_digest,derived_digest_key,derived_digest,started_at,expires_at,state,version)
 SELECT g.tenant_id,g.grant_id,$3,$4,g.requester_id,g.target_id,p.approver_id,
 g.request_digest,convert_from($9,'UTF8')::jsonb,$10,$11::text::numeric,$12::text::numeric,
 $13::text::numeric,$14::text::numeric,$15::text::numeric,$16,$17,$18::text::numeric,
 $19::text::bigint,$20,$21::text::bigint,$22,$23,$24,'active',g.required_approvals+2
 FROM identity_impersonation.grants g
 JOIN identity_impersonation.approvals p ON p.tenant_id=g.tenant_id AND p.grant_id=g.grant_id
  AND p.request_version=g.required_approvals
 WHERE g.tenant_id=$1 AND g.grant_id=$2 AND g.state='approved' AND g.version=g.required_approvals+1
 AND g.required_approvals=$25::smallint AND g.required_approvals+2=$26::smallint
 AND g.requester_id=$5 AND g.target_id=$6 AND g.request_digest=$8
 AND p.command_id=$4 AND p.requester_id=g.requester_id AND p.target_id=g.target_id
 AND p.request_digest=g.request_digest AND p.approver_id=$7
 AND p.approver_id<>g.requester_id AND p.approver_id<>g.target_id
 AND g.requested_at<=p.decided_at AND p.decided_at<=$23 AND g.expires_at>$23
 AND $3<>g.grant_id AND $3<>p.command_id
 ON CONFLICT DO NOTHING`

// Keep the active row even if its retained original or last decision is absent:
// those mismatches must fail decoding, not look like an unrecognized credential.
// The primary-key grant join and unique request ordinal bound this to one row.
const configurableActivationSelectSQL = `SELECT
 a.tenant_id,a.grant_id,a.activation_command_id,a.approval_command_id,
 a.actor_id,a.target_id,a.approver_id,a.request_digest,a.scope,a.policy_id,a.policy_version::text,
 a.actor_version::text,a.target_version::text,a.approver_version::text,a.approver_authority_version::text,
 a.authority_namespace,a.parent_id,a.parent_version::text,a.parent_digest_key::text,a.parent_digest,
 a.derived_digest_key::text,a.derived_digest,a.started_at,a.expires_at,a.state,a.version,
 g.required_approvals,
 CASE WHEN g.grant_id IS NULL OR p.grant_id IS NULL THEN false ELSE
  g.requester_id=a.actor_id AND g.target_id=a.target_id AND g.request_digest=a.request_digest
  AND g.state='approved' AND g.version=g.required_approvals+1
  AND p.command_id=a.approval_command_id AND p.approver_id=a.approver_id
  AND p.requester_id=g.requester_id AND p.target_id=g.target_id AND p.request_digest=g.request_digest
  AND g.requested_at<=p.decided_at AND p.decided_at<=a.started_at AND a.started_at<g.expires_at
 END
 FROM identity_impersonation.active_grants a
 LEFT JOIN identity_impersonation.grants g ON g.tenant_id=a.tenant_id AND g.grant_id=a.grant_id
 LEFT JOIN identity_impersonation.approvals p ON p.tenant_id=g.tenant_id AND p.grant_id=g.grant_id
  AND p.request_version=g.required_approvals
 WHERE a.tenant_id=$1 AND a.derived_digest_key=$2::text::bigint AND a.derived_digest=$3`

func insertConfigurableActivation(ctx context.Context, w kernel.Work, row activationRecord) error {
	if ctx == nil || !validConfigurableActivation(row) || row.status != impersonation.StatusActive {
		return invalidStorageInput()
	}
	binding, err := w.Scope()
	if err != nil {
		return err
	}
	if _, _, err := activationRecoveryQuery(binding); err != nil {
		return err
	}
	if binding.TenantID != row.tenant || binding.RecordID != string(row.grantID) || binding.CommandID != row.commandID || identity.UserID(binding.ActorID) != row.actor || binding.UserID != row.target || binding.PolicyID != row.policy.ID() || binding.PolicyVersion != row.policy.Version() {
		return impersonation.ErrConflict
	}
	args := append(activationInsertArgs(row), countArgument(row.policy.RequiredApprovals()), versionArgument(row.version))
	count, err := w.Exec(ctx, configurableActivationInsertSQL, args...)
	if err != nil {
		return err
	}
	if count != 1 {
		return impersonation.ErrConflict
	}
	return nil
}

// This uncached snapshot includes historical terminal effects, not authority.
// Online use must revalidate the complete approval set, parent and lifecycle.
func readConfigurableActivation(ctx context.Context, pool *database.Pool, tenant identity.TenantID, digest session.TokenDigest) (activationRecord, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil || !validStorageID(string(tenant)) || digest.KeyVersion == 0 {
		return activationRecord{}, invalidStorageInput()
	}
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	rows, err := pool.Raw().Query(bounded, configurableActivationSelectSQL, string(tenant), strconv.FormatUint(uint64(digest.KeyVersion), 10), digest.Sum[:])
	if err != nil {
		return activationRecord{}, storageReadError(bounded)
	}
	row, err := decodeConfigurableActivation(bounded, rows)
	if err != nil {
		return activationRecord{}, err
	}
	if row.tenant != tenant || row.derivedDigest != digest {
		return activationRecord{}, identity.UnavailableError{}
	}
	return row, nil
}

func decodeConfigurableActivation(ctx context.Context, rows storedGrantRows) (activationRecord, error) {
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil || ctx.Err() != nil {
			return activationRecord{}, storageReadError(ctx)
		}
		return activationRecord{}, identity.ForbiddenError{}
	}
	var tenant, grant, command, approval, actor, target, approver, policy, status string
	var requestDigest, scope, parentDigest, derivedDigest []byte
	var policyVersion, actorVersion, targetVersion, approverVersion, authorityVersion, parentVersion, parentKey, derivedKey string
	var version, required int16
	var anchorValid bool
	var row activationRecord
	err := rows.Scan(&tenant, &grant, &command, &approval, &actor, &target, &approver, &requestDigest, &scope, &policy, &policyVersion,
		&actorVersion, &targetVersion, &approverVersion, &authorityVersion, &row.authorityNamespace, &row.parentID, &parentVersion,
		&parentKey, &parentDigest, &derivedKey, &derivedDigest, &row.startedAt, &row.expiresAt, &status, &version, &required, &anchorValid)
	if err != nil || len(requestDigest) != 32 || len(parentDigest) != 32 || len(derivedDigest) != 32 || version < 3 || version > 35 || required < 1 || required > 32 || !anchorValid {
		return activationRecord{}, storageReadError(ctx)
	}
	row.tenant, row.grantID, row.commandID, row.approvalID = identity.TenantID(tenant), impersonation.GrantID(grant), identity.CommandID(command), identity.CommandID(approval)
	row.actor, row.target, row.approver = identity.UserID(actor), identity.UserID(target), identity.UserID(approver)
	copy(row.requestDigest[:], requestDigest)
	copy(row.parentDigest.Sum[:], parentDigest)
	copy(row.derivedDigest.Sum[:], derivedDigest)
	var permissions []string
	if json.Unmarshal(scope, &permissions) != nil {
		return activationRecord{}, storageReadError(ctx)
	}
	row.scope, err = impersonation.NewScope(permissions)
	if err != nil || !slices.Equal(permissions, row.scope.Permissions()) {
		return activationRecord{}, storageReadError(ctx)
	}
	versions := []struct {
		text string
		dest *uint64
	}{
		{actorVersion, &row.actorVersion}, {targetVersion, &row.targetVersion}, {approverVersion, &row.approverVersion},
		{authorityVersion, &row.approverAuthorityVersion}, {parentVersion, &row.parentVersion},
	}
	for _, v := range versions {
		*v.dest, err = strconv.ParseUint(v.text, 10, 64)
		if err != nil {
			return activationRecord{}, storageReadError(ctx)
		}
	}
	policyNumber, err := strconv.ParseUint(policyVersion, 10, 64)
	if err != nil {
		return activationRecord{}, storageReadError(ctx)
	}
	row.policy, err = impersonation.NewPolicyWithQuorum(policy, policyNumber, int(required))
	if err != nil {
		return activationRecord{}, storageReadError(ctx)
	}
	parentNumber, err := strconv.ParseUint(parentKey, 10, 32)
	if err != nil {
		return activationRecord{}, storageReadError(ctx)
	}
	derivedNumber, err := strconv.ParseUint(derivedKey, 10, 32)
	if err != nil {
		return activationRecord{}, storageReadError(ctx)
	}
	row.parentDigest.KeyVersion, row.derivedDigest.KeyVersion = uint32(parentNumber), uint32(derivedNumber)
	row.startedAt, row.expiresAt = row.startedAt.UTC(), row.expiresAt.UTC()
	row.version, row.status = uint64(version), impersonation.Status(status)
	if rows.Next() || rows.Err() != nil || ctx.Err() != nil || !validConfigurableActivation(row) {
		return activationRecord{}, storageReadError(ctx)
	}
	return row, nil
}

func validConfigurableActivation(row activationRecord) bool {
	required := row.policy.RequiredApprovals()
	if required < 1 || required > 32 {
		return false
	}
	// Reuse the legacy metadata invariants without changing its selected fixed
	// lifecycle. Only the copy's version is normalized; the original must match
	// the immutable grant threshold reconstructed above.
	base := row
	if row.status == impersonation.StatusActive {
		if row.version != uint64(required)+2 {
			return false
		}
		base.version = 3
	} else {
		if row.version != uint64(required)+3 {
			return false
		}
		base.version = 4
	}
	return validActivation(base)
}
