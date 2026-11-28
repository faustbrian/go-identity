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

const directIntentInsertSQL = `INSERT INTO identity_impersonation.grants
 (tenant_id,grant_id,requester_id,target_id,request_digest,encrypted_payload,requested_at,expires_at,state,version,required_approvals)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,'requested',1,0)
 ON CONFLICT DO NOTHING`

const directActivationInsertSQL = `INSERT INTO identity_impersonation.active_grants
 (tenant_id,grant_id,activation_command_id,approval_command_id,actor_id,target_id,approver_id,
 request_digest,scope,policy_id,policy_version,actor_version,target_version,approver_version,
 approver_authority_version,authority_namespace,parent_id,parent_version,parent_digest_key,
 parent_digest,derived_digest_key,derived_digest,started_at,expires_at,state,version)
 SELECT g.tenant_id,g.grant_id,$3,NULL,g.requester_id,g.target_id,NULL,
 g.request_digest,convert_from($7,'UTF8')::jsonb,$8,$9::text::numeric,$10::text::numeric,
 $11::text::numeric,NULL,NULL,$12,$13,$14::text::numeric,$15::text::bigint,
 $16,$17::text::bigint,$18,$19,$20,'active',1
 FROM identity_impersonation.grants g
 WHERE g.tenant_id=$1 AND g.grant_id=$2 AND g.required_approvals=0 AND g.state='requested' AND g.version=1
 AND g.requester_id=$4 AND g.target_id=$5 AND g.request_digest=$6
 AND g.requested_at=$19 AND g.expires_at=$20 AND $3<>g.grant_id
 ON CONFLICT DO NOTHING`

// Keep detached active rows visible so broken retained lineage fails closed
// instead of being mistaken for an unknown credential. The digest uniqueness
// and original-grant primary key bound both lookups to at most one row.
const directActivationSelectSQL = `SELECT
 a.tenant_id,a.grant_id,a.activation_command_id,a.approval_command_id,
 a.actor_id,a.target_id,a.approver_id,a.request_digest,a.scope,a.policy_id,a.policy_version::text,
 a.actor_version::text,a.target_version::text,a.approver_version::text,a.approver_authority_version::text,
 a.authority_namespace,a.parent_id,a.parent_version::text,a.parent_digest_key::text,a.parent_digest,
 a.derived_digest_key::text,a.derived_digest,a.started_at,a.expires_at,a.state,a.version,
 g.required_approvals,
 CASE WHEN g.grant_id IS NULL THEN false ELSE
  g.required_approvals=0 AND g.state='requested' AND g.version=1
  AND g.requester_id=a.actor_id AND g.target_id=a.target_id AND g.request_digest=a.request_digest
  AND g.requested_at=a.started_at AND g.expires_at=a.expires_at
  AND octet_length(g.encrypted_payload) BETWEEN 1 AND 65536
 END
 FROM identity_impersonation.active_grants a
 LEFT JOIN identity_impersonation.grants g ON g.tenant_id=a.tenant_id AND g.grant_id=a.grant_id
 WHERE a.tenant_id=$1 AND a.derived_digest_key=$2::text::bigint AND a.derived_digest=$3`

// The retained encrypted intent and active effect belong to the same original
// native start Work. Any error must abort that Work; neither row is a separate
// replay authority or an approval decision.
func insertDirectActivation(ctx context.Context, w kernel.Work, row activationRecord, encryptedIntent []byte) error {
	if ctx == nil || !validDirectActivation(row) || row.status != impersonation.StatusActive || len(encryptedIntent) == 0 || len(encryptedIntent) > maxStoredPayloadBytes {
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
	intent := grantRecord{
		tenant: row.tenant, id: row.grantID, requester: row.actor, target: row.target,
		digest: row.requestDigest, payload: encryptedIntent, requestedAt: row.startedAt, expiresAt: row.expiresAt, version: 1,
	}
	count, err := w.Exec(ctx, directIntentInsertSQL, grantInsertArgs(intent)...)
	if err != nil {
		return err
	}
	if count != 1 {
		return impersonation.ErrConflict
	}
	count, err = w.Exec(ctx, directActivationInsertSQL, directActivationInsertArgs(row)...)
	if err != nil {
		return err
	}
	if count != 1 {
		return impersonation.ErrConflict
	}
	return nil
}

func directActivationInsertArgs(row activationRecord) []any {
	// Permissions is an immutable []string projection and always encodable.
	scope, _ := json.Marshal(row.scope.Permissions())
	return []any{
		string(row.tenant), string(row.grantID), string(row.commandID), string(row.actor), string(row.target), row.requestDigest[:], scope,
		row.policy.ID(), strconv.FormatUint(row.policy.Version(), 10), strconv.FormatUint(row.actorVersion, 10), strconv.FormatUint(row.targetVersion, 10),
		row.authorityNamespace, row.parentID, strconv.FormatUint(row.parentVersion, 10), strconv.FormatUint(uint64(row.parentDigest.KeyVersion), 10), row.parentDigest.Sum[:],
		strconv.FormatUint(uint64(row.derivedDigest.KeyVersion), 10), row.derivedDigest.Sum[:], row.startedAt, row.expiresAt,
	}
}

// This primary snapshot retains terminal history, not authorization. Current
// authority and original-parent checks remain the caller's responsibility.
func readDirectActivation(ctx context.Context, pool *database.Pool, tenant identity.TenantID, digest session.TokenDigest) (activationRecord, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil || !validStorageID(string(tenant)) || digest.KeyVersion == 0 {
		return activationRecord{}, invalidStorageInput()
	}
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	rows, err := pool.Raw().Query(bounded, directActivationSelectSQL, string(tenant), strconv.FormatUint(uint64(digest.KeyVersion), 10), digest.Sum[:])
	if err != nil {
		return activationRecord{}, storageReadError(bounded)
	}
	row, err := decodeDirectActivation(bounded, rows)
	if err != nil {
		return activationRecord{}, err
	}
	if row.tenant != tenant || row.derivedDigest != digest {
		return activationRecord{}, identity.UnavailableError{}
	}
	return row, nil
}

func decodeDirectActivation(ctx context.Context, rows storedGrantRows) (activationRecord, error) {
	defer rows.Close()
	if ctx == nil {
		return activationRecord{}, invalidStorageInput()
	}
	if !rows.Next() {
		if rows.Err() != nil || ctx.Err() != nil {
			return activationRecord{}, storageReadError(ctx)
		}
		return activationRecord{}, identity.ForbiddenError{}
	}
	var tenant, grant, command, actor, target, policy, status string
	var approval, approver, approverVersion, authorityVersion *string
	var requestDigest, scope, parentDigest, derivedDigest []byte
	var policyVersion, actorVersion, targetVersion, parentVersion, parentKey, derivedKey string
	var version, required int16
	var anchorValid bool
	var row activationRecord
	err := rows.Scan(&tenant, &grant, &command, &approval, &actor, &target, &approver, &requestDigest, &scope, &policy, &policyVersion,
		&actorVersion, &targetVersion, &approverVersion, &authorityVersion, &row.authorityNamespace, &row.parentID, &parentVersion,
		&parentKey, &parentDigest, &derivedKey, &derivedDigest, &row.startedAt, &row.expiresAt, &status, &version, &required, &anchorValid)
	if err != nil || approval != nil || approver != nil || approverVersion != nil || authorityVersion != nil || required != 0 || !anchorValid || len(requestDigest) != 32 || len(parentDigest) != 32 || len(derivedDigest) != 32 || version < 1 || version > 2 {
		return activationRecord{}, storageReadError(ctx)
	}
	row.tenant, row.grantID, row.commandID = identity.TenantID(tenant), impersonation.GrantID(grant), identity.CommandID(command)
	row.actor, row.target = identity.UserID(actor), identity.UserID(target)
	copy(row.requestDigest[:], requestDigest)
	copy(row.parentDigest.Sum[:], parentDigest)
	copy(row.derivedDigest.Sum[:], derivedDigest)
	var permissions []string
	if len(scope) > maxStoredPayloadBytes || json.Unmarshal(scope, &permissions) != nil {
		return activationRecord{}, storageReadError(ctx)
	}
	row.scope, err = impersonation.NewScope(permissions)
	if err != nil || !slices.Equal(permissions, row.scope.Permissions()) {
		return activationRecord{}, storageReadError(ctx)
	}
	for _, value := range []struct {
		text        string
		destination *uint64
	}{{actorVersion, &row.actorVersion}, {targetVersion, &row.targetVersion}, {parentVersion, &row.parentVersion}} {
		*value.destination, err = strconv.ParseUint(value.text, 10, 64)
		if err != nil {
			return activationRecord{}, storageReadError(ctx)
		}
	}
	policyNumber, err := strconv.ParseUint(policyVersion, 10, 64)
	if err != nil {
		return activationRecord{}, storageReadError(ctx)
	}
	row.policy, err = impersonation.NewPolicyWithoutApproval(policy, policyNumber)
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
	if rows.Next() || rows.Err() != nil || ctx.Err() != nil || !validDirectActivation(row) {
		return activationRecord{}, storageReadError(ctx)
	}
	return row, nil
}

// Direct state is deliberately validated separately: normalizing it into a
// positive-approval record would invent reviewer evidence and weaken that
// profile's requirement. Shared opaque IDs and exact storage times stay shared.
func validDirectActivation(row activationRecord) bool {
	_, commandErr := identity.ParseCommandID(string(row.commandID))
	policy, policyErr := impersonation.NewPolicyWithoutApproval(row.policy.ID(), row.policy.Version())
	permissions := row.scope.Permissions()
	canonicalScope, scopeErr := impersonation.NewScope(permissions)
	if commandErr != nil || policyErr != nil || row.policy != policy || scopeErr != nil || !slices.Equal(permissions, canonicalScope.Permissions()) || !validStoredGrantKey(row.tenant, row.grantID) {
		return false
	}
	if row.approvalID != "" || row.approver != "" || row.approverVersion != 0 || row.approverAuthorityVersion != 0 || string(row.commandID) == string(row.grantID) {
		return false
	}
	if !validStorageID(string(row.actor)) || !validStorageID(string(row.target)) || row.actor == row.target || !validStorageID(row.authorityNamespace) {
		return false
	}
	if row.actorVersion == 0 || row.targetVersion == 0 || row.parentVersion == 0 || row.parentDigest.KeyVersion == 0 || row.derivedDigest.KeyVersion == 0 || len(row.parentID) == 0 || len(row.parentID) > 128 {
		return false
	}
	for i := range len(row.parentID) {
		if row.parentID[i] < 0x21 || row.parentID[i] > 0x7e {
			return false
		}
	}
	if !storageExactTime(row.startedAt) || !storageExactTime(row.expiresAt) || !row.expiresAt.After(row.startedAt) || row.expiresAt.Sub(row.startedAt) > impersonation.MaximumDuration {
		return false
	}
	return row.status == impersonation.StatusActive && row.version == 1 || (row.status == impersonation.StatusStopped || row.status == impersonation.StatusRevoked || row.status == impersonation.StatusExpired) && row.version == 2
}
