package impersonationpostgres

import (
	"context"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

type erasedReasonError struct{}

func (erasedReasonError) Error() string { return "impersonation reasons unavailable" }
func (erasedReasonError) Unwrap() error { return identity.UnavailableError{} }

var errReasonErased error = erasedReasonError{}

// Safe projection is retained only when authenticated original custody is
// erased. It does not reconstruct a valid-looking replacement reason or Grant.
const erasedRequestMetadataSQL = `SELECT e.request_digest,e.scope,e.policy_id,e.policy_version::text,e.required_approvals,g.requested_at,g.expires_at
 FROM identity_impersonation.reason_erasures e
 JOIN identity_impersonation.grants g USING(tenant_id,grant_id,requester_id,target_id,request_digest)
 WHERE e.tenant_id=$1 AND e.grant_id=$2 AND e.requester_id=$3 AND e.target_id=$4
 AND octet_length(g.encrypted_payload)=0 AND g.required_approvals=e.required_approvals`

type erasedRequestMetadata struct {
	digest                 [32]byte
	scope                  impersonation.Scope
	required               int
	requestedAt, expiresAt time.Time
}

func (s *Service) readErasedRequestMetadata(ctx context.Context, b identity.CommandBinding, requester identity.UserID) (erasedRequestMetadata, error) {
	var m erasedRequestMetadata
	var digest []byte
	var permissions []string
	var policyID, policyVersion string
	var required int16
	err := s.pool.Raw().QueryRow(ctx, erasedRequestMetadataSQL, string(b.TenantID), b.RecordID, string(requester), string(b.UserID)).Scan(
		&digest, &permissions, &policyID, &policyVersion, &required, &m.requestedAt, &m.expiresAt)
	version, versionErr := strconv.ParseUint(policyVersion, 10, 64)
	scope, scopeErr := impersonation.NewScope(permissions)
	m.requestedAt, m.expiresAt = m.requestedAt.UTC(), m.expiresAt.UTC()
	if err != nil || len(digest) != 32 || versionErr != nil || version != b.PolicyVersion || policyID != b.PolicyID ||
		required < 0 || required > 32 || scopeErr != nil || !slices.Equal(permissions, scope.Permissions()) ||
		!storageExactTime(m.requestedAt) || !storageExactTime(m.expiresAt) || !m.expiresAt.After(m.requestedAt) ||
		required > 0 && m.expiresAt.Sub(m.requestedAt) != impersonation.ApprovalLifetime {
		return erasedRequestMetadata{}, storageReadError(ctx)
	}
	copy(m.digest[:], digest)
	m.scope, m.required = scope, int(required)
	return m, nil
}

func (s *Service) projectErasedApprovalQuorum(ctx context.Context, auth Authentication, receipt identity.CommandResult, anchor historicalApprovalPrefix, ordinal int16) (impersonation.ApproveResult, identity.CommandResult, error) {
	var zero impersonation.ApproveResult
	b := receipt.Binding
	m, err := s.readErasedRequestMetadata(ctx, b, anchor.requester)
	if err != nil || m.digest != anchor.digest || ordinal < 1 || int(ordinal) > m.required {
		return zero, receipt, storageReadError(ctx)
	}
	decisions := anchor.approvals
	if m.required > 1 {
		prefix, err := s.readApprovalMetadata(ctx, b, ordinal, approvalResultPrefixSQL,
			string(b.TenantID), b.RecordID, string(b.UserID), ordinal)
		if err != nil || prefix.requester != anchor.requester || prefix.digest != anchor.digest ||
			prefix.approvals[ordinal-1] != decisions[0] {
			return zero, receipt, storageReadError(ctx)
		}
		decisions = prefix.approvals
	}
	// This reason-free projection enforces NewApprovalQuorum's same retained
	// prefix invariants without inventing a Request merely to satisfy its type.
	seen := make(map[identity.UserID]struct{}, len(decisions))
	for _, decision := range decisions {
		_, duplicate := seen[decision.ApproverID]
		if _, err := impersonation.NewActor(b.TenantID, decision.ApproverID); err != nil || duplicate ||
			decision.ApproverID == anchor.requester || decision.ApproverID == b.UserID ||
			decision.DecidedAt.Before(m.requestedAt) || !decision.DecidedAt.Before(m.expiresAt) {
			return zero, receipt, storageReadError(ctx)
		}
		seen[decision.ApproverID] = struct{}{}
	}
	status := impersonation.StatusPendingApproval
	if len(decisions) == m.required {
		status = impersonation.StatusApproved
	}
	quorum := impersonation.QuorumResult{GrantID: impersonation.GrantID(b.RecordID), RequiredApprovals: m.required,
		Approvals: slices.Clone(decisions), Status: status, Version: uint64(len(decisions) + 1)}
	if quorum.Version != receipt.Feature.AfterVersion {
		return zero, receipt, storageReadError(ctx)
	}
	current := s.binding(approveAction, b.CommandID, quorum.GrantID, b.TenantID, identity.UserID(b.ActorID), b.UserID)
	if err := s.authorize(ctx, current, m.scope); err != nil {
		return zero, identity.CommandResult{}, err
	}
	if err := s.requireActor(ctx, auth, b); err != nil {
		return zero, identity.CommandResult{}, err
	}
	if ctx.Err() != nil {
		return zero, receipt, ctx.Err()
	}
	return impersonation.ApproveResult{Quorum: quorum}, receipt, nil
}
