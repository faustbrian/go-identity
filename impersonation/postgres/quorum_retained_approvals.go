package impersonationpostgres

import (
	"bytes"
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const configurableRetainedApprovalsSQL = `SELECT command_id,approver_id,encrypted_payload,decided_at,request_version,
 requester_id,target_id,request_digest
 FROM identity_impersonation.approvals WHERE tenant_id=$1 AND grant_id=$2
 ORDER BY request_version LIMIT 33`

func decodeConfigurableRetainedApprovals(ctx context.Context, rows storedGrantRows, g configurableGrantRecord) ([]approvalRecord, error) {
	if g.requiredApprovals < 2 || g.requiredApprovals > 32 || g.status != impersonation.StatusApproved ||
		g.version != uint64(g.requiredApprovals)+1 {
		rows.Close()
		return nil, identity.ForbiddenError{}
	}
	return decodeRetainedApprovalCount(ctx, rows, g.grantRecord, g.requiredApprovals)
}

func decodeRetainedApprovalCount(ctx context.Context, rows storedGrantRows, g grantRecord, count int) ([]approvalRecord, error) {
	defer rows.Close()
	decisions := make([]approvalRecord, 0, count)
	users := make(map[identity.UserID]struct{}, count)
	commands := make(map[identity.CommandID]struct{}, count)
	for rows.Next() {
		var record approvalRecord
		var command, approver, requester, target string
		var digest []byte
		var ordinal int16
		if err := rows.Scan(&command, &approver, &record.payload, &record.decidedAt, &ordinal, &requester, &target, &digest); err != nil {
			return nil, storageReadError(ctx)
		}
		id, err := identity.ParseCommandID(command)
		record.decidedAt = record.decidedAt.UTC()
		user := identity.UserID(approver)
		if err != nil || string(id) == string(g.id) || !validStorageID(approver) || user == g.requester || user == g.target ||
			requester != string(g.requester) || target != string(g.target) || !bytes.Equal(digest, g.digest[:]) ||
			ordinal != int16(len(decisions)+1) || len(decisions) == count ||
			len(record.payload) == 0 || len(record.payload) > maximumCustodyEnvelope || !storageExactTime(record.decidedAt) ||
			record.decidedAt.Before(g.requestedAt) || !record.decidedAt.Before(g.expiresAt) {
			return nil, identity.UnavailableError{}
		}
		if _, duplicate := users[user]; duplicate {
			return nil, identity.UnavailableError{}
		}
		if _, duplicate := commands[id]; duplicate {
			return nil, identity.UnavailableError{}
		}
		users[user], commands[id] = struct{}{}, struct{}{}
		record.commandID, record.approver = id, user
		decisions = append(decisions, record)
	}
	if rows.Err() != nil || ctx.Err() != nil {
		return nil, storageReadError(ctx)
	}
	if len(decisions) != count {
		return nil, identity.UnavailableError{}
	}
	return decisions, nil
}

type retainedQuorum struct {
	records      []approvalRecord
	participants []approvalParticipant
}

func (s *Service) observeRetainedQuorum(ctx context.Context, g configurableGrantRecord) (retainedQuorum, []impersonation.Reason, error) {
	rows, err := s.pool.Raw().Query(ctx, configurableRetainedApprovalsSQL, string(g.tenant), string(g.id))
	if err != nil {
		return retainedQuorum{}, nil, storageReadError(ctx)
	}
	records, err := decodeConfigurableRetainedApprovals(ctx, rows, g)
	if err != nil {
		return retainedQuorum{}, nil, err
	}
	reasons := make([]impersonation.Reason, len(records))
	members := make([]approvalParticipant, len(records))
	for i, record := range records {
		reason, epoch, err := openActivationApproval(ctx, s.config.Envelopes, g.grantRecord, record)
		if err != nil || epoch.namespace != s.config.Session.Profile.PolicyNamespace {
			return retainedQuorum{}, nil, identity.ForbiddenError{}
		}
		members[i] = approvalParticipant{
			user:  identity.User{ID: record.approver, TenantID: g.tenant, Status: identity.StatusActive, Version: epoch.userVersion},
			epoch: epoch,
		}
		reasons[i] = reason
	}
	return retainedQuorum{records: records, participants: members}, reasons, nil
}

func (q retainedQuorum) authorize(ctx context.Context, s *Service, grant grantRecord, scope impersonation.Scope) error {
	for _, review := range q.records {
		binding := s.binding(approveAction, review.commandID, grant.id, grant.tenant, review.approver, grant.target)
		if err := s.authorize(ctx, binding, scope); err != nil {
			return err
		}
	}
	return nil
}

func (q retainedQuorum) admissions() []kernel.ImpersonationApproverAdmission {
	set := make([]kernel.ImpersonationApproverAdmission, len(q.records))
	for i, review := range q.records {
		member := q.participants[i]
		set[i] = kernel.ImpersonationApproverAdmission{ApprovalCommandID: review.commandID, User: member.user, Authorization: member.admission()}
	}
	return set
}

func sameRetainedReviews(a, b []approvalRecord) bool {
	if len(a) != len(b) {
		return false
	}
	for i, left := range a {
		right := b[i]
		if left.commandID != right.commandID || left.approver != right.approver ||
			!left.decidedAt.Equal(right.decidedAt) || !bytes.Equal(left.payload, right.payload) {
			return false
		}
	}
	return true
}

func reconstructQuorumGrant(g configurableGrantRecord, original impersonation.Request, reviews retainedQuorum, reasons []impersonation.Reason, startID identity.CommandID) (impersonation.Grant, error) {
	current, err := impersonation.NewPendingGrant(g.id, original, g.requestedAt)
	if err != nil || !current.ExpiresAt().Equal(g.expiresAt) ||
		original.Policy().RequiredApprovals() != g.requiredApprovals || len(reviews.records) != g.requiredApprovals ||
		len(reasons) != len(reviews.records) {
		return impersonation.Grant{}, identity.UnavailableError{}
	}
	for i, record := range reviews.records {
		if record.commandID == startID {
			return impersonation.Grant{}, impersonation.ErrInvalidInput
		}
		reviewer, err := impersonation.NewActor(g.tenant, record.approver)
		if err != nil {
			return impersonation.Grant{}, identity.ForbiddenError{}
		}
		current, _, err = impersonation.Approve(current, impersonation.ApprovalInput{GrantID: g.id,
			ExpectedVersion: current.Version(), Request: original, Approver: reviewer, Reason: reasons[i], At: record.decidedAt})
		if err != nil {
			return impersonation.Grant{}, identity.ForbiddenError{}
		}
	}
	if current.Status() != impersonation.StatusApproved || current.Version() != g.version {
		return impersonation.Grant{}, identity.ForbiddenError{}
	}
	return current, nil
}

func configurableStartLifecycle(before uint64) kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "impersonation.started.v1", BeforeVersion: before, AfterVersion: before + 1}
}
