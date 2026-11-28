package impersonation

import (
	"slices"
	"time"
)

// RevokeResult contains the original committed terminal grant. It is a native
// result, not authority to use a grant. The original Request and Approvals
// contain private reasons; only authorized readers may receive this result.
type RevokeResult struct {
	Grant Grant
}

// RevocationHistory supplies the original intent and the decisions preceding an
// already committed revoke. Approvals must be in commit order. Activation is
// required only for a previously active grant. The adapter must independently
// check the exact receipt, activation lineage, parent bounds and custody.
type RevocationHistory struct {
	GrantID       GrantID
	Request       Request
	RequestedAt   time.Time
	BeforeVersion uint64
	Approvals     []ApprovalInput
	Activation    *ActiveBindings
}

// RestoreRevokedGrant reconstructs a terminal snapshot without issuing a
// session, authorizing disclosure, or checking today's time. Revoking an
// expired grant does not rewrite its original deadline. Inputs are borrowed
// for this call only. Invalid shape or lineage yields a zero Grant.
func RestoreRevokedGrant(history RevocationHistory) (Grant, error) {
	if !validGrantID(history.GrantID) || history.RequestedAt.IsZero() || history.BeforeVersion == 0 || history.Request.Actor().user == "" {
		return Grant{}, ErrInvalidInput
	}
	policy := history.Request.Policy()
	if len(history.Approvals) > policy.RequiredApprovals() {
		return Grant{}, ErrConflict
	}
	if history.Activation != nil && !matchesRevokedActivation(history) {
		return Grant{}, ErrConflict
	}
	if policy.AllowsDirectActivation() {
		if history.BeforeVersion != 1 || history.Activation == nil || !history.Activation.StartedAt.Equal(history.RequestedAt) {
			return Grant{}, ErrConflict
		}
		return Grant{id: history.GrantID, request: history.Request, status: StatusRevoked, version: 2,
			requestedAt: history.RequestedAt.Round(0).UTC(), expiresAt: history.Activation.ExpiresAt.Round(0).UTC()}, nil
	}
	grant, err := NewPendingGrant(history.GrantID, history.Request, history.RequestedAt)
	if err != nil {
		return Grant{}, err
	}
	for _, approval := range history.Approvals {
		grant, _, err = Approve(grant, approval)
		if err != nil {
			return Grant{}, err
		}
	}
	if history.Activation != nil {
		startedAt := history.Activation.StartedAt
		if grant.status != StatusApproved || !startedAt.Before(grant.expiresAt) {
			return Grant{}, ErrConflict
		}
		for _, approval := range grant.approvals {
			if startedAt.Before(approval.at) {
				return Grant{}, ErrConflict
			}
		}
		grant.version++
	}
	if grant.version != history.BeforeVersion {
		return Grant{}, ErrConflict
	}
	grant.status = StatusRevoked
	grant.version++
	return grant, nil
}

func matchesRevokedActivation(history RevocationHistory) bool {
	a := history.Activation
	r := history.Request
	return a.GrantID == history.GrantID && a.GrantVersion == history.BeforeVersion && a.TenantID == r.Tenant() &&
		a.ActorID == r.Actor().user && a.TargetID == r.Target().User() && a.TargetVersion == r.Target().Version() &&
		a.Policy == r.Policy() && slices.Equal(a.Scope.permissions, r.Scope().permissions) &&
		validParentSessionID(a.ParentSessionID) && a.ParentSessionVersion != 0 && !a.StartedAt.Before(history.RequestedAt) &&
		a.StartedAt.Before(a.ExpiresAt) && !a.ExpiresAt.After(a.StartedAt.Add(r.Duration()))
}
