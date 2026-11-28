package impersonation

import "time"

// DenyResult contains the original committed denied grant, not authority to
// impersonate. Its Request and Approvals retain private reasons and require
// separately authorized disclosure by the adapter.
type DenyResult struct {
	Grant Grant
}

// DenialHistory supplies the original request and exact partial decisions
// preceding a committed denial. Approvals must retain their commit order and
// pending versions. The adapter must verify the receipt and protected custody;
// this history does not establish authentication or disclosure authority.
type DenialHistory struct {
	GrantID       GrantID
	Request       Request
	RequestedAt   time.Time
	DeniedAt      time.Time
	BeforeVersion uint64
	Approvals     []ApprovalInput
}

// RestoreDeniedGrant reconstructs a terminal denied snapshot without reading
// today's clock or authorizing disclosure. Only positive-quorum requests still
// pending below quorum can be denied, within their original decision deadline.
// Inputs are borrowed for this call; errors return a zero Grant.
func RestoreDeniedGrant(history DenialHistory) (Grant, error) {
	if history.BeforeVersion == 0 || history.DeniedAt.IsZero() {
		return Grant{}, ErrInvalidInput
	}
	grant, err := NewPendingGrant(history.GrantID, history.Request, history.RequestedAt)
	if err != nil {
		return Grant{}, err
	}
	if len(history.Approvals) >= history.Request.Policy().RequiredApprovals() {
		return Grant{}, ErrConflict
	}
	if history.DeniedAt.Before(grant.requestedAt) {
		return Grant{}, ErrInvalidInput
	}
	if !history.DeniedAt.Before(grant.expiresAt) {
		return Grant{}, ErrExpired
	}
	for _, approval := range history.Approvals {
		grant, _, err = Approve(grant, approval)
		if err != nil {
			return Grant{}, err
		}
	}
	if grant.status != StatusPendingApproval || grant.version != history.BeforeVersion {
		return Grant{}, ErrConflict
	}
	// The native denial writer fences time only by the original request and
	// deadline. Retained versions, not wall-clock ordering, bind prior decisions.
	grant.status = StatusDenied
	grant.version++
	return grant, nil
}
