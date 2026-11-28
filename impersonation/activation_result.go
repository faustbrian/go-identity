package impersonation

import (
	"slices"
	"time"
)

// ActivationHistory supplies immutable original intent, ordered decisions and
// already issued child metadata. The adapter must verify the exact durable
// command, protected custody, and original parent lifetime independently.
// This history contains private reasons and is not authentication evidence.
type ActivationHistory struct {
	Request     Request
	RequestedAt time.Time
	Approvals   []ApprovalInput
	Activation  ActiveBindings
}

// StartResult contains the original active Grant and historical child metadata.
// Session is not a credential, fresh issuance or authority to use the grant.
// Grant retains private reasons and requires independently authorized disclosure.
type StartResult struct {
	Grant   Grant
	Session ActiveSession
}

// StopResult contains the original stopped grant, not a parent-session
// observation or permission to resume it. Its retained reasons are private.
type StopResult struct {
	Grant Grant
}

// RestoreStartedGrant reconstructs the original active snapshot without
// authenticating, issuing credentials, reading today's clock, or inventing a
// parent expiry. Direct grants keep their bounded issued expiry; approved
// grants keep their original decision deadline. Inputs are borrowed only for
// this call. Invalid or mismatched evidence returns a zero StartResult.
func RestoreStartedGrant(history ActivationHistory) (StartResult, error) {
	a := history.Activation
	r := history.Request
	if r.Actor().user == "" || !validGrantID(a.GrantID) || history.RequestedAt.IsZero() ||
		a.StartedAt.IsZero() || a.ExpiresAt.IsZero() || !validParentSessionID(a.ParentSessionID) || a.ParentSessionVersion == 0 {
		return StartResult{}, ErrInvalidInput
	}
	if a.TenantID != r.Tenant() || a.ActorID != r.Actor().user || a.TargetID != r.Target().User() ||
		a.TargetVersion != r.Target().Version() || a.Policy != r.Policy() || !slices.Equal(a.Scope.permissions, r.Scope().permissions) {
		return StartResult{}, ErrConflict
	}
	if a.StartedAt.Before(history.RequestedAt) || !a.StartedAt.Before(a.ExpiresAt) || a.ExpiresAt.After(a.StartedAt.Add(r.Duration())) {
		return StartResult{}, ErrInvalidInput
	}
	a.StartedAt, a.ExpiresAt = a.StartedAt.Round(0).UTC(), a.ExpiresAt.Round(0).UTC()
	if r.Policy().AllowsDirectActivation() {
		if len(history.Approvals) != 0 || a.GrantVersion != 1 || !a.StartedAt.Equal(history.RequestedAt) {
			return StartResult{}, ErrConflict
		}
		grant := Grant{id: a.GrantID, request: r, status: StatusActive, version: 1,
			requestedAt: history.RequestedAt.Round(0).UTC(), expiresAt: a.ExpiresAt}
		return StartResult{Grant: grant, Session: ActiveSession{bindings: a}}, nil
	}
	required := r.Policy().RequiredApprovals()
	if required < 1 || required > 32 || len(history.Approvals) != required || a.GrantVersion != uint64(required)+2 {
		return StartResult{}, ErrConflict
	}
	grant, err := NewPendingGrant(a.GrantID, r, history.RequestedAt)
	if err != nil {
		return StartResult{}, err
	}
	for _, approval := range history.Approvals {
		grant, _, err = Approve(grant, approval)
		if err != nil {
			return StartResult{}, err
		}
		if a.StartedAt.Before(approval.At) {
			return StartResult{}, ErrInvalidInput
		}
	}
	if grant.status != StatusApproved || grant.version+1 != a.GrantVersion {
		return StartResult{}, ErrConflict
	}
	if !a.StartedAt.Before(grant.expiresAt) {
		return StartResult{}, ErrExpired
	}
	grant.status = StatusActive
	grant.version++
	return StartResult{Grant: grant, Session: ActiveSession{bindings: a}}, nil
}

// RestoreStoppedGrant reconstructs the original one-version terminal transition
// from a valid historical activation. stoppedAt must lie in the issued child's
// half-open lifetime, regardless of the original grant's decision deadline.
// No credential, parent observation or access authority is created; malformed
// history or time returns a zero StopResult.
func RestoreStoppedGrant(history ActivationHistory, stoppedAt time.Time) (StopResult, error) {
	started, err := RestoreStartedGrant(history)
	if err != nil {
		return StopResult{}, err
	}
	a := started.Session.bindings
	if stoppedAt.IsZero() || stoppedAt.Before(a.StartedAt) {
		return StopResult{}, ErrInvalidInput
	}
	if !stoppedAt.Before(a.ExpiresAt) {
		return StopResult{}, ErrExpired
	}
	grant := started.Grant
	grant.status = StatusStopped
	grant.version++
	return StopResult{Grant: grant}, nil
}
