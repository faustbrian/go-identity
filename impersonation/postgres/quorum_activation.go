package impersonationpostgres

import (
	"context"
	"errors"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

func (s *Service) prepareConfigurableStart(ctx context.Context, input StartInput) (PreparedActivation, error) {
	required := s.config.Policy.RequiredApprovals()
	if ctx == nil || s.activation == nil || input.ExpectedVersion != policyApprovals(s.config.Policy)+1 ||
		string(input.CommandID) == string(input.GrantID) {
		return PreparedActivation{}, impersonation.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(input.CommandID)); err != nil {
		return PreparedActivation{}, impersonation.ErrInvalidInput
	}
	if _, err := identity.ParseCommandID(string(input.GrantID)); err != nil {
		return PreparedActivation{}, impersonation.ErrInvalidInput
	}
	bounded, stop := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer stop()
	actor, err := authenticateActor(bounded, s.sessions, s.config.Session, s.config.CSRFKey, input.Authentication)
	if err != nil {
		return PreparedActivation{}, err
	}
	spec, err := actor.observed.Session.Bindings()
	if err != nil {
		return PreparedActivation{}, identity.ForbiddenError{}
	}
	g, err := observeConfigurableGrant(bounded, s.pool, spec.TenantID, input.GrantID)
	if errors.Is(err, impersonation.ErrConflict) {
		return PreparedActivation{}, identity.ForbiddenError{}
	}
	if err != nil {
		return PreparedActivation{}, err
	}
	if g.requester != spec.UserID || g.status != impersonation.StatusApproved ||
		g.version != input.ExpectedVersion || g.requiredApprovals != required {
		return PreparedActivation{}, identity.ForbiddenError{}
	}
	original, err := openRequest(bounded, s.config.Envelopes, g.tenant, g.id, g.requester, g.target, g.digest, g.payload)
	if err != nil || original.request.Policy() != s.config.Policy {
		return PreparedActivation{}, identity.ForbiddenError{}
	}
	b := s.binding(startAction, input.CommandID, g.id, g.tenant, g.requester, g.target)
	scope := original.request.Scope()
	if err := s.authorize(bounded, b, scope); err != nil {
		return PreparedActivation{}, err
	}
	reviews, reasons, err := s.observeRetainedQuorum(bounded, g)
	if err != nil {
		return PreparedActivation{}, err
	}
	if err := reviews.authorize(bounded, s, g.grantRecord, scope); err != nil {
		return PreparedActivation{}, err
	}
	approved, err := reconstructQuorumGrant(g, original.request, reviews, reasons, input.CommandID)
	if err != nil {
		return PreparedActivation{}, err
	}
	last := len(reviews.records) - 1
	p := &approvalPhase{service: s, binding: b, actor: actor, original: original, observed: g.grantRecord, configurableGrant: &g,
		start:    &activationIntent{approved: approved, retained: reviews.records[last], quorum: reviews},
		target:   identity.User{ID: g.target, TenantID: g.tenant, Status: identity.StatusActive, Version: original.request.Target().Version()},
		approver: reviews.participants[last]}
	return s.prepareDerivedStart(bounded, input.Network, p, spec)
}

func (s *Service) observeUseQuorum(ctx context.Context, active activationRecord) (configurableGrantRecord, retainedQuorum, error) {
	g, err := observeConfigurableGrant(ctx, s.pool, active.tenant, active.grantID)
	if err != nil {
		return configurableGrantRecord{}, retainedQuorum{}, err
	}
	if g.requester != active.actor || g.target != active.target || g.digest != active.requestDigest ||
		g.requiredApprovals != active.policy.RequiredApprovals() || g.version+1 != active.version {
		return configurableGrantRecord{}, retainedQuorum{}, identity.ForbiddenError{}
	}
	reviews, _, err := s.observeRetainedQuorum(ctx, g)
	if err != nil {
		return configurableGrantRecord{}, retainedQuorum{}, err
	}
	last := len(reviews.records) - 1
	record, member := reviews.records[last], reviews.participants[last]
	if record.commandID != active.approvalID || record.approver != active.approver ||
		member.epoch != (approvalEpoch{userVersion: active.approverVersion, authorizationVersion: active.approverAuthorityVersion, namespace: active.authorityNamespace}) {
		return configurableGrantRecord{}, retainedQuorum{}, identity.ForbiddenError{}
	}
	return g, reviews, nil
}
