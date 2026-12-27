package impersonationpostgres

import (
	"context"
	"fmt"
	"time"

	"github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	"github.com/faustbrian/go-identity/session"
)

const quorumAction = "identity.impersonation.quorum"

// QuorumInput reads one grant with an original ordinary password/TOTP
// credential, within its authenticated tenant. No CSRF or command is accepted.
type QuorumInput struct {
	Tenant  identity.TenantID
	Bearer  authentication.BearerCredential
	GrantID impersonation.GrantID
}

func (QuorumInput) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("impersonation.QuorumInput(redacted)"))
}

func (QuorumInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }
func (QuorumInput) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// QuorumApproval contains decision metadata only, never usable approval proof.
type QuorumApproval struct {
	ApproverID identity.UserID `json:"approverID"`
	DecidedAt  time.Time       `json:"decidedAt"`
}

// QuorumResult is a primary observation without session or approval authority.
type QuorumResult struct {
	GrantID           impersonation.GrantID `json:"grantID"`
	RequiredApprovals int                   `json:"requiredApprovals"`
	Approvals         []QuorumApproval      `json:"approvals"`
	Status            impersonation.Status  `json:"status"`
}

// quorumObservation keeps the stored version from the same snapshot without
// changing the existing public native result or its HTTP projection.
type quorumObservation struct {
	QuorumResult
	version uint64
}

func (o quorumObservation) typed() impersonation.QuorumResult {
	if o.version == 0 {
		return impersonation.QuorumResult{}
	}
	approvals := make([]impersonation.QuorumApproval, len(o.Approvals))
	for i, approval := range o.Approvals {
		approvals[i] = impersonation.QuorumApproval{ApproverID: approval.ApproverID, DecidedAt: approval.DecidedAt}
	}
	return impersonation.QuorumResult{GrantID: o.GrantID, RequiredApprovals: o.RequiredApprovals,
		Approvals: approvals, Status: o.Status, Version: o.version}
}

// Quorum reads the selected approval profile and latest retained
// state. The selected Denial profile and its complete history are required to
// distinguish all terminal states. Explicit current read permission addresses
// the exact grant. No reason, envelope, credential, or mutation is involved.
func (s *Service) Quorum(ctx context.Context, input QuorumInput) (QuorumResult, error) {
	observation, err := s.quorum(ctx, input, nil)
	return observation.QuorumResult, err
}

// QuorumWithAdmission adds the transport's required quota check to Quorum.
// Admit runs synchronously with the authenticated and authorized ordinary
// actor, before the grant lookup. It must honor the passed deadline and not
// retain its arguments. Errors return no grant metadata; it is never retried.
func (s *Service) QuorumWithAdmission(ctx context.Context, input QuorumInput, admit func(context.Context, identity.UserID) error) (QuorumResult, error) {
	if admit == nil {
		return QuorumResult{}, impersonation.ErrInvalidInput
	}
	observation, err := s.quorum(ctx, input, admit)
	return observation.QuorumResult, err
}

// CurrentQuorum reads the same authorized safe metadata as Quorum with the
// exact stored version. Natural expiry changes the observed status, not that
// version. A configured direct-start grant has zero required approvals.
func (s *Service) CurrentQuorum(ctx context.Context, input QuorumInput) (impersonation.QuorumResult, error) {
	observation, err := s.quorum(ctx, input, nil)
	return observation.typed(), err
}

// CurrentQuorumWithAdmission adds the same once-per-attempt admission as
// QuorumWithAdmission, before reading any quorum metadata.
func (s *Service) CurrentQuorumWithAdmission(ctx context.Context, input QuorumInput, admit func(context.Context, identity.UserID) error) (impersonation.QuorumResult, error) {
	if admit == nil {
		return impersonation.QuorumResult{}, impersonation.ErrInvalidInput
	}
	observation, err := s.quorum(ctx, input, admit)
	return observation.typed(), err
}

func (s *Service) quorum(ctx context.Context, input QuorumInput, admit func(context.Context, identity.UserID) error) (quorumObservation, error) {
	var zero quorumObservation
	if s == nil || !s.denial || ctx == nil || !validStoredGrantKey(input.Tenant, input.GrantID) {
		return zero, impersonation.ErrInvalidInput
	}
	bounded, stop := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer stop()
	readConfig := s.config.Session
	actor, err := authenticateOrdinaryActor(bounded, s.sessions, readConfig, Authentication{Tenant: input.Tenant, Bearer: input.Bearer})
	if err != nil {
		return zero, err
	}
	spec, err := actor.observed.Session.Bindings()
	if err != nil || spec.TenantID != input.Tenant {
		return zero, identity.ForbiddenError{}
	}
	policy := s.config.Policy
	request := authorization.DecisionContext{
		PolicyRevision: authorization.Revision(policy.Version()),
		Request: authorization.Request{
			Subject:     authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(spec.UserID)},
			Action:      quorumAction,
			Resource:    authorization.Resource{Type: "identity.impersonation.grant", ID: authorization.ResourceID(input.GrantID)},
			Tenant:      authorization.TenantID(spec.TenantID),
			Environment: authorization.Environment{Time: readConfig.Validation.Clock.Now().UTC()},
		},
	}
	if err := request.Validate(); err != nil {
		return zero, identity.ForbiddenError{}
	}
	decision, err := s.config.Authorization.Decide(bounded, request)
	if bounded.Err() != nil {
		return zero, bounded.Err()
	}
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	if decision.Outcome != authorization.Allow || decision.Revision != request.PolicyRevision {
		return zero, identity.ForbiddenError{}
	}
	if admit != nil {
		if err := actor.requireFresh(readConfig.Validation.Clock.Now()); err != nil {
			return zero, err
		}
		err := checkImpersonationAdmission(bounded, spec.UserID, admit)
		if bounded.Err() != nil {
			return zero, bounded.Err()
		}
		if err != nil {
			return zero, err
		}
	}
	now := readConfig.Validation.Clock.Now().UTC()
	var result quorumObservation
	status, err := s.statusProjections(bounded, s.pool.Raw())
	if err != nil {
		return zero, err
	}
	switch s.quorumMode {
	case directStartStorage:
		query := directQuorumSnapshotSQL
		if status {
			query = directStatusSnapshotSQL
		}
		result, err = loadDirectQuorumSnapshot(bounded, s.pool, spec.TenantID, input.GrantID, now, query)
	case configurableApprovalStorage:
		query := configurableQuorumSnapshotSQL
		if status {
			query = configurableStatusSnapshotSQL
		}
		result, err = loadConfigurableQuorumSnapshot(bounded, s.pool, spec.TenantID, input.GrantID, now, query)
	default:
		if status {
			result, err = loadQuorumSnapshotQuery(bounded, s.pool, spec.TenantID, input.GrantID, now, statusRevocationSnapshotSQL)
		} else {
			result, err = loadQuorumSnapshot(bounded, s.pool, spec.TenantID, input.GrantID, now)
		}
		result.RequiredApprovals = policy.RequiredApprovals()
	}
	if bounded.Err() != nil {
		return zero, bounded.Err()
	}
	if err != nil {
		return zero, err
	}
	if err := actor.requireFresh(readConfig.Validation.Clock.Now()); err != nil {
		return zero, err
	}
	if result.version == 0 {
		return zero, identity.UnavailableError{}
	}
	return result, nil
}

func checkImpersonationAdmission(ctx context.Context, actor identity.UserID, admit func(context.Context, identity.UserID) error) (err error) {
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
	}()
	return admit(ctx, actor)
}
