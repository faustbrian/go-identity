package postgres

import (
	"context"
	"errors"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type auditRetentionPolicyAdmission struct {
	owner    *AuditRetentionPolicyAdministrator
	observed session.GetResult
	actor    session.SessionSpec
	csrf     session.CSRFToken
	caller   authorization.DecisionContext
	binding  identity.CommandBinding
	command  identity.Command
}

func auditRetentionPolicyUpdateIntent(actor session.SessionSpec, proposal auditpg.RetentionPolicyUpdate, policyID string, policyVersion uint64) (identity.RequestIntent, error) {
	operation := kernel.AuditRetentionPolicyUpdateRegistration().Operation
	uintField := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	return identity.NewRequestIntent([]identity.FeatureField{
		transferTextField("policy.target", auditRetentionPolicyRecord),
		transferTextField("policy.actor-session", actor.SessionID),
		uintField("policy.actor-session-version", actor.Version),
		transferTextField("policy.schema", operation.SchemaID),
		uintField("policy.schema-version", uint64(operation.SchemaVersion)),
		transferTextField("policy.authorization", policyID),
		uintField("policy.authorization-version", policyVersion),
		uintField("policy.expected-version", proposal.ExpectedVersion),
		{Name: "policy.standard-nanoseconds", Value: identity.FeatureValue{Kind: identity.FeatureInt64, Int64: int64(proposal.Standard)}},
		{Name: "policy.protected-nanoseconds", Value: identity.FeatureValue{Kind: identity.FeatureInt64, Int64: int64(proposal.Protected)}},
		transferTextField("policy.reason", proposal.Reason),
		{Name: "policy.effective-boundary", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: proposal.EffectiveBoundary.UTC()}},
	})
}

func (p *auditRetentionPolicyAdmission) eligible(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	cfg := p.owner.config
	if err := (&IssueExecutor{authorize: cfg.RequestKeys.Policy.Authorization, clock: cfg.RequestKeys.Policy.Clock}).allow(ctx, p.caller); err != nil {
		return err
	}
	return requireFreshArchiveHoldActor(p.observed, cfg.Source.Validation.Clock.Now())
}

func (p *auditRetentionPolicyAdmission) execute(ctx context.Context, req AuditRetentionPolicyUpdateRequest, coord *kernel.Coordinator, registry *kernel.ContributorRegistry, phase *auditpg.RetentionPolicyUpdateContributor) (identity.CommandResult, error) {
	var zero identity.CommandResult
	cfg := p.owner.config
	operation := kernel.AuditRetentionPolicyUpdateRegistration().Operation
	revision := cfg.RequestKeys.Policy.PolicyVersion
	intent, err := auditRetentionPolicyUpdateIntent(p.actor, req.Proposal, cfg.PolicyID, revision)
	if err != nil {
		return zero, err
	}
	keyCaller := p.caller.Clone()
	keyCaller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(operation.OperationID)}
	scope := kernel.RequestKeyScope{TenantID: p.actor.TenantID, ActorID: identity.ActorID(p.actor.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: operation.OperationID}
	key, err := coord.ResolveRequestKey(ctx, scope, req.Key, intent, keyCaller)
	if err != nil {
		return zero, err
	}
	p.binding = identity.CommandBinding{CommandID: key.CommandID, TenantID: p.actor.TenantID, UserID: p.actor.UserID, ActorID: scope.ActorID,
		ActorKind: scope.ActorKind, OperationID: operation.OperationID, SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion,
		PolicyID: cfg.PolicyID, PolicyVersion: revision, CorrelationID: string(key.CommandID), RecordID: auditRetentionPolicyRecord}
	p.caller.CorrelationID = p.binding.CorrelationID
	q := identity.RecoveryQuery{CommandID: key.CommandID, TenantID: p.binding.TenantID, UserID: p.binding.UserID, ActorID: p.binding.ActorID,
		ActorKind: p.binding.ActorKind, OperationID: p.binding.OperationID, RecordID: p.binding.RecordID}
	queryCaller := p.caller.Clone()
	queryCaller.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(p.binding.UserID)}
	if err := p.eligible(ctx); err != nil {
		return zero, err
	}
	history, err := coord.ObserveCommandAdmission(ctx, q, queryCaller)
	if history.Validate() == nil && !history.Absent {
		return p.recover(ctx, req.Proposal, coord, q, queryCaller)
	}
	if err != nil {
		return zero, err
	}
	if !history.Absent || history.Validate() != nil {
		return zero, identity.UnavailableError{}
	}
	active, err := p.owner.store.Load(ctx)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	command, plan, err := phase.PrepareUpdate(ctx, p.binding, req.Proposal, active.Version, registry.Descriptors())
	if err != nil {
		return zero, err
	}
	p.command = command
	plan, err = coord.PrepareCommandPlan(p.binding, command, plan)
	if err != nil {
		return zero, err
	}
	reservation, result, err := coord.ReserveCommand(ctx, p.binding, command, plan)
	if err != nil {
		var conflict identity.ConflictError
		if errors.As(err, &conflict) {
			// An exact contender may have reserved the command after our absence
			// read. The immutable request mapping already proved the same intent.
			if retained, _ := coord.ObserveCommandAdmission(ctx, q, queryCaller); retained.Validate() == nil && !retained.Absent {
				return p.recover(ctx, req.Proposal, coord, q, queryCaller)
			}
		}
		return zero, err
	}
	if reservation != (kernel.Reservation{}) {
		result, err = p.commit(ctx, coord, reservation)
		if err != nil {
			return zero, err
		}
	}
	return p.confirm(ctx, req.Proposal, result)
}

func (p *auditRetentionPolicyAdmission) requireCurrent(ctx context.Context, w kernel.Work, phase *auditpg.RetentionPolicyUpdateContributor, command identity.Command) error {
	binding, registration, _, err := w.FeatureScope(phase)
	if err != nil || command != p.command || binding != p.binding || registration != kernel.AuditRetentionPolicyUpdateRegistration() ||
		binding.UserID != p.actor.UserID || identity.UserID(binding.ActorID) != p.actor.UserID {
		return identity.ForbiddenError{}
	}
	cfg, original := p.owner.config, p.observed.Session
	directory, credential, policy, err := OriginalMFAPasswordSessionAdmission(cfg.Source.Profile, original, binding)
	if err != nil {
		return err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, phase, directory); err != nil {
		return err
	}
	if _, err := w.RequireActiveActorCredential(ctx, phase, credential); err != nil {
		return err
	}
	if err := w.RequireActiveActorAuthorization(ctx, phase, policy); err != nil {
		return err
	}
	factor, err := original.MFAAuthentication().Bindings()
	if err != nil || factor.Method != "totp" {
		return identity.ForbiddenError{}
	}
	if err := mfapg.RequireAuditRetentionPolicyActorTOTPSessionFactor(ctx, w, phase, command, p.actor.UserID, factor.FactorID,
		mfapg.TOTPSessionFactorState{EnrollmentVersion: factor.EnrollmentVersion, AuthorityVersion: factor.FactorAuthorityVersion}); err != nil {
		return err
	}
	if err := RequireCSRF(ctx, w, cfg.Source.Repository, original, p.csrf, cfg.CSRF); err != nil {
		return err
	}
	if err := p.eligible(ctx); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return requireFreshArchiveHoldActor(p.observed, now)
}

func (p *auditRetentionPolicyAdmission) recover(ctx context.Context, proposal auditpg.RetentionPolicyUpdate, coord *kernel.Coordinator, q identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, error) {
	if err := p.eligible(ctx); err != nil {
		return identity.CommandResult{}, err
	}
	result, err := coord.RecoverFeatureCommand(ctx, q, caller)
	if err != nil {
		return identity.CommandResult{}, err
	}
	return p.confirm(ctx, proposal, result)
}

func (p *auditRetentionPolicyAdmission) confirm(ctx context.Context, proposal auditpg.RetentionPolicyUpdate, receipt identity.CommandResult) (identity.CommandResult, error) {
	var zero identity.CommandResult
	switch receipt.Outcome {
	case identity.CommitOutcomeInProgress:
		return zero, identity.InProgressError{CommandID: p.binding.CommandID, RetryAfter: receipt.RetryAfter}
	case identity.CommitOutcomeNotCommitted:
		return zero, identity.NotCommittedError{CommandID: p.binding.CommandID}
	case identity.CommitOutcomeCommitted:
		if receipt.Validate() != nil || receipt.Binding != p.binding || receipt.Feature == nil || receipt.Feature.Operation != kernel.AuditRetentionPolicyUpdateRegistration().Operation ||
			receipt.Feature.BeforeVersion != proposal.ExpectedVersion || receipt.Feature.AfterVersion != proposal.ExpectedVersion+1 || receipt.AuditEventID == "" {
			return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
	default:
		return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	if err := p.eligible(ctx); err != nil {
		return zero, err
	}
	return receipt, nil
}

func (p *auditRetentionPolicyAdmission) commit(ctx context.Context, coord *kernel.Coordinator, reservation kernel.Reservation) (identity.CommandResult, error) {
	var zero identity.CommandResult
	w, err := coord.Begin(ctx, reservation)
	if err != nil {
		return zero, err
	}
	defer coord.Abort(w, identity.UnavailableError{})
	provisional, err := coord.ApplyFeature(ctx, w, p.command)
	if err != nil {
		result, abortErr := coord.Abort(w, err)
		if result.Outcome == identity.CommitOutcomeUnknown {
			return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
		if abortErr != nil {
			return zero, abortErr
		}
		return zero, err
	}
	result, err := coord.Commit(w, provisional)
	if result.Outcome == identity.CommitOutcomeUnknown {
		return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	return result, err
}
