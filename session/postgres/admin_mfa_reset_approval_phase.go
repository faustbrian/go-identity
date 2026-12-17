package postgres

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

type adminMFAResetApprovalPhase struct {
	owner   *AdminMFAResetApprovalCapture
	actor   AdminMFAResetActor
	caller  authorization.DecisionContext
	capture mfapg.AdminMFAResetApprovalCaptureIntent
	binding identity.CommandBinding
	command identity.Command
	audit   kernel.AuditPlan
	plan    kernel.CommandPlan
}

var _ kernel.FeatureCommitContributor = (*adminMFAResetApprovalPhase)(nil)

func adminMFAResetApprovalRegistration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1},
		Operation: identity.FeatureOperation{Owner: "identity/mfa", OperationID: adminMFAResetApprovalAction,
			SchemaID: "mfa-admin-reset-approval", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	}
}

func adminMFAResetApprovalLifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "factor.reset_approval_recorded.v1", AfterVersion: 1}
}

func (*adminMFAResetApprovalPhase) Descriptor() kernel.ContributorDescriptor {
	return adminMFAResetApprovalRegistration().Contributor
}

func (*adminMFAResetApprovalPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{adminMFAResetApprovalRegistration().Operation}
}

func (p *adminMFAResetApprovalPhase) resolve(ctx context.Context, coordinator *kernel.Coordinator, key identity.IdempotencyKey, intent mfa.AdminMFAResetIntent) error {
	op := adminMFAResetApprovalRegistration().Operation
	spec, cfg := intent.Spec(), p.owner.config
	digest, err := intent.Digest()
	if err != nil {
		return err
	}
	keyedIntent, err := identity.NewRequestIntent([]identity.FeatureField{
		{Name: "approval.intent-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		transferTextField("approval.schema", op.SchemaID),
		transferTextField("approval.policy", cfg.PolicyID),
		{Name: "approval.policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: cfg.PolicyVersion}},
	})
	if err != nil {
		return err
	}
	caller := p.caller.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(op.OperationID)}
	admission, err := coordinator.ResolveRequestKey(ctx, kernel.RequestKeyScope{TenantID: spec.TenantID,
		ActorID: spec.ApproverID, ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}, key, keyedIntent, caller)
	if err != nil {
		return err
	}
	p.binding = identity.CommandBinding{CommandID: admission.CommandID, TenantID: spec.TenantID, UserID: spec.UserID,
		ActorID: spec.ApproverID, ActorKind: authorization.SubjectUser, OperationID: op.OperationID,
		SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: cfg.PolicyID, PolicyVersion: cfg.PolicyVersion,
		CorrelationID: string(admission.CommandID), RecordID: string(admission.CommandID)}
	p.caller.CorrelationID = p.binding.CorrelationID
	return nil
}

func (p *adminMFAResetApprovalPhase) query() identity.RecoveryQuery {
	b := p.binding
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID,
		ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
}

func (p *adminMFAResetApprovalPhase) prepare(ctx context.Context, coordinator *kernel.Coordinator, registry *kernel.ContributorRegistry, intent mfa.AdminMFAResetIntent, approver identity.User, until time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	original, err := p.actor.Original()
	if err != nil {
		return err
	}
	actorBinding := p.binding
	actorBinding.UserID = identity.UserID(p.binding.ActorID)
	_, _, authority, err := OriginalMFAPasswordSessionAdmission(p.owner.actors.profile, original.Session, actorBinding)
	if err != nil {
		return err
	}
	p.capture = mfapg.AdminMFAResetApprovalCaptureIntent{Intent: intent, Approver: approver, Authorization: authority, ValidUntil: until}
	field, err := mfapg.AdminMFAResetApprovalCaptureField(p.binding, p.capture)
	if err != nil {
		return err
	}
	reg, life := adminMFAResetApprovalRegistration(), adminMFAResetApprovalLifecycle()
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: reg.Operation, Fields: []identity.FeatureField{field}})
	if err != nil {
		return err
	}
	p.audit, err = p.auditPlan(p.owner.actors.clock.Now())
	if err != nil {
		return err
	}
	p.plan, err = coordinator.PrepareCommandPlan(p.binding, p.command, kernel.CommandPlan{
		Contributors: registry.Descriptors(), Feature: &reg, SubjectType: adminMFAResetApprovalSubject, Lifecycle: &life, Audits: []kernel.AuditPlan{p.audit},
	})
	return err
}

func (p *adminMFAResetApprovalPhase) auditPlan(now time.Time) (kernel.AuditPlan, error) {
	b, life := p.binding, adminMFAResetApprovalLifecycle()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: now.UTC().Truncate(time.Microsecond), Action: adminMFAResetApprovalAction, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: adminMFAResetApprovalSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.id": b.RecordID, "aggregate.type": adminMFAResetApprovalSubject,
			"aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10), "retention.class": "protected"},
	})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, adminMFAResetApprovalRegistration().Operation, adminMFAResetApprovalSubject, record)
	return kernel.AuditPlan{EventType: adminMFAResetApprovalAction, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected",
		RetentionPolicyVersion: p.owner.config.AuditRetentionVersion, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}, err
}

func (p *adminMFAResetApprovalPhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.owner == nil || p.command == (identity.Command{}) || command != p.command ||
		plan.Feature == nil || *plan.Feature != adminMFAResetApprovalRegistration() || plan.SubjectType != adminMFAResetApprovalSubject ||
		plan.Lifecycle == nil || *plan.Lifecycle != adminMFAResetApprovalLifecycle() || len(plan.Audits) != 1 || plan.Audits[0] != p.audit {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *adminMFAResetApprovalPhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := p.actor.RequireCurrent(ctx, w, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.owner.allow(ctx, p.caller); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return mfapg.StageAdminMFAResetApprovalCapture(ctx, w, p, command, p.capture)
}

func (p *adminMFAResetApprovalPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	b, reg, life, err := w.FeatureScope(p)
	if err != nil || command != p.command || b != p.binding || reg != adminMFAResetApprovalRegistration() || life != adminMFAResetApprovalLifecycle() {
		return identity.ForbiddenError{}
	}
	if err := p.owner.allow(ctx, p.caller); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(p.capture.ValidUntil) {
		return identity.ForbiddenError{}
	}
	// All actor locks from Apply remain held. Time cannot be refreshed here.
	return p.actor.CheckOriginalAt(now)
}

func (p *adminMFAResetApprovalPhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, reg, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || reg != adminMFAResetApprovalRegistration() || life != adminMFAResetApprovalLifecycle() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// Approval never writes outside Work. The coordinator derives committed
	// outcomes from the original journal, not from this callback.
	return kernel.RecoveryNotCommitted, nil
}

func (p *adminMFAResetApprovalPhase) recover(ctx context.Context, c *kernel.Coordinator) (mfa.AdminMFAResetApprovalReference, error) {
	result, err := c.RecoverFeatureCommand(ctx, p.query(), p.caller)
	if err != nil {
		return mfa.AdminMFAResetApprovalReference{}, err
	}
	return p.committedReference(result)
}

func (p *adminMFAResetApprovalPhase) committedReference(result identity.CommandResult) (mfa.AdminMFAResetApprovalReference, error) {
	var zero mfa.AdminMFAResetApprovalReference
	switch result.Outcome {
	case identity.CommitOutcomeInProgress:
		return zero, identity.InProgressError{CommandID: p.binding.CommandID, RetryAfter: result.RetryAfter}
	case identity.CommitOutcomeNotCommitted:
		return zero, identity.NotCommittedError{CommandID: p.binding.CommandID}
	case identity.CommitOutcomeCommitted:
		if result.Validate() == nil && result.Binding == p.binding && result.Feature != nil &&
			*result.Feature == (identity.FeatureReceipt{Operation: adminMFAResetApprovalRegistration().Operation, AfterVersion: 1}) {
			return mfa.ParseAdminMFAResetApprovalReference(result.Binding.RecordID)
		}
	case identity.CommitOutcomeInvalid, identity.CommitOutcomeUnknown, identity.CommitOutcomeConflict:
		// No committed approval can be proven, so the outcome stays unknown and
		// the original command remains retryable.
	}
	return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
}

func (p *adminMFAResetApprovalPhase) commit(ctx context.Context, c *kernel.Coordinator, reservation kernel.Reservation) (identity.CommandResult, error) {
	w, err := c.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{}, err
	}
	//glippy:ignore discarded-error -- safety net for early returns and panics; after Commit or the explicit Abort below it only reports closed Work, and those paths already return their own outcome.
	defer c.Abort(w, identity.UnavailableError{})
	provisional, err := c.ApplyFeature(ctx, w, p.command)
	if err != nil {
		result, abortErr := c.Abort(w, err)
		if result.Outcome == identity.CommitOutcomeUnknown {
			return identity.CommandResult{}, identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
		if abortErr != nil {
			return identity.CommandResult{}, abortErr
		}
		return identity.CommandResult{}, err
	}
	result, err := c.Commit(w, provisional)
	if result.Outcome == identity.CommitOutcomeUnknown {
		return identity.CommandResult{}, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	return result, err
}
