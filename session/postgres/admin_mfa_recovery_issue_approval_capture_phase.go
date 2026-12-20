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

type adminMFARecoveryIssueApprovalCapturePhase struct {
	owner   *AdminMFARecoveryIssueApprovalCapture
	actor   AdminMFARecoveryIssueActor
	caller  authorization.DecisionContext
	intent  mfa.AdminMFARecoveryIssueIntent
	capture mfapg.AdminMFARecoveryIssueApprovalCaptureIntent
	binding identity.CommandBinding
	command identity.Command
	audit   kernel.AuditPlan
	plan    kernel.CommandPlan
}

var _ kernel.FeatureCommitContributor = (*adminMFARecoveryIssueApprovalCapturePhase)(nil)

func adminMFARecoveryIssueApprovalCaptureRegistration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1},
		Operation: identity.FeatureOperation{Owner: "identity/mfa", OperationID: adminMFARecoveryIssueApprovalAction,
			SchemaID: "mfa-admin-recovery-issue-approval", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}}
}

func adminMFARecoveryIssueApprovalCaptureLifecycle() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "factor.recovery_issue_approval_recorded.v1", AfterVersion: 1}
}

func (*adminMFARecoveryIssueApprovalCapturePhase) Descriptor() kernel.ContributorDescriptor {
	return adminMFARecoveryIssueApprovalCaptureRegistration().Contributor
}
func (*adminMFARecoveryIssueApprovalCapturePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{adminMFARecoveryIssueApprovalCaptureRegistration().Operation}
}

func (p *adminMFARecoveryIssueApprovalCapturePhase) resolve(ctx context.Context, coordinator *kernel.Coordinator, key identity.IdempotencyKey, intent mfa.AdminMFARecoveryIssueIntent) error {
	op := adminMFARecoveryIssueApprovalCaptureRegistration().Operation
	spec, config := intent.Spec(), p.owner.config
	digest, err := intent.Digest()
	if err != nil {
		return err
	}
	keyedIntent, err := identity.NewRequestIntent([]identity.FeatureField{
		{Name: "approval.intent-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		transferTextField("approval.schema", op.SchemaID), transferTextField("approval.policy", config.PolicyID),
		{Name: "approval.policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: config.PolicyVersion}},
	})
	if err != nil {
		return err
	}
	caller := p.caller.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(op.OperationID)}
	admission, err := coordinator.ResolveRequestKey(ctx, kernel.RequestKeyScope{TenantID: spec.TenantID, ActorID: spec.ApproverID,
		ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}, key, keyedIntent, caller)
	if err != nil {
		return err
	}
	p.intent = intent
	p.binding = identity.CommandBinding{CommandID: admission.CommandID, TenantID: spec.TenantID, UserID: spec.UserID,
		ActorID: spec.ApproverID, ActorKind: authorization.SubjectUser, OperationID: op.OperationID,
		SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: config.PolicyID, PolicyVersion: config.PolicyVersion,
		CorrelationID: string(admission.CommandID), RecordID: string(admission.CommandID)}
	p.caller.CorrelationID = p.binding.CorrelationID
	return nil
}

func (p *adminMFARecoveryIssueApprovalCapturePhase) query() identity.RecoveryQuery {
	b := p.binding
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID,
		ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
}

func (p *adminMFARecoveryIssueApprovalCapturePhase) prepare(ctx context.Context, coordinator *kernel.Coordinator, registry *kernel.ContributorRegistry, intent mfa.AdminMFARecoveryIssueIntent, approver identity.User, until time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	originalDigest, err := p.intent.Digest()
	if err != nil {
		return err
	}
	proposedDigest, err := intent.Digest()
	if err != nil || proposedDigest != originalDigest {
		return identity.ForbiddenError{}
	}
	original, err := p.actor.Original()
	if err != nil {
		return err
	}
	actorBinding := p.binding
	actorBinding.UserID = identity.UserID(p.binding.ActorID)
	_, _, approverAuthority, err := OriginalMFAPasswordSessionAdmission(p.owner.actors.profile, original.Session, actorBinding)
	if err != nil {
		return err
	}
	p.capture = mfapg.AdminMFARecoveryIssueApprovalCaptureIntent{Intent: intent, Approver: approver, Authorization: approverAuthority, ValidUntil: until}
	captureField, err := mfapg.AdminMFARecoveryIssueApprovalCaptureField(p.binding, p.capture)
	if err != nil {
		return err
	}
	actorField, err := mfapg.AdminMFARecoveryIssueActorIntentField(intent)
	if err != nil {
		return err
	}
	reg, life := adminMFARecoveryIssueApprovalCaptureRegistration(), adminMFARecoveryIssueApprovalCaptureLifecycle()
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding, Operation: reg.Operation, Fields: []identity.FeatureField{actorField, captureField}})
	if err != nil {
		return err
	}
	p.audit, err = p.auditPlan(p.owner.actors.clock.Now())
	if err != nil {
		return err
	}
	p.plan, err = coordinator.PrepareCommandPlan(p.binding, p.command, kernel.CommandPlan{Contributors: registry.Descriptors(), Feature: &reg,
		SubjectType: adminMFARecoveryIssueApprovalSubject, Lifecycle: &life, Audits: []kernel.AuditPlan{p.audit}})
	return err
}

func (p *adminMFARecoveryIssueApprovalCapturePhase) auditPlan(now time.Time) (kernel.AuditPlan, error) {
	b, life := p.binding, adminMFARecoveryIssueApprovalCaptureLifecycle()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: now.UTC().Truncate(time.Microsecond), Action: adminMFARecoveryIssueApprovalAction, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: adminMFARecoveryIssueApprovalSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.id": b.RecordID, "aggregate.type": adminMFARecoveryIssueApprovalSubject,
			"aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10), "retention.class": "protected"},
	})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, adminMFARecoveryIssueApprovalCaptureRegistration().Operation, adminMFARecoveryIssueApprovalSubject, record)
	return kernel.AuditPlan{EventType: adminMFARecoveryIssueApprovalAction, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected",
		RetentionPolicyVersion: p.owner.config.AuditRetentionVersion, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}, err
}

func (p *adminMFARecoveryIssueApprovalCapturePhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.owner == nil || p.command == (identity.Command{}) || command != p.command ||
		plan.Feature == nil || *plan.Feature != adminMFARecoveryIssueApprovalCaptureRegistration() || plan.SubjectType != adminMFARecoveryIssueApprovalSubject ||
		plan.Lifecycle == nil || *plan.Lifecycle != adminMFARecoveryIssueApprovalCaptureLifecycle() || len(plan.Audits) != 1 || plan.Audits[0] != p.audit {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *adminMFARecoveryIssueApprovalCapturePhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := p.actor.RequireCurrent(ctx, w, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.owner.allow(ctx, p.caller); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return mfapg.StageAdminMFARecoveryIssueApprovalCapture(ctx, w, p, command, p.capture)
}

func (p *adminMFARecoveryIssueApprovalCapturePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	binding, registration, life, err := w.FeatureScope(p)
	if err != nil || command != p.command || binding != p.binding || registration != adminMFARecoveryIssueApprovalCaptureRegistration() || life != adminMFARecoveryIssueApprovalCaptureLifecycle() {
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
	// Original actor/factor/session locks remain held from Apply. No new proof
	// or deadline is selected during this commit check.
	return p.actor.CheckOriginalAt(now)
}

func (p *adminMFARecoveryIssueApprovalCapturePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, registration, life, err := w.FeatureScope(p)
	if err != nil || binding != p.binding || registration != adminMFARecoveryIssueApprovalCaptureRegistration() || life != adminMFARecoveryIssueApprovalCaptureLifecycle() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// Native owner inspects original retained storage through this borrowed
	// recovery invocation. Never open a second transaction or infer absence
	// from atomicity expectations or a missing current user/profile payload.
	return mfapg.RecoverAdminMFARecoveryIssueApprovalCaptureParticipant(ctx, w, p, p.intent)
}

func (p *adminMFARecoveryIssueApprovalCapturePhase) recover(ctx context.Context, coordinator *kernel.Coordinator) (mfa.AdminMFARecoveryIssueApprovalReference, error) {
	result, err := coordinator.RecoverFeatureCommand(ctx, p.query(), p.caller)
	if err != nil {
		return mfa.AdminMFARecoveryIssueApprovalReference{}, err
	}
	return p.committedReference(ctx, coordinator, result)
}

func (p *adminMFARecoveryIssueApprovalCapturePhase) committedReference(ctx context.Context, coordinator *kernel.Coordinator, result identity.CommandResult) (mfa.AdminMFARecoveryIssueApprovalReference, error) {
	var zero mfa.AdminMFARecoveryIssueApprovalReference
	switch result.Outcome {
	case identity.CommitOutcomeInProgress:
		return zero, identity.InProgressError{CommandID: p.binding.CommandID, RetryAfter: result.RetryAfter}
	case identity.CommitOutcomeNotCommitted:
		return zero, identity.NotCommittedError{CommandID: p.binding.CommandID}
	case identity.CommitOutcomeCommitted:
		if result.Validate() != nil || result.Binding != p.binding || result.Feature == nil ||
			*result.Feature != (identity.FeatureReceipt{Operation: adminMFARecoveryIssueApprovalCaptureRegistration().Operation, AfterVersion: 1}) {
			return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
		// A journal alone never fabricates native approval custody. This owner
		// read preserves original epochs/cutoff, including historical expiry.
		capture, err := mfapg.RecoverAdminMFARecoveryIssueApprovalCapture(ctx, p.owner.pool, p.binding, p.intent)
		if err != nil {
			return zero, err
		}
		captureField, err := mfapg.AdminMFARecoveryIssueApprovalCaptureField(p.binding, capture)
		if err != nil {
			return zero, err
		}
		expectedDigest, err := p.intent.Digest()
		if err != nil {
			return zero, err
		}
		observedDigest, err := capture.Intent.Digest()
		if err != nil || expectedDigest != observedDigest {
			return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
		actorField, err := mfapg.AdminMFARecoveryIssueActorIntentField(capture.Intent)
		if err != nil {
			return zero, err
		}
		original, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: p.binding,
			Operation: adminMFARecoveryIssueApprovalCaptureRegistration().Operation, Fields: []identity.FeatureField{actorField, captureField}})
		if err != nil {
			return zero, err
		}
		// The native row cannot attest its own captured epochs/deadline. Compare
		// the reconstructed exact fields against the original retained-key claim
		// and closed committed capture journal through the kernel's read owner.
		observed, err := coordinator.ObserveAdminMFARecoveryIssueApprovalCapture(ctx, original, p.caller)
		if err != nil {
			return zero, err
		}
		if observed.Validate() != nil || observed.Outcome != identity.CommitOutcomeCommitted || observed.Binding != p.binding ||
			observed.Feature == nil || *observed.Feature != *result.Feature || observed.AuditEventID != result.AuditEventID {
			return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
		p.capture = capture
		return mfa.ParseAdminMFARecoveryIssueApprovalReference("mfa-recovery-issue-approval.v1." + string(p.binding.CommandID))
	case identity.CommitOutcomeInvalid, identity.CommitOutcomeUnknown, identity.CommitOutcomeConflict:
		// These outcomes cannot establish committed native approval custody.
	}
	return zero, identity.UnknownCommitError{CommandID: p.binding.CommandID}
}

func (p *adminMFARecoveryIssueApprovalCapturePhase) commit(ctx context.Context, coordinator *kernel.Coordinator, reservation kernel.Reservation) (identity.CommandResult, error) {
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{}, err
	}
	//glippy:ignore discarded-error -- safety net for panics; after Commit or the explicit Abort it only reports closed Work.
	defer coordinator.Abort(w, identity.UnavailableError{})
	provisional, err := coordinator.ApplyFeature(ctx, w, p.command)
	if err != nil {
		result, abortErr := coordinator.Abort(w, err)
		if result.Outcome == identity.CommitOutcomeUnknown {
			return identity.CommandResult{}, identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
		if abortErr != nil {
			return identity.CommandResult{}, abortErr
		}
		return identity.CommandResult{}, err
	}
	result, err := coordinator.Commit(w, provisional)
	if result.Outcome == identity.CommitOutcomeUnknown {
		return identity.CommandResult{}, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	return result, err
}
