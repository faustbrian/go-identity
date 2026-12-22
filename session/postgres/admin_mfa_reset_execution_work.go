package postgres

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func (p *adminMFAResetPhase) auditPlan(now time.Time, life kernel.LifecyclePlan) (kernel.AuditPlan, error) {
	b := p.binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: now.UTC().Truncate(time.Microsecond), Action: adminMFAResetAction, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: adminMFAResetSubject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.id": b.RecordID,
			"aggregate.type": adminMFAResetSubject, "aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10),
			"aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10), "retention.class": "protected"},
	})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, adminMFAResetRegistration().Operation, adminMFAResetSubject, record)
	return kernel.AuditPlan{EventType: adminMFAResetAction, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected",
		RetentionPolicyVersion: p.owner.capture.config.AuditRetentionVersion, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}, err
}

func (p *adminMFAResetPhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.owner == nil || p.command == (identity.Command{}) || command != p.command ||
		plan.Feature == nil || *plan.Feature != adminMFAResetRegistration() || plan.SubjectType != adminMFAResetSubject ||
		plan.Lifecycle == nil || *plan.Lifecycle != adminMFAResetLifecycle(p.intent.Spec().ExpectedAuthorityVersion) ||
		len(plan.Audits) != 1 || plan.Audits[0] != p.audit {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *adminMFAResetPhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	binding, fingerprint, generation, err := w.FeatureCommandIdentity(p)
	if err != nil || command != p.command || binding != p.binding {
		return zero, identity.ForbiddenError{}
	}
	approval, err := mfapg.ObserveAdminMFAResetApproval(ctx, w, p, command, p.approval, p.intent)
	if err != nil {
		return zero, err
	}
	actorSource := p.owner.capture.actors
	approverAuthority := approval.Authorization()
	if approverAuthority.Scope.PolicyNamespace != actorSource.profile.PolicyNamespace {
		return zero, identity.ForbiddenError{}
	}
	if err := w.RequireAdminMFAResetApproverEpoch(ctx, p, command, approval.Approver(), approverAuthority); err != nil {
		return zero, err
	}
	if err := kernel.RequireAdminMFAResetRecoveryChannel(ctx, w, p, command, p.recovery); err != nil {
		return zero, err
	}
	// Target write locks must precede the actor's original shared session
	// lock, including the case where initiator and target are the same user.
	life := adminMFAResetLifecycle(p.intent.Spec().ExpectedAuthorityVersion)
	seed, err := newAdminMFAResetSessionPlan(p.intent, binding, fingerprint, generation, life, nil)
	if err != nil {
		return zero, err
	}
	affected, err := lockAdminMFAResetAffectedSessions(ctx, w, p, command, actorSource.repository, seed)
	if err != nil {
		return zero, err
	}
	if err := p.actor.RequireCurrent(ctx, w, p, command); err != nil {
		return zero, err
	}
	if err := p.allowBoth(ctx); err != nil {
		return zero, err
	}
	if err := mfapg.StageAdminMFAResetApprovalConsumption(ctx, w, p, command, approval); err != nil {
		return zero, err
	}
	var receipt identity.FeatureReceipt
	if p.owner.keys != nil {
		receipt, p.removals, err = mfapg.StageAdminMFAResetFactorWorkWithSecurityKeys(ctx, w, p, command, approval, p.owner.profiles, p.owner.keys)
	} else {
		receipt, err = mfapg.StageAdminMFAResetFactorWork(ctx, w, p, command, approval)
	}
	if err != nil {
		return zero, err
	}
	if err := stageAdminMFAResetSessions(ctx, w, p, command, actorSource.repository, affected); err != nil {
		return zero, err
	}
	if err := w.RecordAdminMFAResetFactorAction(ctx, p, command, receipt, p.owner.cascade); err != nil {
		return zero, err
	}
	p.approvalUntil = approval.ValidUntil()
	return receipt, nil
}

func (p *adminMFAResetPhase) allowBoth(ctx context.Context) error {
	if err := p.owner.capture.allow(ctx, p.initiator); err != nil {
		return err
	}
	return p.owner.capture.allow(ctx, p.approver)
}

func (p *adminMFAResetPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	b, registered, life, err := w.FeatureScope(p)
	if err != nil || command != p.command || b != p.binding || registered != adminMFAResetRegistration() ||
		life != adminMFAResetLifecycle(p.intent.Spec().ExpectedAuthorityVersion) || p.approvalUntil.IsZero() {
		return identity.ForbiddenError{}
	}
	if err := p.allowBoth(ctx); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(p.approvalUntil) {
		return identity.ForbiddenError{}
	}
	if err := p.removals.Check(ctx, w, p, command); err != nil {
		return err
	}
	// Apply still owns all actor/channel locks. A reset of one's own factor
	// legitimately revokes the very session that proved original possession.
	return p.actor.CheckOriginalAt(now)
}

func (p *adminMFAResetPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return mfapg.RecoverAdminMFAResetParticipant(ctx, w, p)
}

func (p *adminMFAResetPhase) recover(ctx context.Context, c *kernel.Coordinator) (mfa.AdminMFAResetResult, error) {
	result, err := c.RecoverFeatureCommand(ctx, p.query(), p.initiator)
	return adminMFAResetResult(p.query(), result, err)
}

func (p *adminMFAResetPhase) commit(ctx context.Context, c *kernel.Coordinator, reservation kernel.Reservation) (identity.CommandResult, error) {
	w, err := c.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{}, err
	}
	//glippy:ignore discarded-error -- safety net for panics; after Commit or the explicit Abort it only reports closed Work.
	defer c.Abort(w, identity.UnavailableError{})
	provisional, err := c.ApplyFeature(ctx, w, p.command)
	if err != nil {
		result, abortErr := c.Abort(w, err)
		if result.Outcome == identity.CommitOutcomeUnknown {
			return result, identity.UnknownCommitError{CommandID: p.binding.CommandID}
		}
		if abortErr != nil {
			return identity.CommandResult{}, abortErr
		}
		return result, err
	}
	result, err := c.Commit(w, provisional)
	if result.Outcome == identity.CommitOutcomeUnknown {
		return result, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	return result, err
}
