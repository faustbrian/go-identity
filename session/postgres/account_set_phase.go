package postgres

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// Every invocation owns its frozen command and admission. No pending result
// or session credential is shared with another invocation or the journal.
type accountSetPhase struct {
	owner        *AccountSetExecutor
	registration kernel.FeatureRegistration
	binding      identity.CommandBinding
	command      identity.Command
	counters     kernel.CommandCounterPlan
	lifecycle    kernel.LifecyclePlan
	plan         session.SessionSetTransition
	fences       accountSetFences
	prior, next  accountSetRecord
	lookup       session.TokenDigest
	applied      bool
}

var _ kernel.FeatureCommitContributor = (*accountSetPhase)(nil)

func (p *accountSetPhase) Descriptor() kernel.ContributorDescriptor {
	return p.registration.Contributor
}

func (p *accountSetPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.registration.Operation}
}

func (p *accountSetPhase) declare(r *kernel.ContributorRegistry, now time.Time) (kernel.CommandPlan, error) {
	const subject = "session_set"
	b, life := p.binding, p.lifecycle
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, session.ErrUnavailable
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: now, Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: subject, ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.id": b.RecordID,
			"aggregate.type": subject, "aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10),
			"aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10), "retention.class": "protected"},
	})
	if err != nil {
		return kernel.CommandPlan{}, session.ErrUnavailable
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, p.registration.Operation, subject, record)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return kernel.CommandPlan{Contributors: r.Descriptors(), Feature: &p.registration, SubjectType: subject,
		Lifecycle: &p.lifecycle, CommandCounters: &p.counters, Audits: []kernel.AuditPlan{{EventType: b.OperationID,
			SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "protected",
			RetentionPolicyVersion: p.owner.config.Execution.AuditRetentionVersion, BindingDigest: digest,
			MaxRecordBytes: 16384, MaxAggregateBytes: 16384}}}, nil
}

func (p *accountSetPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.owner == nil || p.command == (identity.Command{}) || c != p.command || plan.Feature == nil || *plan.Feature != p.registration ||
		plan.Lifecycle == nil || *plan.Lifecycle != p.lifecycle || plan.CommandCounters == nil || *plan.CommandCounters != p.counters {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *accountSetPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.require(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	config := p.owner.config.Sessions.Repository
	var err error
	if p.lifecycle.BeforeVersion == 0 {
		var now time.Time
		now, err = w.DatabaseTime(ctx)
		if err == nil {
			p.next, err = insertAccountSet(ctx, w, config, p.plan, p.lookup, now, now.Add(p.owner.config.ContainerLifetime))
		}
	} else {
		p.next, err = advanceAccountSet(ctx, w, config, p.prior, p.plan)
	}
	if err != nil {
		return identity.FeatureReceipt{}, accountSetCommandError(err)
	}
	if err := recordAccountSetEffect(ctx, w, config.Schema, p.binding, p.lifecycle); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied = true
	return identity.FeatureReceipt{Operation: p.registration.Operation, BeforeVersion: p.lifecycle.BeforeVersion, AfterVersion: p.lifecycle.AfterVersion}, nil
}

func (p *accountSetPhase) require(ctx context.Context, w kernel.Work) error {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || feature != p.registration || life != p.lifecycle {
		return identity.ForbiddenError{}
	}
	return p.fences.require(ctx, w, p.owner.config.Sessions.Repository, p, p.plan)
}

func (p *accountSetPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if !p.applied || c != p.command {
		return identity.ForbiddenError{}
	}
	if err := p.require(ctx, w); err != nil {
		return err
	}
	if err := requireAccountSet(ctx, w, p.owner.config.Sessions.Repository, p.next); err != nil {
		return accountSetCommandError(err)
	}
	return accountSetCommandError(validateAccountSetPreparation(ctx, w, p.next, p.plan))
}

func (p *accountSetPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || feature != p.registration {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	return readAccountSetEffect(ctx, w, p.owner.config.Sessions.Repository.Schema, b, life)
}

func accountSetCommandError(err error) error {
	switch {
	case errors.Is(err, session.ErrSessionSetForbidden), errors.Is(err, session.ErrUnauthenticated), errors.Is(err, session.ErrCSRFDenied):
		return identity.ForbiddenError{}
	case errors.Is(err, session.ErrSessionSetConflict), errors.Is(err, session.ErrSessionSetFull):
		return identity.ConflictError{}
	default:
		return err
	}
}
