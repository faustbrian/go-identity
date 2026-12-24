package passwordpostgres

import (
	"context"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

type adminPasswordSetPhase struct {
	service  *AdminPasswordSetService
	expected identity.Command
	actor    sessionpg.AdminPasswordSetActor
	intent   kernel.CredentialReplacementIntent
	facts    []risk.Signal
	scope    risk.Context
}

var _ kernel.AdminPasswordSetContributor = (*adminPasswordSetPhase)(nil)
var _ kernel.FeatureCommitContributor = (*adminPasswordSetPhase)(nil)

func (*adminPasswordSetPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
}
func (*adminPasswordSetPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{identity.AdminPasswordSetOperation()}
}

func (p *adminPasswordSetPhase) CredentialReplacement(c identity.Command) (kernel.CredentialReplacementIntent, error) {
	return p.AdminPasswordSet(c)
}
func (p *adminPasswordSetPhase) AdminPasswordSet(c identity.Command) (kernel.CredentialReplacementIntent, error) {
	if p == nil || p.service == nil || c == (identity.Command{}) || c != p.expected {
		return kernel.CredentialReplacementIntent{}, password.ErrPasswordWork
	}
	if _, ok := c.AdminPasswordSetHash(); !ok {
		return kernel.CredentialReplacementIntent{}, password.ErrPasswordWork
	}
	return p.intent, nil
}

func (p *adminPasswordSetPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if _, err := p.AdminPasswordSet(c); err != nil {
		return err
	}
	if plan.Feature == nil || *plan.Feature != (kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: identity.AdminPasswordSetOperation()}) || plan.SubjectType != "credential" || plan.CommandCounters == nil || plan.Capability != nil || plan.OTP != nil || plan.Lifecycle == nil || *plan.Lifecycle != (kernel.LifecyclePlan{EventType: "password.changed.v1", BeforeVersion: p.intent.Credential.Version, AfterVersion: p.intent.Credential.Version + 1}) || len(plan.Audits) != 1 {
		return password.ErrPasswordWork
	}
	a := plan.Audits[0]
	if a.EventType != identity.AdminPasswordSetOperation().OperationID || !a.Required || a.RequiredRecordCount != 1 || a.RetentionClass != "protected" {
		return password.ErrPasswordWork
	}
	return nil
}

func (p *adminPasswordSetPhase) checkTime(ctx context.Context, w kernel.Work) error {
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if err := p.actor.CheckOriginalAt(now); err != nil {
		return err
	}
	scope, err := assessmentScope(p.scope, now, p.facts)
	if err != nil {
		return identity.ForbiddenError{}
	}
	assessment, err := p.service.c.Screening.Policy.AssessProtectedProviders(ctx, scope, p.facts)
	if err != nil {
		return err
	}
	if assessment.Decision.Action != risk.Allow {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *adminPasswordSetPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if _, err := p.AdminPasswordSet(c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.actor.RequireCurrent(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.checkTime(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	spec, _ := c.AdminPasswordSetFeature()
	hash, _ := c.AdminPasswordSetHash()
	encoded, err := issuanceHash(hash, p.service.repository.policy)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	receipt, err := p.service.repository.applyReplacement(ctx, w, p, spec, p.intent, encoded)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if _, err := p.service.sessions.Apply(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.checkTime(ctx, w); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return receipt, nil
}

func (p *adminPasswordSetPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if _, err := p.AdminPasswordSet(c); err != nil {
		return err
	}
	if err := w.RequireFeatureExecutionCommand(ctx, p, c); err != nil {
		return err
	}
	// Apply retains all actor/target/factor/session locks until this commit.
	// Final admission preserves the original cutoff instead of re-entering an
	// apply-only owner guard or renewing any authoritative observation.
	return p.checkTime(ctx, w)
}

func (p *adminPasswordSetPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if p == nil || p.service == nil {
		return kernel.RecoveryUnknown, password.ErrPasswordWork
	}
	material, err := p.service.repository.recoverReplacement(ctx, w, p)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	sessions, err := p.service.sessions.Recover(ctx, w, p)
	if err != nil || material != sessions {
		return kernel.RecoveryUnknown, err
	}
	return material, nil
}

func (p *adminPasswordSetPhase) plan(c *kernel.Coordinator, registry *kernel.ContributorRegistry, command identity.Command, b identity.CommandBinding, counters kernel.CommandCounterPlan, now time.Time) (kernel.CommandPlan, error) {
	op := identity.AdminPasswordSetOperation()
	version := p.intent.Credential.Version
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: now, Action: b.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "credential", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "credential", "aggregate.id": b.RecordID, "aggregate.before_version": strconv.FormatUint(version, 10), "aggregate.after_version": strconv.FormatUint(version+1, 10), "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, "credential", seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	return c.PrepareCommandPlan(b, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "credential", Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, CommandCounters: &counters, Lifecycle: &kernel.LifecyclePlan{EventType: "password.changed.v1", BeforeVersion: version, AfterVersion: version + 1}, Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}})
}
