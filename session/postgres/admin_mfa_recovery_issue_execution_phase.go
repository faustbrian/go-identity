package postgres

import (
	"context"
	"crypto/sha256"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

type adminMFARecoveryIssuePhase struct {
	owner            *AdminMFARecoveryIssueExecutor
	intent           mfa.AdminMFARecoveryIssueIntent
	approval         mfa.AdminMFARecoveryIssueApprovalReference
	actor            AdminMFARecoveryIssueActor
	network          string
	sessionID        string
	networkDigest    [32]byte
	request          identity.RequestIntent
	input            adminMFARecoveryIssueInput
	administrator    authorization.DecisionContext
	approver         authorization.DecisionContext
	binding          identity.CommandBinding
	channel          kernel.AdminMFARecoveryIssueChannel
	command          identity.Command
	base             kernel.CommandPlan
	counters         kernel.CommandCounterPlan
	restored         adminMFARecoveryIssueOutput
	outputGeneration uint64
	outputDigest     [32]byte
	commit           adminMFARecoveryIssueCommitState
}

var (
	_ kernel.RequestKeyPreparationContributor       = (*adminMFARecoveryIssuePhase)(nil)
	_ kernel.FeatureAdmissionPreparationContributor = (*adminMFARecoveryIssuePhase)(nil)
	_ kernel.FeatureCommitContributor               = (*adminMFARecoveryIssuePhase)(nil)
)

func (*adminMFARecoveryIssuePhase) Descriptor() kernel.ContributorDescriptor {
	return adminMFARecoveryIssueRegistration().Contributor
}

func (*adminMFARecoveryIssuePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{adminMFARecoveryIssueRegistration().Operation}
}

func (p *adminMFARecoveryIssuePhase) keyIntent() (identity.RequestIntent, error) {
	cfg := p.owner.capture.config
	r, err := adminMFARecoveryIssueRequestIntent(p.intent, p.approval, cfg.PolicyID, cfg.PolicyVersion)
	if err != nil {
		return identity.RequestIntent{}, err
	}
	fields, ok := r.Fields()
	if !ok {
		return identity.RequestIntent{}, identity.ForbiddenError{}
	}
	sessionDigest := sha256.Sum256(append([]byte("identity.admin.mfa-recovery-issue.native-session.v1\x00"), p.sessionID...))
	return identity.NewRequestIntent(append(fields,
		identity.FeatureField{Name: "issue.original-session", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: sessionDigest[:]}},
		identity.FeatureField{Name: "issue.original-network", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.networkDigest[:]}},
		identity.FeatureField{Name: "issue.configuration", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.owner.input.profile[:]}},
		identity.FeatureField{Name: "issue.capability-ttl", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(p.owner.ttl / time.Second)}}, // #nosec G115 -- the TTL is validated to 1s..5m at construction.
	))
}

func (p *adminMFARecoveryIssuePhase) PrepareRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, request identity.RequestIntent) ([]byte, error) {
	s := p.intent.Spec()
	actual, valid := request.Fields()
	expected, known := p.request.Fields()
	if !valid || !known || !reflect.DeepEqual(actual, expected) || k.Feature != adminMFARecoveryIssueRegistration() ||
		k.Scope.TenantID != s.TenantID || k.Scope.ActorID != s.AdministratorID || k.Scope.ActorKind != authorization.SubjectUser ||
		k.PolicyVersion != p.owner.capture.config.PolicyVersion {
		return nil, identity.ForbiddenError{}
	}
	if err := p.actor.CheckOriginalAt(p.owner.capture.actors.clock.Now()); err != nil {
		return nil, err
	}
	record, err := p.owner.users.ObserveAdminMFARecoveryIssueRecipient(ctx, kernel.AdminMFARecoveryIssueRecipientQuery{
		TenantID: s.TenantID, UserID: s.UserID, IdentifierID: s.IdentifierID, Kind: s.IdentifierKind,
		IdentifierVersion: s.IdentifierVersion, VerificationVersion: s.VerificationVersion,
	})
	if err != nil {
		return nil, err
	}
	return p.owner.input.seal(ctx, k, adminMFARecoveryIssueInput{
		at: record.ObservedAt, sessionID: p.sessionID, networkDigest: p.networkDigest,
		target: kernel.UserAuthorityAdmission{UserAuthorityVersion: record.UserAuthorityVersion,
			IdentifierAuthorityVersion: record.IdentifierAuthorityVersion, CredentialAuthorityVersion: record.CredentialAuthorityVersion},
	})
}

func (p *adminMFARecoveryIssuePhase) bindInput(ctx context.Context, retained kernel.RequestKeyPreparationBinding, wire []byte) error {
	input, err := p.owner.input.open(ctx, retained, wire)
	if err != nil {
		return err
	}
	if input.sessionID != p.sessionID || input.networkDigest != p.networkDigest {
		return identity.ForbiddenError{}
	}
	cfg := p.owner.capture.config
	b, err := adminMFARecoveryIssueBinding(retained.Admission.CommandID, p.intent, p.approval, cfg.PolicyID, cfg.PolicyVersion)
	if err != nil {
		return err
	}
	p.administrator, err = adminMFARecoveryIssueDecisionContext(b, p.intent, b.ActorID, adminMFARecoveryIssueAction)
	if err != nil {
		return err
	}
	p.approver, err = adminMFARecoveryIssueDecisionContext(b, p.intent, p.intent.Spec().ApproverID, adminMFARecoveryIssueApprovalAction)
	if err != nil {
		return err
	}
	p.binding, p.input = b, input
	return nil
}

func (p *adminMFARecoveryIssuePhase) preparePlan(c *kernel.Coordinator, contributors []kernel.ContributorDescriptor) error {
	command, channel, err := adminMFARecoveryIssueCommand(p.binding, p.intent, p.approval, p.input.target)
	if err != nil {
		return err
	}
	p.command, p.counters, err = p.owner.counters.PrepareCommandCounters(command,
		risk.Subject{User: string(p.binding.UserID), Session: p.input.sessionID, Network: p.network}, p.input.at)
	if err != nil {
		return err
	}
	p.channel = channel
	registration := adminMFARecoveryIssueRegistration()
	version := p.intent.Spec().ResetFactorAuthorityVersion
	event := kernel.LifecyclePlan{EventType: "factor.recovery_capability_issued.v1", BeforeVersion: version, AfterVersion: version}
	audited, err := p.auditPlan(event)
	if err != nil {
		return err
	}
	p.base = kernel.CommandPlan{Contributors: slices.Clone(contributors), Feature: &registration, SubjectType: "factor",
		Lifecycle: &event, Audits: []kernel.AuditPlan{audited}, CommandCounters: &p.counters}
	prepared, err := c.PrepareFeaturePreparationPlan(p.command, p.base)
	if err != nil {
		return err
	}
	p.base = prepared
	return nil
}

func (p *adminMFARecoveryIssuePhase) auditPlan(life kernel.LifecyclePlan) (kernel.AuditPlan, error) {
	b := p.binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	version := strconv.FormatUint(life.BeforeVersion, 10)
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: p.input.at, Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "factor", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.id": b.RecordID,
			"aggregate.type": "factor", "aggregate.before_version": version, "aggregate.after_version": version, "retention.class": "protected"},
	})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, adminMFARecoveryIssueRegistration().Operation, "factor", record)
	return kernel.AuditPlan{EventType: b.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected",
		RetentionPolicyVersion: p.owner.capture.config.AuditRetentionVersion, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}, err
}

func (p *adminMFARecoveryIssuePhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.owner == nil || p.command == (identity.Command{}) || command != p.command {
		return identity.ForbiddenError{}
	}
	base := plan
	if plan.CapabilityIssuance != nil || plan.Delivery != nil {
		if plan.CapabilityIssuance == nil || plan.Delivery == nil || len(plan.Contributors) != len(p.base.Contributors)+2 ||
			plan.Contributors[len(plan.Contributors)-2] != p.owner.delivery.Issuer.Descriptor() ||
			plan.Contributors[len(plan.Contributors)-1] != p.owner.delivery.Delivery.Descriptor() {
			return identity.ForbiddenError{}
		}
		base.Contributors = plan.Contributors[:len(p.base.Contributors)]
		base.CapabilityIssuance, base.Delivery = nil, nil
	}
	base.Digest = p.base.Digest
	if !reflect.DeepEqual(base, p.base) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *adminMFARecoveryIssuePhase) ValidateFeaturePreparation(command identity.Command, plan kernel.CommandPlan) error {
	if plan.Delivery != nil || plan.CapabilityIssuance != nil {
		return identity.ForbiddenError{}
	}
	return p.ValidateFeatureCommand(command, plan)
}

func (p *adminMFARecoveryIssuePhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, command identity.Command) error {
	if command != p.command {
		return identity.ForbiddenError{}
	}
	if err := p.owner.capture.allow(ctx, p.administrator); err != nil {
		return err
	}
	if err := p.owner.capture.allow(ctx, p.approver); err != nil {
		return err
	}
	s := p.intent.Spec()
	if err := w.RequireAdminMFARecoveryIssuePreparationReset(ctx, p, command, s.ResetCommandID, s.ResetFactorAuthorityVersion, s.ResetCascadeID, s.ResetCascadeGeneration); err != nil {
		return err
	}
	return mfapg.RequireAdminMFARecoveryIssuePreparationApproval(ctx, w, p, command, p.approval, p.intent)
}

type adminMFARecoveryIssuePreparation struct {
	phase     *adminMFARecoveryIssuePhase
	original  mfa.AdminMFARecoveryCapabilitySpec
	recipient kernel.RecipientRecord
	fresh     bool
}

func (p *adminMFARecoveryIssuePhase) PrepareFeatureAdmission(ctx context.Context, command identity.Command) (kernel.FeaturePreparationAdmission, error) {
	if command != p.command {
		return nil, identity.ForbiddenError{}
	}
	recipient, err := p.owner.users.ResolveAdminMFARecoveryIssueRecipient(ctx, p.channel)
	if err != nil {
		return nil, err
	}
	s := p.intent.Spec()
	at := recipient.ObservedAt.UTC().Truncate(time.Second)
	input := p.input.target
	admission := &adminMFARecoveryIssuePreparation{phase: p, recipient: recipient, fresh: true,
		original: mfa.AdminMFARecoveryCapabilitySpec{
			TenantID: s.TenantID, UserID: s.UserID, IssueCommandID: p.binding.CommandID, ResetCommandID: s.ResetCommandID,
			ResetFactorAuthorityVersion: s.ResetFactorAuthorityVersion, ResetCascadeID: s.ResetCascadeID,
			ResetCascadeGeneration: s.ResetCascadeGeneration, IdentifierKind: s.IdentifierKind, IdentifierID: s.IdentifierID,
			IdentifierVersion: s.IdentifierVersion, VerificationVersion: s.VerificationVersion,
			UserAuthorityVersion: input.UserAuthorityVersion, IdentifierAuthorityVersion: input.IdentifierAuthorityVersion,
			CredentialAuthorityVersion: input.CredentialAuthorityVersion, IssuedAt: at, ExpiresAt: at.Add(p.owner.ttl),
		}}
	return admission, admission.Check(ctx)
}

func (a *adminMFARecoveryIssuePreparation) Check(ctx context.Context) error {
	if ctx == nil || a == nil || a.phase == nil || a.original.ExpiresAt.IsZero() {
		return identity.ForbiddenError{}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	now := a.phase.owner.capture.actors.clock.Now()
	if !now.Before(a.original.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return a.phase.actor.CheckOriginalAt(now)
}

func (a *adminMFARecoveryIssuePreparation) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	if err := a.Check(ctx); err != nil {
		return nil, err
	}
	if !a.fresh {
		return nil, identity.ForbiddenError{}
	}
	a.fresh = false
	p := a.phase
	delivery, err := mfapg.PrepareAdminMFARecoveryIssueDelivery(ctx, p.command, p.intent, a.original, a.recipient, generation, p.owner.delivery)
	if err != nil {
		return nil, err
	}
	return p.owner.output.seal(ctx, p.command, generation, p.intent, a.original, a.recipient, delivery)
}

func (*adminMFARecoveryIssuePhase) GenerateFeaturePreparation(context.Context, identity.Command, uint64) ([]byte, error) {
	return nil, identity.ForbiddenError{}
}

func (p *adminMFARecoveryIssuePhase) RestoreFeatureAdmission(ctx context.Context, command identity.Command, generation uint64, wire []byte) (kernel.FeaturePreparationAdmission, error) {
	if _, _, err := p.RestoreFeaturePreparation(ctx, command, generation, wire); err != nil {
		return nil, err
	}
	admission := &adminMFARecoveryIssuePreparation{phase: p, original: p.restored.original}
	return admission, admission.Check(ctx)
}

func (p *adminMFARecoveryIssuePhase) RestoreFeaturePreparation(ctx context.Context, command identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	if command != p.command {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	restored, err := p.owner.output.restore(ctx, command, generation, p.intent, p.base, wire, p.owner.delivery)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	p.restored, p.outputGeneration, p.outputDigest = restored, generation, sha256.Sum256(wire)
	return command, restored.plan, nil
}

func (p *adminMFARecoveryIssuePhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	receipt, retained, err := applyAdminMFARecoveryIssue(ctx, w, p, adminMFARecoveryIssueApplyInput{
		command: command, intent: p.intent, approval: p.approval, actor: p.actor,
		authorize: p.owner.capture.config.RequestKeys.Policy.Authorization, administrator: p.administrator, approver: p.approver,
		channel: p.channel, recipient: p.restored.recipient, capability: p.restored.original, profile: p.owner.delivery.Profile,
		delivery: p.restored.delivery, plan: p.restored.plan, outputGeneration: p.outputGeneration, outputDigest: p.outputDigest,
	})
	if err == nil {
		p.commit = retained
	}
	return receipt, err
}

func (p *adminMFARecoveryIssuePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	return checkAdminMFARecoveryIssueCommit(ctx, w, p, command, p.commit)
}

func (p *adminMFARecoveryIssuePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, registered, _, err := w.FeatureScope(p)
	if err != nil || b != p.binding || registered != adminMFARecoveryIssueRegistration() {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	return mfapg.RecoverAdminMFARecoveryIssueParticipant(ctx, w, p, p.approval, p.intent)
}
