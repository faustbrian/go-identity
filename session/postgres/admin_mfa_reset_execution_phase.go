package postgres

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const adminMFAResetSubject = "factor_authority"

type adminMFAResetPhase struct {
	owner         *AdminMFAResetExecutor
	actor         AdminMFAResetActor
	initiator     authorization.DecisionContext
	approver      authorization.DecisionContext
	intent        mfa.AdminMFAResetIntent
	approval      mfa.AdminMFAResetApprovalReference
	recovery      kernel.AdminMFAResetRecoveryChannel
	binding       identity.CommandBinding
	command       identity.Command
	audit         kernel.AuditPlan
	plan          kernel.CommandPlan
	approvalUntil time.Time
	// removals is the protocol custody of security keys this reset revoked,
	// checked again in the final precommit.
	removals mfapg.AdminMFAResetSecurityKeyRemovals
}

var _ kernel.FeatureCommitContributor = (*adminMFAResetPhase)(nil)

func adminMFAResetRegistration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1},
		Operation:   adminMFAResetSessionOperation(),
	}
}

func adminMFAResetLifecycle(before uint64) kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "factor.reset.v1", BeforeVersion: before, AfterVersion: before + 1}
}

func (*adminMFAResetPhase) Descriptor() kernel.ContributorDescriptor {
	return adminMFAResetRegistration().Contributor
}

func (*adminMFAResetPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{adminMFAResetRegistration().Operation}
}

func (p *adminMFAResetPhase) resolve(ctx context.Context, coordinator *kernel.Coordinator, key identity.IdempotencyKey) error {
	op, cfg, spec := adminMFAResetRegistration().Operation, p.owner.capture.config, p.intent.Spec()
	intentDigest, err := p.intent.Digest()
	if err != nil {
		return err
	}
	recovery, err := kernel.AdminMFAResetRecoveryChannelField(p.recovery)
	if err != nil {
		return err
	}
	cascade, err := kernel.FactorResetCascadePolicyField(p.owner.cascade)
	if err != nil {
		return err
	}
	refDigest := sha256.Sum256(append([]byte("identity.admin.mfa-reset.approval-locator.v1\x00"), []byte(p.approval.ID())...))
	keyedIntent, err := identity.NewRequestIntent([]identity.FeatureField{
		{Name: "reset.intent-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: intentDigest[:]}},
		{Name: "reset.approval-locator-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: refDigest[:]}},
		recovery,
		cascade,
		transferTextField("reset.schema", op.SchemaID),
		transferTextField("reset.policy", cfg.PolicyID),
		{Name: "reset.policy-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: cfg.PolicyVersion}},
	})
	if err != nil {
		return err
	}
	caller := p.initiator.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(op.OperationID)}
	admission, err := coordinator.ResolveRequestKey(ctx, kernel.RequestKeyScope{TenantID: spec.TenantID,
		ActorID: spec.AdministratorID, ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}, key, keyedIntent, caller)
	if err != nil {
		return err
	}
	p.binding = identity.CommandBinding{CommandID: admission.CommandID, TenantID: spec.TenantID, UserID: spec.UserID,
		ActorID: spec.AdministratorID, ActorKind: authorization.SubjectUser, OperationID: op.OperationID,
		SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: cfg.PolicyID, PolicyVersion: cfg.PolicyVersion,
		CorrelationID: string(admission.CommandID), RecordID: string(spec.UserID)}
	p.initiator.CorrelationID, p.approver.CorrelationID = p.binding.CorrelationID, p.binding.CorrelationID
	return nil
}

func (p *adminMFAResetPhase) query() identity.RecoveryQuery {
	b := p.binding
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID,
		ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
}

func (p *adminMFAResetPhase) prepare(coordinator *kernel.Coordinator, registry *kernel.ContributorRegistry) error {
	reg, life := adminMFAResetRegistration(), adminMFAResetLifecycle(p.intent.Spec().ExpectedAuthorityVersion)
	approval, err := mfapg.AdminMFAResetApprovalConsumptionField(p.binding, p.approval, p.intent)
	if err != nil {
		return err
	}
	recovery, err := kernel.AdminMFAResetRecoveryChannelField(p.recovery)
	if err != nil {
		return err
	}
	cascade, err := kernel.FactorResetCascadePolicyField(p.owner.cascade)
	if err != nil {
		return err
	}
	p.command, err = identity.NewFeatureCommand(identity.FeatureCommandSpec{
		Binding: p.binding, Operation: reg.Operation, Fields: []identity.FeatureField{approval, recovery, cascade},
	})
	if err != nil {
		return err
	}
	p.audit, err = p.auditPlan(p.owner.capture.actors.clock.Now(), life)
	if err != nil {
		return err
	}
	p.plan, err = coordinator.PrepareCommandPlan(p.binding, p.command, kernel.CommandPlan{
		Contributors: registry.Descriptors(), Feature: &reg, SubjectType: adminMFAResetSubject, Lifecycle: &life, Audits: []kernel.AuditPlan{p.audit},
	})
	return err
}
