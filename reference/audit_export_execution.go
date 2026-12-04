package reference

import (
	"context"
	"errors"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Invocation-local, never retained by the reference graph. The registry
// dispatches both roles to this same instance, so successful audit evidence
// cannot be attached to a different participant's output.
type auditExportExecution struct {
	*auditpg.IdentityContributor
	command  identity.Command
	binding  identity.CommandBinding
	storage  auditpg.AuditExportArtifact
	chunks   [][]byte
	evidence kernel.AuditExportEvidence
	guard    func(context.Context, kernel.Work, kernel.FeatureExecutionContributor) error
}

func (*auditExportExecution) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.AuditExportRegistration().Operation}
}

func (p *auditExportExecution) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	registration := kernel.AuditExportRegistration()
	if p == nil || p.guard == nil || command != p.command || plan.Feature == nil || *plan.Feature != registration || plan.SubjectType != "audit_investigation" ||
		plan.Lifecycle != nil || len(plan.Audits) != 1 || plan.Audits[0].EventType != auditExportAction || plan.Audits[0].RetentionClass != "protected" {
		return identity.InvalidInputError{Field: "audit_export"}
	}
	return nil
}

func (p *auditExportExecution) requireCurrent(ctx context.Context, w kernel.Work, command identity.Command) error {
	binding, registration, lifecycle, err := w.FeatureScope(p)
	if err != nil || command != p.command || binding != p.binding || registration != kernel.AuditExportRegistration() || lifecycle != (kernel.LifecyclePlan{}) {
		return identity.ForbiddenError{}
	}
	return p.guard(ctx, w, p)
}

func (p *auditExportExecution) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := p.requireCurrent(ctx, w, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := auditpg.StageAuditExportArtifact(ctx, w, p.storage); err != nil {
		return identity.FeatureReceipt{}, auditExportPersistenceError(ctx, err)
	}
	for i, chunk := range p.chunks {
		if i >= auditExportChunkCountLimit {
			return identity.FeatureReceipt{}, identity.UnavailableError{}
		}
		if err := auditpg.StageAuditExportArtifactChunk(ctx, w, p.storage.Scope, uint32(i), chunk); err != nil {
			return identity.FeatureReceipt{}, auditExportPersistenceError(ctx, err)
		}
	}
	if err := w.RecordAuditExportEvidence(p, p.evidence); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: kernel.AuditExportRegistration().Operation, BeforeVersion: 1, AfterVersion: 1}, nil
}

func (p *auditExportExecution) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	// This hook runs after the exact required audit record has been staged in
	// the same transaction. Readiness before required audit would be circular.
	if err := auditpg.CheckAuditExportArtifact(ctx, w, p.storage.Scope); err != nil {
		return auditExportPersistenceError(ctx, err)
	}
	return p.requireCurrent(ctx, w, command)
}

func auditExportPersistenceError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, auditpg.ErrAuditExportArtifactNotFound) {
		return identity.ForbiddenError{}
	}
	return identity.UnavailableError{}
}

func auditExportBinding(id identity.CommandID, access auditExportAccess, policyID string) identity.CommandBinding {
	operation := kernel.AuditExportRegistration().Operation
	return identity.CommandBinding{CommandID: id, TenantID: access.export.original.TenantID, UserID: access.export.original.UserID,
		ActorID: identity.ActorID(access.export.original.UserID), ActorKind: authorization.SubjectUser, OperationID: operation.OperationID,
		SchemaID: operation.SchemaID, SchemaVersion: operation.SchemaVersion, PolicyID: policyID, PolicyVersion: uint64(access.intent.PolicyVersion),
		CorrelationID: string(id), RecordID: string(access.investigation)}
}

func (p *auditExportExecution) prepare(binding identity.CommandBinding, requestDigest [32]byte, retention uint64, registry *kernel.ContributorRegistry) (kernel.CommandPlan, error) {
	plan, err := kernel.AuditExportPlan(binding, retention, registry.Descriptors())
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: plan.Feature.Operation,
		Fields: []identity.FeatureField{{Name: "export.request-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: requestDigest[:]}}}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	p.binding, p.command = binding, command
	return plan, nil
}

func (p *auditExportExecution) commit(ctx context.Context, coordinator *kernel.Coordinator, reservation kernel.Reservation) (identity.CommandResult, error) {
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{}, err
	}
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

var _ kernel.FeatureCommitContributor = (*auditExportExecution)(nil)
