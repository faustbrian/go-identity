package postgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

type privacyExportCancelPhase struct {
	owner    *PrivacyExportCanceller
	command  identity.Command
	binding  identity.CommandBinding
	caller   authorization.DecisionContext
	observed session.GetResult
	csrf     session.CSRFToken
	version  uint64
	audit    kernel.AuditPlan
	result   identity.PrivacyExportCancelResult
}

var _ kernel.FeatureCommitContributor = (*privacyExportCancelPhase)(nil)

func (*privacyExportCancelPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.PrivacyExportCancellationRegistration().Contributor
}

func (*privacyExportCancelPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.PrivacyExportCancellationRegistration().Operation}
}

func (p *privacyExportCancelPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.owner == nil || p.command == (identity.Command{}) || c != p.command ||
		plan.Feature == nil || *plan.Feature != kernel.PrivacyExportCancellationRegistration() ||
		plan.PrivacyExportCancellationVersion != p.version || plan.SubjectType != "privacy_export" || plan.Lifecycle != nil ||
		len(plan.Audits) != 1 || plan.Audits[0] != p.audit {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *privacyExportCancelPhase) requireCurrent(ctx context.Context, w kernel.Work, c identity.Command) error {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || c != p.command || b != p.binding || feature != kernel.PrivacyExportCancellationRegistration() || life != (kernel.LifecyclePlan{}) {
		return identity.ForbiddenError{}
	}
	cfg, original := p.owner.config, p.observed.Session
	directory, credential, policy, err := OriginalSessionAdmission(cfg.Source.Profile, original, b)
	if err != nil {
		return err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if err := w.LockPrivacyExportCancellationOrder(ctx, p, c); err != nil {
		return err
	}
	if _, err := w.RequireActiveActorCredential(ctx, p, credential); err != nil {
		return err
	}
	if err := w.RequireActiveActorAuthorization(ctx, p, policy); err != nil {
		return err
	}
	if err := RequireCSRF(ctx, w, cfg.Source.Repository, original, p.csrf, cfg.CSRF); err != nil {
		return err
	}
	// The authorization epoch protects the session's current authority. It
	// is not an Allow or a current revision of the cancellation policy.
	if err := (&IssueExecutor{authorize: cfg.Authorization, clock: cfg.Source.Validation.Clock}).allow(ctx, p.caller); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return requireFreshPrivacyDownloadSession(p.observed, now)
}

func (p *privacyExportCancelPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := p.requireCurrent(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	result, err := w.ApplyPrivacyExportCancellation(ctx, p, c, p.owner.config.EvidenceKeys)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.result = result
	return identity.FeatureReceipt{Operation: kernel.PrivacyExportCancellationRegistration().Operation, BeforeVersion: p.version, AfterVersion: p.version}, nil
}

func (p *privacyExportCancelPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p.result.Validate() != nil {
		return identity.ForbiddenError{}
	}
	return p.requireCurrent(ctx, w, c)
}

func (p *privacyExportCancelPhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || feature != kernel.PrivacyExportCancellationRegistration() || life != (kernel.LifecyclePlan{}) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// This participant has no separately committing effect. The primary
	// command journal owns the committed write and required audit together.
	return kernel.RecoveryNotCommitted, nil
}
