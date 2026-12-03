package postgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

const privacyDownloadAudit = "identity.privacy_export.download"

type privacyDownloadPhase struct {
	owner      *PrivacyDownloader
	command    identity.Command
	binding    identity.CommandBinding
	observed   session.GetResult
	archive    kernel.PrivacyDownloadArchive
	spec       identity.PrivacyExportDownloadProofSpec
	capability kernel.CapabilityPlan
	audit      kernel.AuditPlan
	applied    bool
}

var _ kernel.FeatureCommitContributor = (*privacyDownloadPhase)(nil)

func (p *privacyDownloadPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.PrivacyExportDownloadDescriptor()
}

func (p *privacyDownloadPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.PrivacyExportDownloadOperation()}
}

func (p *privacyDownloadPhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Operation: kernel.PrivacyExportDownloadOperation(), Contributor: p.Descriptor()}
}

func privacyDownloadFields(spec identity.PrivacyExportDownloadProofSpec, proof kernel.CapabilityPlan, ciphertext kernel.PrivacyExportWorkerCiphertextReceipt) []identity.FeatureField {
	manifest := spec.Manifest.Record()
	return []identity.FeatureField{
		transferTextField("privacy-download.session", spec.SessionID),
		{Name: "privacy-download.session-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: spec.SessionVersion}},
		{Name: "privacy-download.publication-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: spec.PublicationGeneration}},
		transferTextField("privacy-download.origin", spec.Origin), transferTextField("privacy-download.audience", spec.Audience),
		{Name: "privacy-download.manifest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: manifest.Digest[:]}},
		{Name: "privacy-download.ciphertext-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: ciphertext.Digest[:]}},
		{Name: "privacy-download.ciphertext-size", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: ciphertext.ByteLength}},
		{Name: "privacy-download.proof", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: proof.ProofFingerprint[:]}},
	}
}

func (p *privacyDownloadPhase) execute(ctx context.Context, c *kernel.Coordinator, registry *kernel.ContributorRegistry, now time.Time) (identity.CommandResult, error) {
	registration := p.registration()
	auditing, err := privacyDownloadAuditPlan(p.binding, registration.Operation, now, privacyDownloadAudit, p.spec.PublicationGeneration, p.owner.config.AuditRetentionVersion)
	if err != nil {
		return identity.CommandResult{}, err
	}
	p.audit = auditing
	declaration := kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "privacy_export", Feature: &registration,
		PrivacyExportDownloadGeneration: p.spec.PublicationGeneration, Audits: []kernel.AuditPlan{auditing}, Capability: &p.capability}
	plan, err := c.PrepareCommandPlan(p.binding, p.command, declaration)
	if err != nil {
		return identity.CommandResult{}, err
	}
	reservation, result, err := c.ReserveCommand(ctx, p.binding, p.command, plan)
	if err != nil {
		return result, err
	}
	if reservation == (kernel.Reservation{}) {
		return result, identity.ForbiddenError{}
	}
	w, err := c.Begin(ctx, reservation)
	if err != nil {
		return privacyDownloadUnknown(p.binding), identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	defer c.Abort(w, identity.UnavailableError{})
	result, err = c.ApplyFeature(ctx, w, p.command)
	if err != nil {
		return c.Abort(w, err)
	}
	result, err = c.Commit(w, result)
	if result.Outcome == identity.CommitOutcomeUnknown {
		return result, identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	return result, err
}

func privacyDownloadUnknown(b identity.CommandBinding) identity.CommandResult {
	return identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeUnknown, Feature: &identity.FeatureReceipt{Operation: kernel.PrivacyExportDownloadOperation()}}
}

func (p *privacyDownloadPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.owner == nil || p.command == (identity.Command{}) || c != p.command || plan.Feature == nil || *plan.Feature != p.registration() ||
		plan.PrivacyExportDownloadGeneration != p.spec.PublicationGeneration || plan.SubjectType != "privacy_export" || plan.Lifecycle != nil || len(plan.Audits) != 1 || plan.Audits[0] != p.audit ||
		plan.Capability == nil || *plan.Capability != p.capability || p.capability.CapabilityID != p.spec.ID || !p.capability.ExpiresAt.Equal(p.spec.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *privacyDownloadPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireCurrent(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied = true
	version := p.spec.PublicationGeneration
	return identity.FeatureReceipt{Operation: p.registration().Operation, BeforeVersion: version, AfterVersion: version}, nil
}

func (p *privacyDownloadPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if !p.applied {
		return identity.ForbiddenError{}
	}
	return p.requireCurrent(ctx, w, c)
}

func (p *privacyDownloadPhase) requireCurrent(ctx context.Context, w kernel.Work, c identity.Command) error {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || c != p.command || feature != p.registration() || life != (kernel.LifecyclePlan{}) {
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
	if _, err := w.RequireObservedPrivacyDownload(ctx, p, c, cfg.EvidenceKeys, p.archive); err != nil {
		return err
	}
	if _, err := w.RequireActiveActorCredential(ctx, p, credential); err != nil {
		return err
	}
	if err := w.RequireActiveActorAuthorization(ctx, p, policy); err != nil {
		return err
	}
	if err := RequireSession(ctx, w, cfg.Source.Repository, original); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if requireFreshPrivacyDownloadSession(p.observed, now) != nil || now.Before(p.spec.IssuedAt) || !now.Before(p.spec.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *privacyDownloadPhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || feature != p.registration() || life != (kernel.LifecyclePlan{}) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// This participant reads only. The existing journal, audit and capability
	// owners reconcile their actual durable effects without reopening bytes.
	return kernel.RecoveryNotCommitted, nil
}
