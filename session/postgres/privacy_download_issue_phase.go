package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const privacyDownloadIssueAudit = "identity.privacy_export.issue_download_capability"
const privacyDownloadIssueEnvelope = "identity-privacy-download-issuance-v1"

type privacyDownloadIssuePhase struct {
	owner        *PrivacyDownloadIssuer
	command      identity.Command
	binding      identity.CommandBinding
	plan         kernel.CommandPlan
	observed     session.GetResult
	csrf         session.CSRFToken
	spec         identity.PrivacyExportDownloadProofSpec
	prepared     capabilitypg.PreparedIssuance
	outputDigest [32]byte
	generation   uint64
	reveal       []byte
	applied      bool
}

var _ kernel.FeaturePreparationContributor = (*privacyDownloadIssuePhase)(nil)
var _ kernel.FeatureCommitContributor = (*privacyDownloadIssuePhase)(nil)

type privacyDownloadIssueOutput struct {
	Grant      transferGenerationGrant
	Checkpoint []byte
}

func (p *privacyDownloadIssuePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.PrivacyExportDownloadIssuanceDescriptor()
}

func (p *privacyDownloadIssuePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.PrivacyExportDownloadIssuanceOperation()}
}

func (p *privacyDownloadIssuePhase) declaration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Operation: kernel.PrivacyExportDownloadIssuanceOperation(), Contributor: p.Descriptor()}
}

func (p *privacyDownloadIssuePhase) declare(registry *kernel.ContributorRegistry, now time.Time) error {
	b, feature := p.binding, p.declaration()
	auditing, err := privacyDownloadAuditPlan(b, feature.Operation, now, privacyDownloadIssueAudit, p.spec.PublicationGeneration, p.owner.config.AuditRetentionVersion)
	if err != nil {
		return err
	}
	issuer := p.owner.config.Capabilities.Descriptor()
	p.plan = kernel.CommandPlan{Contributors: slices.DeleteFunc(registry.Descriptors(), func(d kernel.ContributorDescriptor) bool { return d == issuer }), Feature: &feature,
		SubjectType: "privacy_export", PrivacyExportDownloadGeneration: p.spec.PublicationGeneration, Audits: []kernel.AuditPlan{auditing}}
	return nil
}

func privacyDownloadAuditPlan(b identity.CommandBinding, operation identity.FeatureOperation, now time.Time, action string, generation, retention uint64) (kernel.AuditPlan, error) {
	version := strconv.FormatUint(generation, 10)
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: now, Action: action, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "privacy_export", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.id": b.RecordID, "aggregate.type": "privacy_export", "aggregate.before_version": version, "aggregate.after_version": version, "retention.class": "protected"},
	})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, operation, "privacy_export", record)
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	return kernel.AuditPlan{EventType: action, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "protected",
		RetentionPolicyVersion: retention, BindingDigest: digest, MaxRecordBytes: 16384, MaxAggregateBytes: 16384}, nil
}

func (p *privacyDownloadIssuePhase) ValidateFeaturePreparation(c identity.Command, plan kernel.CommandPlan) error {
	if plan.CapabilityIssuance != nil {
		return identity.ForbiddenError{}
	}
	return p.validate(c, plan)
}

func (p *privacyDownloadIssuePhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if err := p.validate(c, plan); err != nil {
		return err
	}
	if plan.CapabilityIssuance != nil {
		original, err := p.prepared.Plan()
		if err != nil || len(original.Grants) != 1 || len(plan.CapabilityIssuance.Grants) != 1 ||
			original.Contributor != plan.CapabilityIssuance.Contributor || original.Grants[0] != plan.CapabilityIssuance.Grants[0] {
			return identity.ForbiddenError{}
		}
	}
	return nil
}

func (p *privacyDownloadIssuePhase) validate(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.owner == nil || p.command == (identity.Command{}) || c != p.command || plan.Feature == nil || *plan.Feature != p.declaration() ||
		plan.PrivacyExportDownloadGeneration != p.spec.PublicationGeneration || plan.SubjectType != p.plan.SubjectType || plan.Lifecycle != nil || !slices.Equal(plan.Audits, p.plan.Audits) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *privacyDownloadIssuePhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	manifest, now, err := p.requireCurrent(ctx, w, c)
	if err != nil {
		return err
	}
	lifetime, err := p.observed.Session.LifetimeAcross(now)
	if err != nil || p.spec.Manifest.Valid() || p.spec.ID == "" {
		return identity.ForbiddenError{}
	}
	record := manifest.Record()
	issued, expires, err := privacyDownloadIssueWindow(now, lifetime, time.UnixMicro(record.CreatedAtMicroseconds), time.UnixMicro(record.ExpiresAtMicroseconds), p.owner.config.TTL)
	if err != nil {
		return err
	}
	p.spec.Manifest, p.spec.IssuedAt, p.spec.ExpiresAt = manifest, issued, expires
	return nil
}

func (p *privacyDownloadIssuePhase) requireCurrent(ctx context.Context, w kernel.Work, c identity.Command) (identity.PrivacyExportSealedManifestV1, time.Time, error) {
	var zero identity.PrivacyExportSealedManifestV1
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || c != p.command || b != p.binding || feature != p.declaration() || life != (kernel.LifecyclePlan{}) {
		return zero, time.Time{}, identity.ForbiddenError{}
	}
	cfg, original := p.owner.config, p.observed.Session
	directory, credential, policy, err := OriginalSessionAdmission(cfg.Source.Profile, original, b)
	if err != nil {
		return zero, time.Time{}, err
	}
	if err = w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return zero, time.Time{}, err
	}
	// Select and lock the identity and archive before taking session custody;
	// never upgrade a credential check's shared identity lock under contention.
	manifest, _, err := w.RequireReadyPrivacyDownload(ctx, p, c, cfg.EvidenceKeys)
	if err != nil {
		return zero, time.Time{}, err
	}
	if p.spec.Manifest.Valid() && manifest.Record().Digest != p.spec.Manifest.Record().Digest {
		return zero, time.Time{}, identity.ForbiddenError{}
	}
	if _, err = w.RequireActiveActorCredential(ctx, p, credential); err != nil {
		return zero, time.Time{}, err
	}
	if err = w.RequireActiveActorAuthorization(ctx, p, policy); err != nil {
		return zero, time.Time{}, err
	}
	if err := RequireCSRF(ctx, w, cfg.Source.Repository, original, p.csrf, cfg.CSRF); err != nil {
		return zero, time.Time{}, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, time.Time{}, err
	}
	if requireFreshPrivacyDownloadSession(p.observed, now) != nil || now.UnixMicro() >= manifest.Record().ExpiresAtMicroseconds ||
		p.spec.Manifest.Valid() && !now.Before(p.spec.ExpiresAt) {
		return zero, time.Time{}, identity.ForbiddenError{}
	}
	return manifest, now, nil
}

func (p *privacyDownloadIssuePhase) outputContext(generation uint64) (envelope.Context, error) {
	if generation == 0 || !p.spec.Manifest.Valid() || p.spec.ID == "" {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	frame, err := json.Marshal(struct {
		Deployment  string
		Binding     identity.CommandBinding
		Publication uint64
		Manifest    [32]byte
		Generation  uint64
	}{p.owner.config.Deployment, p.binding, p.spec.PublicationGeneration, p.spec.Manifest.Record().Digest, generation})
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": privacyDownloadIssueEnvelope, "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (p *privacyDownloadIssuePhase) GenerateFeaturePreparation(ctx context.Context, c identity.Command, generation uint64) ([]byte, error) {
	cfg := p.owner.config
	now := cfg.Source.Validation.Clock.Now()
	if c != p.command || len(p.reveal) != 0 || stampedAhead(now, p.spec.IssuedAt) || !now.Before(p.spec.ExpiresAt) || requireFreshPrivacyDownloadSession(p.observed, now) != nil {
		return nil, identity.ForbiddenError{}
	}
	aad, err := p.outputContext(generation)
	if err != nil {
		return nil, err
	}
	payload, err := identity.BuildPrivacyExportDownloadProofPayload(p.spec)
	if err != nil {
		return nil, err
	}
	pending, err := cfg.Capabilities.PreparePrivacyExportDownload(ctx, p.binding, payload)
	if err != nil {
		return nil, err
	}
	plan, err := pending.Plan()
	if err != nil || len(plan.Grants) != 1 {
		return nil, identity.ForbiddenError{}
	}
	checkpoint, err := cfg.Preparation.CheckpointPreparation(ctx, pending, generation, func(_ context.Context, index uint16, proof []byte) error {
		if index != 0 || len(p.reveal) != 0 || len(proof) == 0 {
			return identity.ForbiddenError{}
		}
		p.reveal = slices.Clone(proof)
		return nil
	})
	if err != nil {
		return nil, err
	}
	defer clear(checkpoint)
	plain, err := json.Marshal(privacyDownloadIssueOutput{Grant: transferGenerationGrant(plan.Grants[0]), Checkpoint: checkpoint})
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	sealed, err := cfg.Envelopes.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: cfg.EnvelopeKey, Context: aad})
	if err != nil {
		return nil, err
	}
	return sealed.MarshalBinary()
}

func (p *privacyDownloadIssuePhase) RestoreFeaturePreparation(ctx context.Context, c identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	defer clear(wire)
	if c != p.command || len(wire) == 0 {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	aad, err := p.outputContext(generation)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	cfg := p.owner.config
	plain, err := cfg.Envelopes.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	defer clear(plain)
	var output privacyDownloadIssueOutput
	defer func() { clear(output.Checkpoint) }()
	if err := json.Unmarshal(plain, &output); err != nil || output.Grant.CapabilityID != p.spec.ID || !output.Grant.ExpiresAt.Equal(p.spec.ExpiresAt) {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	plan := kernel.CapabilityIssuancePlan{Contributor: cfg.Capabilities.Descriptor(), Grants: []kernel.CapabilityPlan{kernel.CapabilityPlan(output.Grant)}}
	p.prepared, err = cfg.Preparation.RestorePreparation(ctx, p.binding, generation, plan, output.Checkpoint)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	grants, err := p.prepared.Grants()
	if err != nil || len(grants) != 1 || identity.AuthorizePrivacyExportDownloadProof(p.spec, grants[0]) != nil {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	p.outputDigest, p.generation = sha256.Sum256(wire), generation
	final := p.plan
	final.CapabilityIssuance = &plan
	final.Contributors = append(slices.Clone(final.Contributors), plan.Contributor)
	return p.command, final, nil
}

func (p *privacyDownloadIssuePhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	scope, err := capabilitypg.PrivacyExportDownloadScopeFromBinding(p.binding)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := capabilitypg.LockPrivacyExportDownloadSupersession(ctx, w, p, scope); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if _, _, err := p.requireCurrent(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	wire, generation, err := w.FeaturePreparationOutput(p)
	defer clear(wire)
	if err != nil || generation != p.generation || sha256.Sum256(wire) != p.outputDigest {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := p.owner.config.Capabilities.Stage(ctx, w, p.prepared); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied = true
	version := p.spec.PublicationGeneration
	return identity.FeatureReceipt{Operation: p.declaration().Operation, BeforeVersion: version, AfterVersion: version}, nil
}

func (p *privacyDownloadIssuePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if !p.applied {
		return identity.ForbiddenError{}
	}
	_, _, err := p.requireCurrent(ctx, w, c)
	return err
}

func (p *privacyDownloadIssuePhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || feature != p.declaration() || life != (kernel.LifecyclePlan{}) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// Session and artifact selection were read-only. The existing journal,
	// audit and capability owners reconcile their actual durable effects.
	return kernel.RecoveryNotCommitted, nil
}
