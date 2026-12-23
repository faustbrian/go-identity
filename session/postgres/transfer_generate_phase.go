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
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const transferGenerationEnvelope = "identity-session-transfer-generation-v1"

var transferGenerationLifecycle = kernel.LifecyclePlan{EventType: "session.transfer.generated.v1", AfterVersion: 1}

// Invocation-local owner. Only GenerateFeaturePreparation captures reveal
// custody; decrypting a retained checkpoint cannot create it.
type transferGenerationPhase struct {
	owner           *TransferGenerator
	binding         identity.CommandBinding
	command         identity.Command
	plan            kernel.CommandPlan
	counters        kernel.CommandCounterPlan
	observed        session.SessionTransferSource
	record          session.Session
	csrf            session.CSRFToken
	flow            session.PreAuthTransaction
	scope           capabilitypg.SessionTransferScope
	issued, expires time.Time
	prepared        capabilitypg.PreparedIssuance
	digest          [32]byte
	generation      uint64
	reveal          []byte
	applied         bool
}

var _ kernel.FeaturePreparationContributor = (*transferGenerationPhase)(nil)
var _ kernel.FeatureCommitContributor = (*transferGenerationPhase)(nil)

type transferGenerationOutput struct {
	FlowID     identity.PreAuthTransactionID
	Scope      capabilitypg.SessionTransferScope
	Grant      transferGenerationGrant
	Checkpoint []byte
	IssuedAt   time.Time
	ExpiresAt  time.Time
}

// The private wire alias is serialized only inside the authenticated envelope.
type transferGenerationGrant kernel.CapabilityPlan

func (p *transferGenerationPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.SessionTransferGenerateRegistration().Contributor
}

func (p *transferGenerationPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.SessionTransferGenerateRegistration().Operation}
}

func (p *transferGenerationPhase) caller() authorization.DecisionContext {
	b := p.binding
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(b.PolicyVersion), CorrelationID: b.CorrelationID,
		Request: authorization.Request{Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{ID: authorization.SubjectID(b.ActorID), Kind: b.ActorKind}, Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}}}
}

func (p *transferGenerationPhase) query() identity.RecoveryQuery {
	b := p.binding
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
}

func (p *transferGenerationPhase) releaseProof() {
	clear(p.reveal)
	p.reveal = nil
}

func (p *transferGenerationPhase) declare(r *kernel.ContributorRegistry) error {
	b, feature := p.binding, kernel.SessionTransferGenerateRegistration()
	x := p.owner.config.Execution
	auditPlan, err := transferAuditPlan(b, feature.Operation, p.issued, x.AuditRetentionVersion)
	if err != nil {
		return err
	}
	life := transferGenerationLifecycle
	issuer := p.owner.config.Capabilities.Descriptor()
	p.plan = kernel.CommandPlan{Contributors: slices.DeleteFunc(r.Descriptors(), func(d kernel.ContributorDescriptor) bool { return d == issuer }), Feature: &feature,
		SubjectType: "session", CommandCounters: &p.counters, Lifecycle: &life, Audits: []kernel.AuditPlan{auditPlan}}
	return nil
}

func transferAuditPlan(b identity.CommandBinding, op identity.FeatureOperation, now time.Time, retention uint64) (kernel.AuditPlan, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	seed, err := builder.Build(audit.RecordInput{
		OccurredAt: now, Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "session", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.id": b.RecordID, "aggregate.type": "session", "aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"},
	})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, "session", seed)
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	return kernel.AuditPlan{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "protected",
		RetentionPolicyVersion: retention, BindingDigest: digest, MaxRecordBytes: 16384, MaxAggregateBytes: 16384}, nil
}

func (p *transferGenerationPhase) ValidateFeaturePreparation(c identity.Command, plan kernel.CommandPlan) error {
	if plan.CapabilityIssuance != nil {
		return identity.ForbiddenError{}
	}
	return p.validate(c, plan)
}

func (p *transferGenerationPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if err := p.validate(c, plan); err != nil {
		return err
	}
	if plan.CapabilityIssuance != nil {
		restored, err := p.prepared.Plan()
		if err != nil || len(restored.Grants) != 1 || len(plan.CapabilityIssuance.Grants) != 1 || restored.Grants[0] != plan.CapabilityIssuance.Grants[0] || restored.Contributor != plan.CapabilityIssuance.Contributor {
			return identity.ForbiddenError{}
		}
	}
	return nil
}

func (p *transferGenerationPhase) validate(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.owner == nil || p.command == (identity.Command{}) || c != p.command || plan.Feature == nil || *plan.Feature != kernel.SessionTransferGenerateRegistration() ||
		plan.CommandCounters == nil || *plan.CommandCounters != p.counters || plan.Lifecycle == nil || *plan.Lifecycle != transferGenerationLifecycle {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *transferGenerationPhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	return p.requireSourceAndTarget(ctx, w, c)
}

func (p *transferGenerationPhase) requireSourceAndTarget(ctx context.Context, w kernel.Work, c identity.Command) error {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || c != p.command || b != p.binding || feature != kernel.SessionTransferGenerateRegistration() || life != transferGenerationLifecycle {
		return identity.ForbiddenError{}
	}
	cfg := p.owner.config
	directory, credential, policy, err := OriginalSessionAdmission(cfg.Source.Profile, p.record, b)
	if err != nil {
		return err
	}
	if err = w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return err
	}
	if _, err = w.RequireActiveActorCredential(ctx, p, credential); err != nil {
		return err
	}
	if err = w.RequireActiveActorAuthorization(ctx, p, policy); err != nil {
		return err
	}
	if err = RequireCSRF(ctx, w, cfg.Source.Repository, p.record, p.csrf, cfg.SourceCSRF); err != nil {
		return err
	}
	if err = RequirePreAuth(ctx, w, cfg.Source.Repository, p.flow); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return judgeTransferGenerateTime(p.observed, p.expires, now)
}

// judgeTransferGenerateTime validates the source admission on its accepting
// clock and judges its session and the transfer expiry against database now.
func judgeTransferGenerateTime(observed session.SessionTransferSource, expires, now time.Time) error {
	if !now.Before(expires) || transferSourceAcross(observed, now) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *transferGenerationPhase) outputContext(generation uint64) (envelope.Context, error) {
	frame, err := json.Marshal(struct {
		Deployment string
		Binding    identity.CommandBinding
		Generation uint64
	}{p.owner.config.Deployment, p.binding, generation})
	if err != nil || generation == 0 {
		return envelope.Context{}, identity.UnavailableError{}
	}
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": transferGenerationEnvelope, "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (p *transferGenerationPhase) GenerateFeaturePreparation(ctx context.Context, c identity.Command, generation uint64) ([]byte, error) {
	if c != p.command || generation == 0 || p.observed.ValidateAt(p.owner.config.Execution.Clock.Now()) != nil || len(p.reveal) != 0 {
		return nil, identity.ForbiddenError{}
	}
	flow, err := p.flow.Bindings()
	if err != nil {
		return nil, err
	}
	cfg := p.owner.config
	pending, err := cfg.Capabilities.PrepareSessionTransfer(ctx, p.binding, p.scope, p.issued, p.expires)
	if err != nil {
		return nil, err
	}
	plan, err := pending.Plan()
	if err != nil || len(plan.Grants) != 1 {
		return nil, identity.ForbiddenError{}
	}
	checkpoint, err := cfg.Preparation.CheckpointPreparation(ctx, pending, generation, func(_ context.Context, i uint16, proof []byte) error {
		if i != 0 || len(p.reveal) != 0 || len(proof) == 0 {
			return identity.ForbiddenError{}
		}
		p.reveal = slices.Clone(proof)
		return nil
	})
	if err != nil {
		return nil, err
	}
	defer clear(checkpoint)
	plain, err := json.Marshal(transferGenerationOutput{FlowID: flow.Binding.ID, Scope: p.scope, Grant: transferGenerationGrant(plan.Grants[0]), Checkpoint: checkpoint, IssuedAt: p.issued, ExpiresAt: p.expires})
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	aad, err := p.outputContext(generation)
	if err != nil {
		return nil, err
	}
	sealed, err := cfg.Envelopes.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: cfg.EnvelopeKey, Context: aad})
	if err != nil {
		return nil, err
	}
	return sealed.MarshalBinary()
}

func (p *transferGenerationPhase) RestoreFeaturePreparation(ctx context.Context, c identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	defer clear(wire)
	if c != p.command || generation == 0 || len(wire) == 0 {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	aad, err := p.outputContext(generation)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	cfg := p.owner.config
	plain, err := cfg.Envelopes.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	defer clear(plain)
	var output transferGenerationOutput
	defer func() { clear(output.Checkpoint) }()
	flow, flowErr := p.flow.Bindings()
	if err := json.Unmarshal(plain, &output); err != nil || flowErr != nil || output.FlowID != flow.Binding.ID || output.Scope != p.scope ||
		!output.IssuedAt.Equal(p.issued) || !output.ExpiresAt.Equal(p.expires) || !output.Grant.ExpiresAt.Equal(p.expires) {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	plan := kernel.CapabilityIssuancePlan{Contributor: cfg.Capabilities.Descriptor(), Grants: []kernel.CapabilityPlan{kernel.CapabilityPlan(output.Grant)}}
	p.prepared, err = cfg.Preparation.RestorePreparation(ctx, p.binding, generation, plan, output.Checkpoint)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	p.digest, p.generation = sha256.Sum256(wire), generation
	final := p.plan
	final.CapabilityIssuance = &plan
	final.Contributors = append(slices.Clone(final.Contributors), plan.Contributor)
	return p.command, final, nil
}

func (p *transferGenerationPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireSourceAndTarget(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	wire, generation, err := w.FeaturePreparationOutput(p)
	defer clear(wire)
	if err != nil || p.generation != generation || sha256.Sum256(wire) != p.digest {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := p.owner.config.Capabilities.Stage(ctx, w, p.prepared); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied = true
	return identity.FeatureReceipt{Operation: kernel.SessionTransferGenerateRegistration().Operation, AfterVersion: 1}, nil
}

func (p *transferGenerationPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if !p.applied {
		return identity.ForbiddenError{}
	}
	return p.requireSourceAndTarget(ctx, w, c)
}

func (p *transferGenerationPhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || feature != kernel.SessionTransferGenerateRegistration() || life != transferGenerationLifecycle {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// This phase has no independent durable write. The enlisted issuer, audit,
	// lifecycle, and counter owners reconcile their actual effects separately.
	return kernel.RecoveryNotCommitted, nil
}
