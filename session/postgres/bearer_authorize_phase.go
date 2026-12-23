package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	capability "github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Invocation-local state; only original generation may acquire reveal custody.
// Rehydrating an authenticated checkpoint restores staged grants, not delivery.
type bearerAuthorizePhase struct {
	owner        *BearerAuthorizer
	binding      identity.CommandBinding
	command      identity.Command
	plan         kernel.CommandPlan
	counters     kernel.CommandCounterPlan
	observed     session.BearerIssuanceSource
	record       session.Session
	csrf         session.CSRFToken
	capsule      bearerAuthorizeCapsule
	prepared     capabilitypg.PreparedIssuance
	outputDigest [32]byte
	generation   uint64
	reveal       []byte
	applied      bool
}

var _ kernel.FeaturePreparationContributor = (*bearerAuthorizePhase)(nil)
var _ kernel.FeatureCommitContributor = (*bearerAuthorizePhase)(nil)

type bearerAuthorizeOutput struct {
	Capsule    bearerAuthorizeCapsule
	Grant      transferGenerationGrant
	Checkpoint []byte
}

func (*bearerAuthorizePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.SessionBearerAuthorizeRegistration().Contributor
}
func (*bearerAuthorizePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.SessionBearerAuthorizeRegistration().Operation}
}

func (p *bearerAuthorizePhase) caller() authorization.DecisionContext {
	b := p.binding
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(b.PolicyVersion), CorrelationID: b.CorrelationID,
		Request: authorization.Request{Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{ID: authorization.SubjectID(b.ActorID), Kind: b.ActorKind},
			Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}}}
}

func (p *bearerAuthorizePhase) query() identity.RecoveryQuery {
	b := p.binding
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
}

func (p *bearerAuthorizePhase) declare(registry *kernel.ContributorRegistry) error {
	source, err := p.record.Bindings()
	if err != nil {
		return err
	}
	feature := kernel.SessionBearerAuthorizeRegistration()
	auditing, err := bearerAuthorizeAuditPlan(p.binding, feature.Operation, p.owner.config.Execution.Clock.Now().UTC(), source.Version, p.owner.config.Execution.AuditRetentionVersion)
	if err != nil {
		return err
	}
	issuer := p.owner.config.Capabilities.Descriptor()
	p.plan = kernel.CommandPlan{Contributors: slices.DeleteFunc(registry.Descriptors(), func(d kernel.ContributorDescriptor) bool { return d == issuer }), Feature: &feature,
		SubjectType: "session", SessionBearerSourceVersion: source.Version, CommandCounters: &p.counters, Audits: []kernel.AuditPlan{auditing}}
	return nil
}

func bearerAuthorizeAuditPlan(b identity.CommandBinding, operation identity.FeatureOperation, now time.Time, version, retention uint64) (kernel.AuditPlan, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	v := strconv.FormatUint(version, 10)
	record, err := builder.Build(audit.RecordInput{OccurredAt: now, Action: "identity.session.authorize_bearer", Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "session", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.id": b.RecordID, "aggregate.type": "session",
			"aggregate.before_version": v, "aggregate.after_version": v, "retention.class": "protected"}})
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, operation, "session", record)
	if err != nil {
		return kernel.AuditPlan{}, err
	}
	return kernel.AuditPlan{EventType: "identity.session.authorize_bearer", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "protected",
		RetentionPolicyVersion: retention, BindingDigest: digest, MaxRecordBytes: 16384, MaxAggregateBytes: 16384}, nil
}

func (p *bearerAuthorizePhase) ValidateFeaturePreparation(command identity.Command, plan kernel.CommandPlan) error {
	if plan.CapabilityIssuance != nil {
		return identity.ForbiddenError{}
	}
	return p.validate(command, plan)
}

func (p *bearerAuthorizePhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if err := p.validate(command, plan); err != nil {
		return err
	}
	if plan.CapabilityIssuance == nil {
		return identity.ForbiddenError{}
	}
	original, err := p.prepared.Plan()
	if err != nil || len(original.Grants) != 1 || len(plan.CapabilityIssuance.Grants) != 1 || original.Contributor != plan.CapabilityIssuance.Contributor || original.Grants[0] != plan.CapabilityIssuance.Grants[0] {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *bearerAuthorizePhase) validate(command identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.owner == nil || p.command == (identity.Command{}) || command != p.command || plan.Feature == nil || *plan.Feature != kernel.SessionBearerAuthorizeRegistration() ||
		plan.SubjectType != "session" || plan.Lifecycle != nil || plan.CommandCounters == nil || *plan.CommandCounters != p.counters || !slices.Equal(plan.Audits, p.plan.Audits) {
		return identity.ForbiddenError{}
	}
	source, err := p.record.Bindings()
	if err != nil || plan.SessionBearerSourceVersion != source.Version {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *bearerAuthorizePhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, command identity.Command) error {
	now, err := p.requireSource(ctx, w, command)
	if err != nil {
		return err
	}
	if !p.capsule.IssuedAt.IsZero() {
		return identity.ForbiddenError{}
	}
	bound, err := p.observed.Bindings()
	if err != nil {
		return err
	}
	p.capsule, err = newBearerAuthorizeCapsule(p.binding, bound, p.owner.config.SourceOrigin, now)
	return err
}

func (p *bearerAuthorizePhase) requireSource(ctx context.Context, w kernel.Work, command identity.Command) (time.Time, error) {
	binding, feature, life, err := w.FeatureScope(p)
	if err != nil || command != p.command || binding != p.binding || feature != kernel.SessionBearerAuthorizeRegistration() || life != (kernel.LifecyclePlan{}) {
		return time.Time{}, identity.ForbiddenError{}
	}
	cfg := p.owner.config
	directory, credential, policy, err := OriginalSessionAdmission(cfg.Source.Profile, p.record, binding)
	if err != nil {
		return time.Time{}, err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, p, directory); err != nil {
		return time.Time{}, err
	}
	if _, err := w.RequireActiveActorCredential(ctx, p, credential); err != nil {
		return time.Time{}, err
	}
	if err := w.RequireActiveActorAuthorization(ctx, p, policy); err != nil {
		return time.Time{}, err
	}
	if err := RequireCSRF(ctx, w, cfg.Source.Repository, p.record, p.csrf, cfg.SourceCSRF); err != nil {
		return time.Time{}, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return time.Time{}, err
	}
	if judgeBearerAuthorizeTime(p.observed, p.capsule, now) != nil {
		return time.Time{}, identity.ForbiddenError{}
	}
	return now, nil
}

// judgeBearerAuthorizeTime validates the source admission on its accepting
// clock and judges its session and the capsule window against database now.
func judgeBearerAuthorizeTime(observed session.BearerIssuanceSource, capsule bearerAuthorizeCapsule, now time.Time) error {
	if bearerSourceAcross(observed, now) != nil || !capsule.ExpiresAt.IsZero() && (now.Before(capsule.IssuedAt) || !now.Before(capsule.ExpiresAt)) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *bearerAuthorizePhase) outputContext(generation uint64) (envelope.Context, error) {
	if generation == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	digest, err := bearerAuthorizeDigest(bearerAuthorizeEnvelope, struct {
		Deployment string
		Binding    identity.CommandBinding
		Generation uint64
	}{p.owner.config.Deployment, p.binding, generation})
	if err != nil {
		return envelope.Context{}, err
	}
	return envelope.NewContext(map[string]string{"profile": bearerAuthorizeEnvelope, "binding": digest})
}

func (p *bearerAuthorizePhase) GenerateFeaturePreparation(ctx context.Context, command identity.Command, generation uint64) ([]byte, error) {
	if command != p.command || p.observed.ValidateAt(p.owner.config.Execution.Clock.Now()) != nil || generation == 0 || len(p.reveal) != 0 {
		return nil, identity.ForbiddenError{}
	}
	payload, err := p.capsule.payload(p.owner.config.Issuer)
	if err != nil {
		return nil, err
	}
	pending, err := p.owner.config.Capabilities.Prepare(ctx, p.binding, []capability.Payload{payload})
	if err != nil {
		return nil, err
	}
	plan, err := pending.Plan()
	if err != nil || len(plan.Grants) != 1 {
		return nil, identity.ForbiddenError{}
	}
	checkpoint, err := p.owner.config.Preparation.CheckpointPreparation(ctx, pending, generation, func(_ context.Context, index uint16, proof []byte) error {
		if index != 0 || len(p.reveal) != 0 || len(proof) < 32 || len(proof) > 4096 {
			return identity.ForbiddenError{}
		}
		p.reveal = slices.Clone(proof)
		return nil
	})
	if err != nil {
		return nil, err
	}
	defer clear(checkpoint)
	plain, err := json.Marshal(bearerAuthorizeOutput{Capsule: p.capsule, Grant: transferGenerationGrant(plan.Grants[0]), Checkpoint: checkpoint})
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	aad, err := p.outputContext(generation)
	if err != nil {
		return nil, err
	}
	sealed, err := p.owner.config.Envelopes.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.owner.config.EnvelopeKey, Context: aad})
	if err != nil {
		return nil, err
	}
	return sealed.MarshalBinary()
}

func (p *bearerAuthorizePhase) RestoreFeaturePreparation(ctx context.Context, command identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	defer clear(wire)
	deny := func() (identity.Command, kernel.CommandPlan, error) {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	if command != p.command || generation == 0 || len(wire) == 0 {
		return deny()
	}
	aad, err := p.outputContext(generation)
	if err != nil {
		return deny()
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return deny()
	}
	plain, err := p.owner.config.Envelopes.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return deny()
	}
	defer clear(plain)
	var output bearerAuthorizeOutput
	defer func() { clear(output.Checkpoint) }()
	if json.Unmarshal(plain, &output) != nil || output.Capsule != p.capsule || !output.Grant.ExpiresAt.Equal(p.capsule.ExpiresAt) {
		return deny()
	}
	plan := kernel.CapabilityIssuancePlan{Contributor: p.owner.config.Capabilities.Descriptor(), Grants: []kernel.CapabilityPlan{kernel.CapabilityPlan(output.Grant)}}
	p.prepared, err = p.owner.config.Preparation.RestorePreparation(ctx, p.binding, generation, plan, output.Checkpoint)
	if err != nil {
		return deny()
	}
	grants, err := p.prepared.Grants()
	if err != nil || len(grants) != 1 {
		return deny()
	}
	expected, err := p.capsule.payload(p.owner.config.Issuer)
	if err != nil {
		return deny()
	}
	actual := grants[0].Payload()
	if actual.Version != expected.Version || actual.Issuer != expected.Issuer || actual.Subject != expected.Subject || actual.Tenant != expected.Tenant || actual.Resource != expected.Resource ||
		actual.Operation != expected.Operation || actual.Bearer || actual.MaxUses != 1 || !slices.Equal(actual.Audiences, expected.Audiences) || len(actual.Caveats) != 1 || actual.Caveats[bearerAuthorizeScopeCaveat] != expected.Caveats[bearerAuthorizeScopeCaveat] ||
		!actual.IssuedAt.Equal(expected.IssuedAt) || !actual.NotBefore.Equal(expected.NotBefore) || !actual.ExpiresAt.Equal(expected.ExpiresAt) {
		return deny()
	}
	p.outputDigest, p.generation = sha256.Sum256(wire), generation
	final := p.plan
	final.CapabilityIssuance = &plan
	final.Contributors = append(slices.Clone(final.Contributors), plan.Contributor)
	return p.command, final, nil
}

func (p *bearerAuthorizePhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if _, err := p.requireSource(ctx, w, command); err != nil {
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
	spec, err := p.record.Bindings()
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: kernel.SessionBearerAuthorizeRegistration().Operation, BeforeVersion: spec.Version, AfterVersion: spec.Version}, nil
}

func (p *bearerAuthorizePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if !p.applied {
		return identity.ForbiddenError{}
	}
	_, err := p.requireSource(ctx, w, command)
	return err
}

func (p *bearerAuthorizePhase) RecoverParticipant(_ context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	binding, feature, life, err := w.FeatureScope(p)
	if err != nil || binding != p.binding || feature != kernel.SessionBearerAuthorizeRegistration() || life != (kernel.LifecyclePlan{}) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// This participant performed primary reads only; the original capability,
	// protected-counter and audit contributors reconcile their durable effects.
	return kernel.RecoveryNotCommitted, nil
}
