package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

var transferConsumptionLifecycle = kernel.LifecyclePlan{EventType: "session.transfer.consumed.v1", AfterVersion: 1}

// Invocation-local preparation. Only actual generation owns a new bearer;
// restoration from a retained output cannot reconstruct it.
type transferConsumePhase struct {
	owner      *TransferConsumer
	binding    identity.CommandBinding
	command    identity.Command
	origin     transferOrigin
	plan       kernel.CommandPlan
	counters   kernel.CommandCounterPlan
	source     session.Session
	flow       session.PreAuthTransaction
	flowSpec   session.PreAuthTransactionSpec
	cookie     session.TokenDigest
	child      session.Session
	token      session.Token
	digest     [32]byte
	generation uint64
	applied    bool
}

var _ kernel.FeaturePreparationContributor = (*transferConsumePhase)(nil)
var _ kernel.FeatureCommitContributor = (*transferConsumePhase)(nil)

type transferChildPreparation struct {
	ID     string
	Lookup session.TokenDigest
}

func (p *transferConsumePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.SessionTransferConsumeRegistration().Contributor
}

func (p *transferConsumePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.SessionTransferConsumeRegistration().Operation}
}

func (p *transferConsumePhase) bindCommand(id identity.CommandID) {
	p.binding.CommandID, p.binding.CorrelationID = id, string(id)
}

func (p *transferConsumePhase) caller() authorization.DecisionContext {
	b := p.binding
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(b.PolicyVersion), CorrelationID: b.CorrelationID,
		Request: authorization.Request{Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{ID: authorization.SubjectID(b.ActorID), Kind: b.ActorKind},
			Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}}}
}

func (p *transferConsumePhase) query() identity.RecoveryQuery {
	b := p.binding
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
}

func (p *transferConsumePhase) declare(r *kernel.ContributorRegistry, now time.Time) error {
	feature := kernel.SessionTransferConsumeRegistration()
	audit, err := transferAuditPlan(p.binding, feature.Operation, now, p.owner.g.config.Execution.AuditRetentionVersion)
	if err != nil {
		return err
	}
	life := transferConsumptionLifecycle
	p.plan = kernel.CommandPlan{Contributors: r.Descriptors(), Feature: &feature, SubjectType: "session", CommandCounters: &p.counters,
		Capability: &p.origin.proof, Lifecycle: &life, Audits: []kernel.AuditPlan{audit}}
	return nil
}

func (p *transferConsumePhase) ValidateFeaturePreparation(c identity.Command, plan kernel.CommandPlan) error {
	return p.ValidateFeatureCommand(c, plan)
}

func (p *transferConsumePhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.owner == nil || p.command == (identity.Command{}) || c != p.command || plan.Feature == nil || *plan.Feature != kernel.SessionTransferConsumeRegistration() ||
		plan.CommandCounters == nil || *plan.CommandCounters != p.counters || plan.Lifecycle == nil || *plan.Lifecycle != transferConsumptionLifecycle ||
		plan.Capability == nil || *plan.Capability != p.origin.proof {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *transferConsumePhase) sourceMatches() bool {
	s, err := p.source.Bindings()
	o := p.origin.scope
	if err != nil || s.TenantID != o.TenantID || s.UserID != o.UserID || s.SessionID != o.SourceSessionID || s.Version != o.SourceSessionVersion ||
		s.FamilyID != o.SourceFamilyID || s.FamilyVersion != o.SourceFamilyVersion || s.Audience != o.TargetAudience {
		return false
	}
	// Only the original browser session can participate. Response-only child
	// records have no browser synchronizer and cannot become a new source.
	_, err = p.source.CSRFState().Bindings()
	return err == nil
}

func (p *transferConsumePhase) checkTime(now time.Time) error {
	if !now.Before(p.origin.proof.ExpiresAt) || p.flow.Check(now, p.flowSpec.Binding, p.cookie) != nil {
		return identity.ForbiddenError{}
	}
	at, err := p.source.DeadlineInstant(now)
	if err != nil {
		return identity.ForbiddenError{}
	}
	life, err := p.source.Lifetime(at)
	if err != nil || !life.Fresh || !at.Before(life.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *transferConsumePhase) requireSource(ctx context.Context, w kernel.Work, c identity.Command) error {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || c != p.command || b != p.binding || feature != kernel.SessionTransferConsumeRegistration() || life != transferConsumptionLifecycle || !p.sourceMatches() {
		return identity.ForbiddenError{}
	}
	cfg := p.owner.g.config.Source
	directory, credential, policy, err := OriginalSessionAdmission(cfg.Profile, p.source, b)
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
	if err = RequireSession(ctx, w, cfg.Repository, p.source); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return p.checkTime(now)
}

func (p *transferConsumePhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.requireSource(ctx, w, c); err != nil {
		return err
	}
	return RequirePreAuth(ctx, w, p.owner.g.config.Source.Repository, p.flow)
}

func (p *transferConsumePhase) outputContext(generation uint64) (envelope.Context, error) {
	if generation == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	frame, err := json.Marshal(struct {
		Deployment string
		Binding    identity.CommandBinding
		Origin     identity.CommandID
		Flow       identity.PreAuthTransactionID
		Proof      [32]byte
		Generation uint64
	}{p.owner.g.config.Deployment, p.binding, p.origin.command, p.flowSpec.Binding.ID, p.origin.proof.ProofFingerprint, generation})
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "identity-session-transfer-child-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (p *transferConsumePhase) planChild(prep transferChildPreparation) (session.Session, error) {
	keys, err := SessionAuthorityKeys(p.binding.TenantID, p.binding.UserID, p.origin.scope.SourceFamilyID, prep.ID)
	if err != nil {
		return session.Session{}, identity.ForbiddenError{}
	}
	cfg := p.owner.g.config
	return session.PlanTransferredSession(p.source, session.TransferredSessionPlan{Target: cfg.Target, SessionID: prep.ID, AuthorityScopeKey: keys.Session, Lookup: prep.Lookup}, cfg.Execution.Clock.Now())
}

func (p *transferConsumePhase) GenerateFeaturePreparation(ctx context.Context, c identity.Command, generation uint64) ([]byte, error) {
	cfg := p.owner.g.config
	if c != p.command || p.token != (session.Token{}) || p.checkTime(cfg.Execution.Clock.Now()) != nil {
		return nil, identity.ForbiddenError{}
	}
	aad, err := p.outputContext(generation)
	if err != nil {
		return nil, err
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return nil, err
	}
	token, err := session.NewToken(32)
	if err != nil {
		return nil, err
	}
	digest, err := token.DigestForTransfer(cfg.Source.Validation.LookupKeys[0], string(p.binding.TenantID), cfg.Target)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(transferChildPreparation{ID: string(id), Lookup: digest})
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	sealed, err := cfg.Envelopes.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: cfg.EnvelopeKey, Context: aad})
	if err != nil {
		return nil, err
	}
	wire, err := sealed.MarshalBinary()
	if err == nil {
		p.token = token
	}
	return wire, err
}

func (p *transferConsumePhase) RestoreFeaturePreparation(ctx context.Context, c identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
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
	cfg := p.owner.g.config
	plain, err := cfg.Envelopes.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	defer clear(plain)
	var prep transferChildPreparation
	if err = json.Unmarshal(plain, &prep); err != nil {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	if p.token != (session.Token{}) {
		digest, err := p.token.DigestForTransfer(cfg.Source.Validation.LookupKeys[0], string(p.binding.TenantID), cfg.Target)
		if err != nil || digest != prep.Lookup {
			return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
		}
	}
	p.child, err = p.planChild(prep)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	p.digest, p.generation = sha256.Sum256(wire), generation
	return c, p.plan, nil
}

func (p *transferConsumePhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireSource(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	wire, generation, err := w.FeaturePreparationOutput(p)
	defer clear(wire)
	if err != nil || p.generation != generation || sha256.Sum256(wire) != p.digest {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	b, fingerprint, reservation, err := w.FeatureCommandIdentity(p)
	if err != nil || b != p.binding {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	use := PreAuthUse{Command: b, Fingerprint: fingerprint, Generation: reservation}
	config := p.owner.g.config.Source.Repository
	if err := ReservePreAuth(ctx, w, config, p.flow, use); err != nil {
		return identity.FeatureReceipt{}, err
	}
	child, err := p.child.Bindings()
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err = p.owner.native.writeIssuedSession(ctx, w, b, transferConsumptionLifecycle, p.child, child); err != nil {
		return identity.FeatureReceipt{}, err
	}
	o := p.origin.scope
	n, err := w.Exec(ctx, transferLinkInsert(p.owner.native.schema), string(o.TenantID), child.SessionID, o.SourceSessionID,
		strconv.FormatUint(o.SourceSessionVersion, 10), strconv.FormatUint(o.SourceFamilyVersion, 10), o.TargetOrigin, o.TargetAudience)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	if err := FinalizePreAuth(ctx, w, config, p.flow, use); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied = true
	return identity.FeatureReceipt{Operation: kernel.SessionTransferConsumeRegistration().Operation, AfterVersion: 1}, nil
}

func transferLinkInsert(schema string) string {
	return `INSERT INTO ` + schema + `.session_transfer_links(tenant_id,child_session_id,source_session_id,source_version,source_family_version,target_origin,target_audience,delivery)
 VALUES($1,$2,$3,$4::numeric,$5::numeric,$6,$7,'response')`
}

func (p *transferConsumePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if !p.applied {
		return identity.ForbiddenError{}
	}
	return p.requireSource(ctx, w, c)
}

func (p *transferConsumePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || feature != kernel.SessionTransferConsumeRegistration() || life != transferConsumptionLifecycle {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	_, status, err := readNativeIssuanceIdentity(ctx, w, p.owner.native.schema, b, life, transferIssuanceDigest)
	return status, err
}

func transferIssuanceDigest(binding [32]byte, user, id, family string, record []byte) [32]byte {
	return nativeIssuanceDigest("identity-session-transfer-issuance-v1\x00", binding, user, id, family, record)
}
