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
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

type bearerIssuePhase struct {
	owner        *BearerIssuer
	binding      identity.CommandBinding
	command      identity.Command
	origin       bearerIssueOrigin
	source       session.Session
	plan         kernel.CommandPlan
	counters     kernel.CommandCounterPlan
	lookup       session.TokenDigest
	token        session.Token
	outputDigest [32]byte
	generation   uint64
	issued       time.Time
	applied      bool
}

func (*bearerIssuePhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.SessionBearerIssueRegistration().Contributor
}
func (*bearerIssuePhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.SessionBearerIssueRegistration().Operation}
}
func (p *bearerIssuePhase) caller() authorization.DecisionContext {
	b := p.binding
	return authorization.DecisionContext{PolicyRevision: authorization.Revision(b.PolicyVersion), CorrelationID: b.CorrelationID, Request: authorization.Request{Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{ID: authorization.SubjectID(b.ActorID), Kind: b.ActorKind}, Action: authorization.Action(b.OperationID), Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(b.UserID)}}}
}
func (p *bearerIssuePhase) query() identity.RecoveryQuery {
	b := p.binding
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID}
}
func (p *bearerIssuePhase) permission(ctx context.Context) error {
	c := p.origin.capsule
	spec, err := p.source.Bindings()
	if err != nil {
		return err
	}
	caller := p.caller()
	caller.Request.Action = "session:bearer-issue"
	caller.Request.Resource = authorization.Resource{Type: "session", ID: authorization.ResourceID(spec.SessionID), Attributes: authorization.Attributes{"bearer.audience": authorization.StringValue(c.Audience), "bearer.origin": authorization.StringValue(c.Origin), "bearer.transport": authorization.StringValue(string(c.Transport)), "bearer.lifetime_us": authorization.IntValue(c.LifetimeMicroseconds), "session.version": authorization.StringValue(strconv.FormatUint(spec.Version, 10)), "session.family": authorization.StringValue(spec.FamilyID), "session.family_version": authorization.StringValue(strconv.FormatUint(spec.FamilyVersion, 10))}}
	x := p.owner.authorizer.config.Execution
	return (&IssueExecutor{authorize: x.Authorization, clock: x.Clock}).allow(ctx, caller)
}
func (p *bearerIssuePhase) declare(r *kernel.ContributorRegistry) error {
	spec, err := p.source.Bindings()
	if err != nil {
		return err
	}
	feature := kernel.SessionBearerIssueRegistration()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return err
	}
	b := p.binding
	v := strconv.FormatUint(spec.Version, 10)
	record, err := builder.Build(audit.RecordInput{OccurredAt: p.owner.authorizer.config.Execution.Clock.Now().UTC(), Action: "identity.session.issue_bearer", Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "session", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.id": b.RecordID, "aggregate.type": "session", "aggregate.before_version": v, "aggregate.after_version": v, "retention.class": "protected"}})
	if err != nil {
		return err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, feature.Operation, "session", record)
	if err != nil {
		return err
	}
	p.plan = kernel.CommandPlan{Contributors: r.Descriptors(), Feature: &feature, SubjectType: "session", SessionBearerSourceVersion: spec.Version, CommandCounters: &p.counters, Capability: &p.origin.plan, Audits: []kernel.AuditPlan{{EventType: "identity.session.issue_bearer", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "protected", RetentionPolicyVersion: p.owner.authorizer.config.Execution.AuditRetentionVersion, BindingDigest: digest, MaxRecordBytes: 16384, MaxAggregateBytes: 16384}}}
	return nil
}
func (p *bearerIssuePhase) ValidateFeaturePreparation(c identity.Command, plan kernel.CommandPlan) error {
	return p.ValidateFeatureCommand(c, plan)
}
func (p *bearerIssuePhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	spec, err := p.source.Bindings()
	if err != nil || p.command == (identity.Command{}) || c != p.command || plan.Feature == nil || *plan.Feature != kernel.SessionBearerIssueRegistration() || plan.SessionBearerSourceVersion != spec.Version || plan.Lifecycle != nil || plan.SubjectType != "session" || plan.CommandCounters == nil || *plan.CommandCounters != p.counters || plan.Capability == nil || *plan.Capability != p.origin.plan || !slices.Equal(plan.Audits, p.plan.Audits) {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *bearerIssuePhase) checkTime(now time.Time) error {
	c := p.origin.capsule
	at, err := p.source.DeadlineInstant(now)
	if err != nil {
		return identity.ForbiddenError{}
	}
	lifetime, err := p.source.Lifetime(at)
	spec, _ := p.source.Bindings()
	if err != nil || !lifetime.Fresh || stampedAhead(now, c.IssuedAt) || !now.Before(c.ExpiresAt) || !now.Before(c.BearerExpiresAt) || !now.Before(spec.Authentication.Proof.IssuedAt.Add(15*time.Minute)) {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *bearerIssuePhase) requireSource(ctx context.Context, w kernel.Work, c identity.Command) error {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || c != p.command || b != p.binding || feature != kernel.SessionBearerIssueRegistration() || life != (kernel.LifecyclePlan{}) {
		return identity.ForbiddenError{}
	}
	cfg := p.owner.authorizer.config
	directory, credential, policy, err := OriginalSessionAdmission(cfg.Source.Profile, p.source, b)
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
	if err = RequireSession(ctx, w, cfg.Source.Repository, p.source); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return p.checkTime(now)
}
func (p *bearerIssuePhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.requireSource(ctx, w, c); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err == nil {
		p.issued = now
	}
	return err
}
func (p *bearerIssuePhase) outputContext(generation uint64) (envelope.Context, error) {
	if generation == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	digest, err := bearerAuthorizeDigest("identity-session-bearer-alias-v1", struct {
		Deployment string
		Binding    identity.CommandBinding
		Generation uint64
		Capsule    string
	}{p.owner.authorizer.config.Deployment, p.binding, generation, p.origin.digest})
	if err != nil {
		return envelope.Context{}, err
	}
	return envelope.NewContext(map[string]string{"profile": "identity-session-bearer-alias-v1", "binding": digest})
}

type bearerAliasOutput struct {
	Lookup   session.TokenDigest
	IssuedAt time.Time
}

func (p *bearerIssuePhase) GenerateFeaturePreparation(ctx context.Context, c identity.Command, generation uint64) ([]byte, error) {
	if c != p.command || p.issued.IsZero() || p.checkTime(p.owner.authorizer.config.Execution.Clock.Now()) != nil {
		return nil, identity.ForbiddenError{}
	}
	token, err := session.NewToken(32)
	if err != nil {
		return nil, err
	}
	lookup, err := token.Digest(p.owner.authorizer.config.Source.Validation.LookupKeys[0], string(p.binding.TenantID))
	if err != nil {
		return nil, err
	}
	p.token = token
	plain, err := json.Marshal(bearerAliasOutput{lookup, p.issued})
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	aad, err := p.outputContext(generation)
	if err != nil {
		return nil, err
	}
	cfg := p.owner.authorizer.config
	sealed, err := cfg.Envelopes.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: cfg.EnvelopeKey, Context: aad})
	if err != nil {
		return nil, err
	}
	return sealed.MarshalBinary()
}
func (p *bearerIssuePhase) RestoreFeaturePreparation(ctx context.Context, c identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	defer clear(wire)
	deny := func() (identity.Command, kernel.CommandPlan, error) {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	if c != p.command {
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
	plain, err := p.owner.authorizer.config.Envelopes.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if err != nil {
		return deny()
	}
	defer clear(plain)
	var output bearerAliasOutput
	if json.Unmarshal(plain, &output) != nil || output.Lookup.KeyVersion == 0 || output.Lookup.Sum == ([32]byte{}) || output.IssuedAt.Before(p.origin.capsule.IssuedAt) || output.IssuedAt.After(p.issued) {
		return deny()
	}
	p.issued = output.IssuedAt
	p.lookup, p.outputDigest, p.generation = output.Lookup, sha256.Sum256(wire), generation
	return p.command, p.plan, nil
}
func (p *bearerIssuePhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := w.RequireFeatureCommand(ctx, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.requireSource(ctx, w, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	wire, generation, err := w.FeaturePreparationOutput(p)
	defer clear(wire)
	if err != nil || generation != p.generation || sha256.Sum256(wire) != p.outputDigest {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	id, _ := base64.RawURLEncoding.DecodeString(string(p.binding.CommandID))
	spec, _ := p.source.Bindings()
	effect, err := p.effectDigest()
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	lookupCommitment := bearerAliasLookupCommitment(p.lookup)
	n, err := w.Exec(ctx, bearerAliasInsertSQL(p.owner.native.schema), string(p.binding.TenantID), id, p.binding.OperationID, lookupCommitment[:], p.issued, effect[:])
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	n, err = w.Exec(ctx, bearerAliasPayloadInsertSQL(p.owner.native.schema), string(p.binding.TenantID), id, string(p.binding.UserID), spec.SessionID, strconv.FormatUint(spec.Version, 10), p.origin.capsule.Audience, int64(p.lookup.KeyVersion), p.lookup.Sum[:], p.origin.capsule.BearerExpiresAt)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if n != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	p.applied = true
	return identity.FeatureReceipt{Operation: kernel.SessionBearerIssueRegistration().Operation, BeforeVersion: spec.Version, AfterVersion: spec.Version}, nil
}
func (p *bearerIssuePhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if !p.applied {
		return identity.ForbiddenError{}
	}
	return p.requireSource(ctx, w, c)
}
func (p *bearerIssuePhase) effectDigest() ([32]byte, error) {
	wire, err := json.Marshal(struct {
		Binding          identity.CommandBinding
		Capsule          string
		LookupCommitment [32]byte
		IssuedAt         time.Time
	}{p.binding, p.origin.digest, bearerAliasLookupCommitment(p.lookup), p.issued.UTC()})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append([]byte("identity-session-bearer-alias-effect-v1\x00"), wire...)), nil
}
func (p *bearerIssuePhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	b, feature, life, err := w.FeatureScope(p)
	if err != nil || b != p.binding || feature != kernel.SessionBearerIssueRegistration() || life != (kernel.LifecyclePlan{}) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	// This native effect evidence is retained with the original journal FK;
	// it is not a second reservation, replay or command authority.
	id, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	rows, err := w.Query(ctx, bearerAliasRecoverySQL(p.owner.native.schema), string(b.TenantID), id, b.OperationID)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return kernel.RecoveryUnknown, rows.Err()
		}
		return kernel.RecoveryNotCommitted, nil
	}
	if err := p.checkEffectRow(rows); err != nil || rows.Next() || rows.Err() != nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	// Recovery checks the retained selected plan's source version through the
	// kernel receipt decoder. It never uses an alias row to issue a credential.
	return kernel.RecoveryCommitted, nil
}

func bearerAliasLookupCommitment(lookup session.TokenDigest) [32]byte {
	wire, _ := json.Marshal(lookup)
	return sha256.Sum256(append([]byte("identity-session-bearer-lookup-commitment-v1\x00"), wire...))
}

func (p *bearerIssuePhase) checkEffectRow(row interface{ Scan(...any) error }) error {
	var commitment, effect []byte
	var issued time.Time
	if row.Scan(&commitment, &issued, &effect) != nil || len(commitment) != 32 || len(effect) != 32 || p.lookup == (session.TokenDigest{}) || !issued.Equal(p.issued) {
		return identity.UnavailableError{}
	}
	expectedLookup := bearerAliasLookupCommitment(p.lookup)
	expected, err := p.effectDigest()
	if err != nil || [32]byte(commitment) != expectedLookup || [32]byte(effect) != expected {
		return identity.UnavailableError{}
	}
	return nil
}
