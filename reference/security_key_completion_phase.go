package reference

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// securityKeyCompletionPhase is one verify invocation's registered native
// MFA completion owner.
type securityKeyCompletionPhase struct {
	state         *passwordSecurityKeyCompletionState
	request       mfa.SecurityKeyAssertVerifyRequest
	lane          *passwordSecurityKeyLane
	continuation  *passwordSecurityKeyContinuation
	factor        mfapg.SecurityKeyFactorMetadata
	child         kernel.CapabilityPlan
	registry      *kernel.ContributorRegistry
	coordinator   *kernel.Coordinator
	admission     risk.ProtectedProviderAdmission
	issuer        *session.SessionIssuer
	delivery      *securityKeyCompletionDelivery
	prepared      session.PreparedIssuance
	finalization  *webauthnpg.SecurityKeyFinalization
	transition    webauthn.AssertionTransition
	base, command identity.Command
	observedUntil time.Time
	preparedAt    time.Time
	result        identity.CommandResult
	runErr        error
	ran, applied  bool
}

type securityKeyCompletionOutput struct {
	Schema     uint32
	Fields     []identity.FeatureField
	Admission  magicTOTPStoredAdmission
	VerifiedAt time.Time
}

func (*securityKeyCompletionPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}
func (*securityKeyCompletionPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{securityKeyCompletionOperation()}
}

func (p *securityKeyCompletionPhase) compose() error {
	a, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return err
	}
	l, err := lifecyclepg.NewContributor()
	if err != nil {
		return err
	}
	p.registry, err = kernel.NewContributorRegistry([]kernel.Contributor{p.state.lanes.lanes[0].source.directory, a, l, p, capabilitypg.NewParticipant()})
	if err != nil {
		return err
	}
	p.coordinator, err = kernel.NewCoordinator(p.state.pool, p.registry, p.state.native.Coordinator)
	if err != nil {
		return err
	}
	p.delivery = &securityKeyCompletionDelivery{}
	p.issuer, err = session.NewMFAPasswordSessionIssuerWithCSRF(p.delivery, p.state.native.Issuance, p.state.native.CSRFKey)
	return err
}

func (p *securityKeyCompletionPhase) actor() identity.ActorID {
	return identity.ActorID(p.request.Caller.Request.Subject.ID)
}

func (p *securityKeyCompletionPhase) query() identity.RecoveryQuery {
	r := p.request
	return identity.RecoveryQuery{CommandID: r.CommandID, TenantID: r.TenantID, AnonymousFlowID: string(r.PreAuthID), ActorID: p.actor(), ActorKind: authorization.SubjectServiceAccount, OperationID: securityKeyCompletionOperation().OperationID}
}

// observer re-scopes the caller to the pre-auth flow that scopes an
// anonymous-flow command for observation.
func (p *securityKeyCompletionPhase) observer() authorization.DecisionContext {
	caller := p.request.Caller.Clone()
	caller.PolicyRevision = authorization.Revision(p.state.native.Coordinator.QueryPolicy.PolicyVersion)
	caller.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(p.request.PreAuthID)}
	return caller
}

func (p *securityKeyCompletionPhase) completion() (kernel.MFACompletionPlan, error) {
	if p.continuation == nil {
		return kernel.MFACompletionPlan{}, invalidSecurityKeyCompletion()
	}
	c, err := p.continuation.continuation.Bindings()
	if err != nil {
		return kernel.MFACompletionPlan{}, err
	}
	digest, err := p.continuation.continuation.ScopeDigest()
	if err != nil {
		return kernel.MFACompletionPlan{}, err
	}
	return kernel.MFACompletionPlan{ID: identity.CommandID(c.ID), UserID: identity.UserID(c.SubjectID), ScopeDigest: digest, PolicyVersion: c.PolicyVersion, FactorVersion: c.FactorVersion, ContinuationVersion: c.Version}, nil
}

func (p *securityKeyCompletionPhase) binding() identity.CommandBinding {
	r, op := p.request, securityKeyCompletionOperation()
	return identity.CommandBinding{CommandID: r.CommandID, TenantID: r.TenantID, AnonymousFlowID: string(r.PreAuthID), ActorID: p.actor(), ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: p.state.config.PolicyID, PolicyVersion: p.state.native.Coordinator.AdmissionPolicy.PolicyVersion, CorrelationID: string(r.CommandID)}
}

func (p *securityKeyCompletionPhase) admitRisk(ctx context.Context) error {
	b := p.binding()
	scope := risk.Context{Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), Attempt: string(b.CommandID)}
	result, err := p.state.evaluation.EvaluateProtectedProviders(ctx, risk.EvaluateRequest{Context: scope, Phase: risk.NonIssuing})
	if err != nil {
		return identity.UnavailableError{}
	}
	p.admission, err = p.state.custody.Prepare(ctx, result, scope)
	return err
}

func (p *securityKeyCompletionPhase) prepareChild(ctx context.Context) error {
	completion, err := p.completion()
	if err != nil {
		return err
	}
	b := p.continuation.bindings
	p.child, err = p.continuation.source.issuer.PrepareMFAConsumption(ctx, p.binding(), completion.UserID, completion.ID, completion.ScopeDigest, b.Issuer, p.request.Proof, b.Grant.EnvelopeDigest(), p.continuation.replayVersion)
	return err
}

// finalize runs the verified assertion through this owner in one command:
// the protocol participant, the original child and continuation and the
// session commit together or not at all.
func (p *securityKeyCompletionPhase) finalize(ctx context.Context, input webauthn.AssertionTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	if p.ran || p.continuation == nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, webauthn.Invalid{Field: "security_key_completion"}
	}
	p.ran = true
	participant, err := p.state.store.SecurityKeyAssertionFinalization(input, webauthnpg.SecurityKeyContinuationScope{ContinuationID: identity.CommandID(p.request.ContinuationID), PreAuthID: p.request.PreAuthID})
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	fields, err := participant.Fields()
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	p.finalization, p.transition = participant, input
	if err = p.originalCommand(fields); err != nil {
		p.runErr = err
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	if err = p.state.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&p.preparedAt); err != nil {
		p.runErr = identity.UnavailableError{}
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, p.runErr
	}
	p.preparedAt = p.preparedAt.UTC().Round(0)
	declaration, err := p.declaration(p.base)
	if err != nil {
		p.runErr = err
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	plan, err := p.coordinator.PrepareFeaturePreparationPlan(p.base, declaration)
	if err != nil {
		p.runErr = err
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	p.result, p.runErr = p.coordinator.ExecutePreparedFeature(ctx, p.base, plan)
	credential, err := participant.Result(p.result)
	if p.runErr != nil {
		return webauthn.Credential{}, p.result.Outcome, p.runErr
	}
	return credential, p.result.Outcome, err
}

// originalCommand is the anonymous-flow command over the browser intent, the
// continuation proof digest and the protocol's assertion digest.
func (p *securityKeyCompletionPhase) originalCommand(protocol []identity.FeatureField) error {
	r := p.request
	key := p.state.identity
	defer clear(key[:])
	digest, err := r.Proof.CommandDigest(key, "security-key-completion-original-proof-v1", 65536)
	if err != nil {
		return err
	}
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	fields := []identity.FeatureField{
		text("factor.continuation", string(r.ContinuationID)), text("factor.ceremony", r.CeremonyID), text("factor.id", p.factor.FactorID),
		text("transport.origin", r.Origin), text("transport.callback", r.Callback), text("transport.network", r.Network), text("transport.device", r.Device),
		text("factor.configuration", p.state.config.ConfigurationID),
		{Name: "factor.proof", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
	}
	spec := identity.FeatureCommandSpec{Binding: p.binding(), Operation: securityKeyCompletionOperation(), Fields: append(fields, protocol...)}
	p.base, err = identity.NewFeaturePreAuthCommand(spec, r.Cookie)
	return err
}

func (p *securityKeyCompletionPhase) declaration(command identity.Command) (kernel.CommandPlan, error) {
	completion, err := p.completion()
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	f, ok := command.Feature()
	if !ok {
		return kernel.CommandPlan{}, invalidSecurityKeyCompletion()
	}
	b := f.Binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	subject := "authentication_attempt"
	seed, err := builder.Build(audit.RecordInput{OccurredAt: p.preparedAt, Action: b.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: subject, ID: b.AnonymousFlowID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subject, "aggregate.id": b.AnonymousFlowID, "aggregate.before_version": "0", "aggregate.after_version": "0", "retention.class": "protected"}})
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, f.Operation, subject, seed)
	if err != nil {
		return kernel.CommandPlan{}, err
	}
	child := p.child
	return kernel.CommandPlan{Contributors: p.registry.Descriptors(), Feature: &kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: f.Operation}, SubjectType: subject, MFACompletion: &completion, Capability: &child,
		Lifecycle: &kernel.LifecyclePlan{EventType: "session.created.v1"}, Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}}, nil
}

func (p *securityKeyCompletionPhase) ValidateMFACompletion(command identity.Command, child kernel.CapabilityPlan, scope kernel.MFACompletionPlan) error {
	want, err := p.completion()
	if err != nil || child != p.child || scope != want || command != p.base && command != p.command {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *securityKeyCompletionPhase) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if p.finalization == nil || plan.Feature == nil || plan.Feature.Contributor != p.Descriptor() || plan.Feature.Operation != securityKeyCompletionOperation() || plan.MFACompletion == nil || plan.Capability == nil {
		return invalidSecurityKeyCompletion()
	}
	if err := p.finalization.Validate(command, plan); err != nil {
		return identity.ForbiddenError{}
	}
	return p.ValidateMFACompletion(command, *plan.Capability, *plan.MFACompletion)
}

func (p *securityKeyCompletionPhase) ValidateFeaturePreparation(command identity.Command, plan kernel.CommandPlan) error {
	if command != p.base {
		return invalidSecurityKeyCompletion()
	}
	return p.ValidateFeatureCommand(command, plan)
}

// browser refuses an expired continuation, primary or invocation window.
func (p *securityKeyCompletionPhase) browser(now time.Time) error {
	c, err := p.continuation.continuation.Bindings()
	if err != nil {
		return identity.ForbiddenError{}
	}
	// The password-primary continuation is stamped by the application clock;
	// now is database time in kernel work.
	at, ok := continuationInstant(now, c.IssuedAt, c.ExpiresAt, c.PrimaryProofExpiresAt)
	if !ok || p.observedUntil.IsZero() || !at.Before(p.observedUntil) {
		return identity.ForbiddenError{}
	}
	return nil
}

// AdmitFeaturePreparation fences the original consumed primary and browser
// flow, the directory, the primary recipient and credential and the policy
// authority before any session is generated. Risk admission is prepared
// afterwards and checked when the feature applies.
func (p *securityKeyCompletionPhase) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, command identity.Command) error {
	if p.continuation == nil || command != p.base && command != p.command {
		return identity.ForbiddenError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if err = p.browser(now); err != nil {
		return err
	}
	return p.continuation.Check(ctx, w, p, command)
}

func (p *securityKeyCompletionPhase) sessionAuthority(id, family string) (session.AuthoritySnapshot, error) {
	a, err := p.continuation.primary.Authority.Bindings()
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	user := p.continuation.primary.Recipient.User.ID
	keys, err := sessionpg.SessionAuthorityKeys(p.request.TenantID, user, family, id)
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	factor, err := mfapg.FactorAuthorityKey(p.request.TenantID, user)
	if err != nil {
		return session.AuthoritySnapshot{}, err
	}
	a.SessionFamily = session.AuthorityBinding{ScopeKey: keys.Family, Version: 1}
	a.Session = session.AuthorityBinding{ScopeKey: keys.Session, Version: 1}
	a.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: factor, Version: p.factor.FactorAuthorityVersion}}
	return session.NewAuthoritySnapshot(a)
}

type securityKeyCompletionAdmission struct{ phase *securityKeyCompletionPhase }

// PrepareFeatureAdmission evaluates the protected risk providers once,
// before any session is generated, and returns the invocation's admission.
func (p *securityKeyCompletionPhase) PrepareFeatureAdmission(ctx context.Context, command identity.Command) (kernel.FeaturePreparationAdmission, error) {
	if p.continuation == nil || command != p.base {
		return nil, invalidSecurityKeyCompletion()
	}
	if err := p.browser(time.Now().UTC()); err != nil {
		return nil, err
	}
	if err := p.admitRisk(ctx); err != nil {
		return nil, err
	}
	a := &securityKeyCompletionAdmission{p}
	return a, a.Check(ctx)
}

// Check rechecks the invocation window and the retained risk admission.
func (a *securityKeyCompletionAdmission) Check(ctx context.Context) error {
	if a == nil || a.phase == nil {
		return invalidSecurityKeyCompletion()
	}
	now := time.Now().UTC()
	if err := a.phase.browser(now); err != nil {
		return err
	}
	return a.phase.admission.CheckAt(ctx, now)
}

// GenerateFeaturePreparation is never used: generation is admission-gated.
func (*securityKeyCompletionPhase) GenerateFeaturePreparation(context.Context, identity.Command, uint64) ([]byte, error) {
	return nil, invalidSecurityKeyCompletion()
}

// Generate prepares the session once, outside SQL, and seals its
// session-owned fields with the retained risk admission.
func (a *securityKeyCompletionAdmission) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	if err := a.Check(ctx); err != nil {
		return nil, err
	}
	p := a.phase
	command := p.base
	if p.continuation == nil || generation == 0 || p.prepared != (session.PreparedIssuance{}) {
		return nil, invalidSecurityKeyCompletion()
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		return nil, err
	}
	family, err := identity.NewSubjectID()
	if err != nil {
		return nil, err
	}
	authority, err := p.sessionAuthority(string(id), string(family))
	if err != nil {
		return nil, err
	}
	c, err := p.continuation.continuation.Bindings()
	if err != nil {
		return nil, err
	}
	remember, err := c.RememberPolicy.Bindings()
	if err != nil {
		return nil, err
	}
	completion, err := p.completion()
	if err != nil {
		return nil, err
	}
	primary := p.continuation.primary
	now := p.state.native.Issuance.Clock.Now().UTC().Truncate(time.Microsecond)
	metadata, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{CommandID: p.request.CommandID, PrimaryCommandID: primary.CommandID, ContinuationID: identity.CommandID(c.ID), ContinuationScopeDigest: completion.ScopeDigest, Method: "security-key",
		FactorID: p.factor.FactorID, EnrollmentVersion: p.factor.EnrollmentVersion, FactorAuthorityVersion: p.factor.FactorAuthorityVersion, ContinuationVersion: c.Version, Remember: remember, VerifiedAt: now, ValidUntil: c.ExpiresAt})
	if err != nil {
		return nil, err
	}
	f, _ := command.Feature()
	spec := session.SessionSpec{SessionID: string(id), FamilyID: string(family), TenantID: p.request.TenantID, UserID: primary.Recipient.User.ID, Audience: c.Audience, Version: 1, FamilyVersion: 1, Remember: c.RememberPolicy, Authority: authority, Authentication: primary.Authentication, IssuedAt: now, LastActivityAt: now}
	p.prepared, err = p.issuer.PrepareMFAPassword(f.Binding, spec, metadata)
	if err != nil {
		return nil, err
	}
	record, ok := p.prepared.Session()
	if !ok {
		return nil, invalidSecurityKeyCompletion()
	}
	fields, err := sessionpg.MFASecurityKeyCompletionSessionFields(record)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(securityKeyCompletionOutput{Schema: 1, Fields: fields, Admission: magicTOTPStoredAdmission(p.admission.Prepared()), VerifiedAt: now})
	defer clear(plain)
	if err != nil || len(plain) > 57344 {
		return nil, invalidSecurityKeyCompletion()
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return nil, err
	}
	sealed, err := p.state.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.state.config.ActiveEnvelopeKeyID, Context: aad})
	if err != nil {
		return nil, err
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) == 0 || len(wire) > 65536 {
		return nil, invalidSecurityKeyCompletion()
	}
	return wire, nil
}

// RestoreFeaturePreparation opens the sealed session fields and restores the
// exact command and plan the prepared session was bound to.
func (p *securityKeyCompletionPhase) RestoreFeaturePreparation(ctx context.Context, original identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	bad := func() (identity.Command, kernel.CommandPlan, error) {
		return identity.Command{}, kernel.CommandPlan{}, invalidSecurityKeyCompletion()
	}
	if p.continuation == nil || original != p.base || len(wire) == 0 || len(wire) > 65536 {
		return bad()
	}
	aad, err := p.outputAAD(generation)
	if err != nil {
		return bad()
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return bad()
	}
	plain, err := p.state.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || len(plain) == 0 || len(plain) > 57344 {
		return bad()
	}
	var stored securityKeyCompletionOutput
	if decodePasswordOTPSendJSON(plain, &stored) != nil || stored.Schema != 1 || len(stored.Fields) == 0 || len(stored.Fields) > 128 || stored.VerifiedAt.IsZero() {
		return bad()
	}
	for _, field := range stored.Fields {
		if !strings.HasPrefix(field.Name, "session.result.") {
			return bad()
		}
	}
	f, _ := original.Feature()
	f.Fields = append(f.Fields, stored.Fields...)
	command, err := identity.NewFeaturePreAuthCommand(f, p.request.Cookie)
	if err != nil {
		return bad()
	}
	record, err := sessionpg.MFASecurityKeyCompletionSession(command)
	if err != nil {
		return bad()
	}
	fields, err := sessionpg.MFASecurityKeyCompletionSessionFields(record)
	if err != nil || !reflect.DeepEqual(fields, stored.Fields) {
		return bad()
	}
	primary := p.continuation.primary
	spec, err := record.Bindings()
	if err != nil || spec.TenantID != p.request.TenantID || spec.UserID != primary.Recipient.User.ID {
		return bad()
	}
	metadata, err := record.MFAAuthentication().Bindings()
	if err != nil || !metadata.VerifiedAt.Equal(stored.VerifiedAt) || metadata.Method != "security-key" || metadata.FactorID != p.factor.FactorID || metadata.EnrollmentVersion != p.factor.EnrollmentVersion || metadata.PrimaryCommandID != primary.CommandID {
		return bad()
	}
	wanted, err := p.sessionAuthority(spec.SessionID, spec.FamilyID)
	if err != nil {
		return bad()
	}
	want, _ := wanted.Bindings()
	have, _ := spec.Authority.Bindings()
	if want != have {
		return bad()
	}
	if p.prepared != (session.PreparedIssuance{}) {
		owned, ok := p.prepared.Session()
		if !ok {
			return bad()
		}
		ownedFields, err := sessionpg.MFASecurityKeyCompletionSessionFields(owned)
		if err != nil || !reflect.DeepEqual(ownedFields, fields) {
			return bad()
		}
	}
	scope := risk.Context{Tenant: string(f.Binding.TenantID), Operation: risk.Action(f.Binding.OperationID), Attempt: string(f.Binding.CommandID)}
	p.admission, err = p.state.custody.Restore(ctx, risk.PreparedProtectedProviderAdmission(stored.Admission), scope)
	if err != nil {
		return bad()
	}
	p.command = command
	plan, err := p.declaration(command)
	return command, plan, err
}

// ApplyFeature fences the original continuation and browser, applies the
// verified assertion, completes the continuation and persists the session in
// this Work. Every error rolls all of them back.
func (p *securityKeyCompletionPhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if command != p.command || command == (identity.Command{}) || p.finalization == nil {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := p.AdmitFeaturePreparation(ctx, w, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.lane.primary.RequireSigninPolicy(ctx, w, p, command, p.continuation.primary.Recipient.User.ID); err != nil {
		return identity.FeatureReceipt{}, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err = p.admission.CheckAt(ctx, now); err != nil {
		return identity.FeatureReceipt{}, err
	}
	locked, err := mfapg.LockSecurityKeyCompletion(ctx, w, p, command, p.factor.FactorID, p.transition, p.state.store)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err = p.finalization.Apply(ctx, w, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err = mfapg.RecordSecurityKeyCompletion(ctx, w, p, command, locked); err != nil {
		return identity.FeatureReceipt{}, err
	}
	receipt, err := p.lane.effect.Apply(ctx, w, p, command, p.continuation.primary.Recipient, locked)
	if err == nil {
		p.applied = true
	}
	return receipt, err
}

func (p *securityKeyCompletionPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if !p.applied || command != p.command {
		return identity.ForbiddenError{}
	}
	if err := p.finalization.Check(ctx, w, p, command); err != nil {
		return err
	}
	// Repeat the original continuation's primary, browser, directory,
	// credential and policy fences after every write, as TOTP and OTP do.
	if err := p.continuation.Check(ctx, w, p, command); err != nil {
		return err
	}
	if err := p.lane.primary.RequireSigninPolicy(ctx, w, p, command, p.continuation.primary.Recipient.User.ID); err != nil {
		return err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if err = p.browser(now); err != nil {
		return err
	}
	return p.admission.CheckAt(ctx, now)
}

// RecoverParticipant reconciles the protocol and session effects together:
// both owners must report the same durable state.
func (p *securityKeyCompletionPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	protocol, err := p.state.store.RecoverSecurityKey(ctx, w, p)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	// Recovery reads only the historical issuance identity, which is the
	// same for every lane, so it needs no lane selection.
	issued, err := p.state.lanes.lanes[0].effect.Recover(ctx, w, p)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if protocol != issued {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return protocol, nil
}

func (p *securityKeyCompletionPhase) outputAAD(generation uint64) (envelope.Context, error) {
	if generation == 0 {
		return envelope.Context{}, invalidSecurityKeyCompletion()
	}
	f, _ := p.base.Feature()
	wire, err := json.Marshal(struct {
		Feature       identity.FeatureCommandSpec
		Generation    uint64
		Configuration [32]byte
	}{f, generation, p.state.identity})
	defer clear(wire)
	if err != nil {
		return envelope.Context{}, err
	}
	mac := hmac.New(sha256.New, p.state.identity[:])
	_, _ = mac.Write(wire)
	return envelope.NewContext(map[string]string{"profile": "identity-security-key-completion-output-v1", "binding": hex.EncodeToString(mac.Sum(nil))})
}

type securityKeyCompletionDelivery struct {
	command     identity.Command
	receipt     identity.CommandResult
	record      session.Session
	deliverable bool
}

func (d *securityKeyCompletionDelivery) ExecuteIssue(ctx context.Context, r session.IssueRequest) (session.IssueExecution, error) {
	if ctx == nil || d == nil || !d.deliverable || ctx.Err() != nil || d.receipt.Outcome != identity.CommitOutcomeCommitted || d.receipt.Validate() != nil {
		return session.IssueExecution{}, invalidSecurityKeyCompletion()
	}
	command, record, ok := r.MFACommand()
	if !ok || command != d.command {
		return session.IssueExecution{}, invalidSecurityKeyCompletion()
	}
	a, err := sessionpg.MFASecurityKeyCompletionSessionFields(record)
	b, other := sessionpg.MFASecurityKeyCompletionSessionFields(d.record)
	if err != nil || other != nil || !reflect.DeepEqual(a, b) {
		return session.IssueExecution{}, invalidSecurityKeyCompletion()
	}
	d.deliverable = false
	return session.IssueExecution{Receipt: d.receipt, Session: d.record}, nil
}

func (*securityKeyCompletionDelivery) RecoverIssue(context.Context, session.IssueRequest) (session.IssueExecution, error) {
	return session.IssueExecution{}, identity.ForbiddenError{}
}

// RestoreFeatureAdmission restores the retained preparation and its risk
// admission for a retry.
func (p *securityKeyCompletionPhase) RestoreFeatureAdmission(ctx context.Context, command identity.Command, generation uint64, wire []byte) (kernel.FeaturePreparationAdmission, error) {
	if _, _, err := p.RestoreFeaturePreparation(ctx, command, generation, wire); err != nil {
		return nil, err
	}
	a := &securityKeyCompletionAdmission{p}
	return a, a.Check(ctx)
}

var (
	_ kernel.MFACompletionContributor               = (*securityKeyCompletionPhase)(nil)
	_ kernel.FeatureAdmissionPreparationContributor = (*securityKeyCompletionPhase)(nil)
)
