package mfapostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// SecurityKeyAssertionContinuationSource is the consumer-owned adapter for
// the original primary owner of a password-MFA continuation. Authenticate
// verifies the continuation proof, the browser flow cookie, the original
// primary and the current directory and policy authority for one options
// request, and returns their complete custody. It consumes, renews and
// creates nothing. A source that cannot authenticate every part must refuse.
type SecurityKeyAssertionContinuationSource interface {
	AuthenticateSecurityKeyAssertion(context.Context, mfa.SecurityKeyAssertOptionsRequest) (SecurityKeyAssertionContinuation, error)
}

// SecurityKeyAssertionContinuation is one authenticated continuation's
// custody. Bindings names it; Check fences the original continuation, flow,
// primary and authority again inside the options command's protected Work
// and must propagate every error. Neither grants factor or session
// authority by itself.
type SecurityKeyAssertionContinuation interface {
	Bindings() (SecurityKeyAssertionContinuationBindings, error)
	Check(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error
}

// SecurityKeyAssertionContinuationBindings is the authenticated original
// continuation: its capability grant and issuer, the child and browser flow,
// the user it continues, the original primary command and the policy version
// it was issued under, and the child's absolute expiry. Every field is
// required; the service refuses partial custody.
type SecurityKeyAssertionContinuationBindings struct {
	Grant            capability.Grant
	Issuer           string
	ContinuationID   mfa.ContinuationID
	PreAuthID        identity.PreAuthTransactionID
	UserID           identity.UserID
	PrimaryCommandID identity.CommandID
	PolicyVersion    uint64
	ExpiresAt        time.Time
}

// SecurityKeyAssertionConfig selects native security-key second-factor
// assertion options for password-MFA continuations. Protocol is the
// identified WebAuthn configuration and Store the native store with the
// security-key effect extension. Continuation is the original primary's
// adapter. IntentKey keys the retained request intent; keep it independent
// of other keys and stable while original requests need restoration. Options
// rounds are budgeted by the continuation's attempts: the last attempt is
// never spent on options.
type SecurityKeyAssertionConfig struct {
	ConfigurationID, PolicyID string
	PolicyVersion             uint64
	MaximumDuration           time.Duration
	Coordinator               kernel.CoordinatorConfig
	RequestKeys               kernel.RequestKeyConfig
	Protocol                  webauthn.Config
	Store                     *webauthnpg.Store
	Continuation              SecurityKeyAssertionContinuationSource
	IntentKey                 [32]byte
}

// Format prevents configuration disclosure.
func (SecurityKeyAssertionConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeyAssertionConfig(redacted)"))
}

// SecurityKeyAssertionService runs security-key assertion options through
// the identity kernel and the native WebAuthn protocol owner. It owns no
// transaction, journal or background lifetime.
type SecurityKeyAssertionService struct{ state *securityKeyAssertionState }

var _ mfa.SecurityKeyAssertionService = (*SecurityKeyAssertionService)(nil)

type securityKeyAssertionState struct {
	pool     *database.Pool
	config   SecurityKeyAssertionConfig
	domain   *kernel.Repository
	reader   *SecurityKeyFactorReader
	protocol webauthn.Service
	identity [32]byte
	mu       sync.Mutex
	inflight map[identity.CommandID]*securityKeyAssertionPhase
}

// Format prevents diagnostics from traversing service custody.
func (SecurityKeyAssertionService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeyAssertionService(redacted)"))
}

func securityKeyAssertOptionsOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-assert-options", SchemaID: "mfa-security-key-assert-options", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

// NewSecurityKeyAssertionService freezes composition without IO.
func NewSecurityKeyAssertionService(pool *database.Pool, c SecurityKeyAssertionConfig) (*SecurityKeyAssertionService, error) {
	if pool == nil || pool.Raw() == nil || c.Store == nil || nilEnrollmentPrimary(c.Continuation) || c.PolicyVersion == 0 || c.IntentKey == ([32]byte{}) ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second || c.Coordinator.QueryPolicy == nil ||
		c.Coordinator.MaximumDuration <= 0 || c.Coordinator.MaximumDuration > c.MaximumDuration || c.Protocol.TenantID == "" || len(c.Protocol.RelyingParty.Origins) == 0 {
		return nil, invalidEnrollment()
	}
	for _, value := range []string{c.ConfigurationID, c.PolicyID} {
		if !enrollmentText(value, 128) {
			return nil, invalidEnrollment()
		}
	}
	if c.Coordinator.AdmissionPolicy == nil {
		copy := *c.Coordinator.QueryPolicy
		c.Coordinator.AdmissionPolicy = &copy
	}
	query, admission := *c.Coordinator.QueryPolicy, *c.Coordinator.AdmissionPolicy
	c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &admission
	c.Coordinator.RetainedFingerprintKeys = maps.Clone(c.Coordinator.RetainedFingerprintKeys)
	c.Protocol.RelyingParty.Origins = slices.Clone(c.Protocol.RelyingParty.Origins)
	s := &securityKeyAssertionState{pool: pool, config: c, inflight: map[identity.CommandID]*securityKeyAssertionPhase{}}
	var err error
	if s.domain, err = kernel.NewRepository(pool, kernel.Config{MaximumDuration: c.MaximumDuration}); err != nil {
		return nil, err
	}
	if s.reader, err = NewSecurityKeyFactorReader(pool, c.MaximumDuration); err != nil {
		return nil, err
	}
	if s.protocol, err = webauthn.New(c.Protocol, webauthn.Dependencies{Store: &securityKeyAssertionStore{Store: c.Store, state: s}}); err != nil {
		return nil, invalidEnrollment()
	}
	frame, err := json.Marshal(struct {
		Configuration, Policy, Namespace, RP string
		PolicyVersion                        uint64
		Duration                             time.Duration
		Admission, Query, Request            uint64
	}{c.ConfigurationID, c.PolicyID, c.RequestKeys.Namespace, c.Protocol.RelyingParty.ID, c.PolicyVersion, c.MaximumDuration, admission.PolicyVersion, query.PolicyVersion, c.RequestKeys.Policy.PolicyVersion})
	if err != nil {
		return nil, invalidEnrollment()
	}
	s.identity = sha256.Sum256(append([]byte("mfa-security-key-assertion-config-v1\x00"), frame...))
	if _, _, err := s.coordinator(&securityKeyAssertionPhase{state: s}); err != nil {
		return nil, invalidEnrollment()
	}
	return &SecurityKeyAssertionService{state: s}, nil
}

func (s *securityKeyAssertionState) coordinator(p *securityKeyAssertionPhase) (*kernel.Coordinator, []kernel.ContributorDescriptor, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	r, err := kernel.NewContributorRegistry([]kernel.Contributor{s.domain, audits, lifecycle, p})
	if err != nil {
		return nil, nil, err
	}
	c, err := kernel.NewCoordinatorWithRequestKeys(s.pool, r, s.config.Coordinator, s.config.RequestKeys)
	if err != nil {
		return nil, nil, err
	}
	return c, r.Descriptors(), nil
}

func (s *securityKeyAssertionState) enter(id identity.CommandID, p *securityKeyAssertionPhase) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, busy := s.inflight[id]; busy {
		return nil, identity.InProgressError{CommandID: id, RetryAfter: time.Second}
	}
	s.inflight[id] = p
	return func() {
		s.mu.Lock()
		delete(s.inflight, id)
		s.mu.Unlock()
	}, nil
}

func (s *securityKeyAssertionState) lookup(id identity.CommandID) *securityKeyAssertionPhase {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inflight[id]
}

// AssertOptions authenticates the original continuation, reads its account's
// confirmed security key and issues assertion options for it, charging one
// continuation attempt in the same Work. A retry with the same key recovers
// only the original command's metadata and never reissues a challenge.
func (s *SecurityKeyAssertionService) AssertOptions(ctx context.Context, r mfa.SecurityKeyAssertOptionsRequest) (out mfa.SecurityKeyAssertOptionsResult, err error) {
	if ctx == nil || s == nil || s.state == nil || r.Validate() != nil {
		return out, invalidEnrollment()
	}
	state := s.state
	if r.TenantID != state.config.Protocol.TenantID || !slices.Contains(state.config.Protocol.RelyingParty.Origins, r.Origin) {
		return out, identity.ForbiddenError{}
	}
	op := securityKeyAssertOptionsOperation()
	actor := identity.ActorID(r.Caller.Request.Subject.ID)
	if r.Caller.Request.Subject.Kind != authorization.SubjectServiceAccount || actor == "" {
		return out, identity.ForbiddenError{}
	}
	ctx, stop := context.WithTimeout(ctx, state.config.MaximumDuration)
	defer stop()
	continuation, err := state.config.Continuation.AuthenticateSecurityKeyAssertion(ctx, r)
	if err != nil {
		return out, err
	}
	if nilEnrollmentPrimary(continuation) {
		return out, identity.ForbiddenError{}
	}
	b, err := continuation.Bindings()
	if err != nil || !completeSecurityKeyContinuation(b, r) {
		return out, identity.ForbiddenError{}
	}
	meta, err := state.reader.ReadAssertion(ctx, b.Grant, b.Issuer)
	if err != nil {
		return out, err
	}
	if meta.TenantID != r.TenantID || meta.UserID != b.UserID || meta.ContinuationID != r.ContinuationID || meta.RPID != state.config.Protocol.RelyingParty.ID || string(actor) == string(meta.UserID) {
		return out, identity.ForbiddenError{}
	}
	p := &securityKeyAssertionPhase{state: state, request: r, continuation: continuation, bindings: b, factor: meta, actor: actor}
	coordinator, contributors, err := state.coordinator(p)
	if err != nil {
		return out, err
	}
	p.coordinator, p.contributors = coordinator, contributors
	intent, err := state.intent(r)
	if err != nil {
		return out, err
	}
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: actor, ActorKind: authorization.SubjectServiceAccount, Method: "POST", RouteID: op.OperationID}
	admitted, err := coordinator.ResolveRequestKey(ctx, scope, r.IdempotencyKey, intent, securityKeyRequestCaller(r.Caller, scope, state.config.RequestKeys.Policy.PolicyVersion))
	if err != nil {
		return out, err
	}
	id := admitted.CommandID
	out.CommandID, out.Outcome = id, identity.CommitOutcomeUnknown
	q := identity.RecoveryQuery{CommandID: id, TenantID: r.TenantID, AnonymousFlowID: string(r.PreAuthID), ActorID: actor, ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID}
	// Command observation scopes an anonymous-flow command to its flow, so the
	// caller is re-scoped from the continuation to the pre-auth flow.
	observer := r.Caller.Clone()
	observer.PolicyRevision = authorization.Revision(state.config.Coordinator.QueryPolicy.PolicyVersion)
	observer.Request.Resource = authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(q.AnonymousFlowID)}
	receipt, found, err := securityKeyMetadata(ctx, coordinator, q, observer)
	if found {
		out.Replayed, out.Outcome = true, receipt.Outcome
		return out, err
	}
	if err != nil {
		return out, err
	}
	leave, err := state.enter(id, p)
	if err != nil {
		return out, err
	}
	options, nativeErr := state.protocol.BeginAssertion(ctx, webauthn.BeginAssertionRequest{
		Context:            webauthn.CeremonyContext{CommandID: id, TenantID: r.TenantID, UserID: meta.UserID, ActorID: actor, CorrelationID: string(id)},
		Origin:             r.Origin,
		UserHandle:         meta.UserHandle,
		AllowedCredentials: [][]byte{meta.CredentialID},
	})
	leave()
	if p.result.Outcome != 0 {
		out.Outcome = p.result.Outcome
	}
	if p.runErr != nil {
		return out, p.runErr
	}
	if nativeErr != nil {
		return out, securityKeyProtocolError(nativeErr)
	}
	if out.Outcome != identity.CommitOutcomeCommitted {
		return out, identity.UnknownCommitError{CommandID: id}
	}
	ceremony, ok := options.Ceremony()
	if !ok || ceremony.ID != string(id) || ceremony.ExpiresAt.IsZero() {
		return out, identity.UnknownCommitError{CommandID: id}
	}
	out.ExpiresAt, out.Options = ceremony.ExpiresAt, options
	return out, nil
}

// completeSecurityKeyContinuation refuses partial or foreign custody.
func completeSecurityKeyContinuation(b SecurityKeyAssertionContinuationBindings, r mfa.SecurityKeyAssertOptionsRequest) bool {
	payload := b.Grant.Payload()
	if b.Grant.EnvelopeDigest() == ([32]byte{}) || b.Issuer == "" || payload.Issuer != b.Issuer || payload.Tenant != string(r.TenantID) || payload.ID != string(r.ContinuationID) || b.ContinuationID != r.ContinuationID || b.PreAuthID != r.PreAuthID || b.PolicyVersion == 0 || b.ExpiresAt.IsZero() || !time.Now().Before(b.ExpiresAt) {
		return false
	}
	if _, err := identity.ParseIdentifierID(string(b.UserID)); err != nil {
		return false
	}
	_, err := identity.ParseCommandID(string(b.PrimaryCommandID))
	return err == nil
}

// intent is the original options request's keyed intent. The cookie and
// proof enter only as digests under the intent key.
func (s *securityKeyAssertionState) intent(r mfa.SecurityKeyAssertOptionsRequest) (identity.RequestIntent, error) {
	key := s.config.IntentKey
	defer clear(key[:])
	proof, err := r.Proof.CommandDigest(key, "mfa-security-key-assert-options-proof-v1", 65536)
	if err != nil {
		return identity.RequestIntent{}, err
	}
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("mfa-security-key-assert-options-cookie-v1\x00"))
	_, _ = mac.Write([]byte(r.Cookie.Token()))
	cookie := mac.Sum(nil)
	defer clear(cookie)
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	return identity.NewRequestIntent([]identity.FeatureField{
		text("mfa.security-key.continuation", string(r.ContinuationID)), text("mfa.security-key.flow", string(r.PreAuthID)),
		text("mfa.security-key.origin", r.Origin), text("mfa.security-key.callback", r.Callback),
		text("mfa.security-key.network", r.Network), text("mfa.security-key.device", r.Device),
		{Name: "mfa.security-key.proof", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: proof[:]}},
		{Name: "mfa.security-key.cookie", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: cookie}},
		{Name: "mfa.security-key.configuration", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: s.identity[:]}},
	})
}

// securityKeyAssertionStore runs assertion creation through this service's
// in-flight invocation; every other protocol operation is the native store's.
type securityKeyAssertionStore struct {
	*webauthnpg.Store
	state *securityKeyAssertionState
}

func (s *securityKeyAssertionStore) CreateCeremony(ctx context.Context, input webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	intent, err := input.Intent()
	if err != nil || intent.Kind != "get" {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, identity.ForbiddenError{}
	}
	p := s.state.lookup(intent.Context.CommandID)
	if p == nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, identity.ForbiddenError{}
	}
	return p.create(ctx, input)
}

// securityKeyAssertionPhase is one options invocation's registered participant.
type securityKeyAssertionPhase struct {
	state        *securityKeyAssertionState
	request      mfa.SecurityKeyAssertOptionsRequest
	continuation SecurityKeyAssertionContinuation
	bindings     SecurityKeyAssertionContinuationBindings
	factor       SecurityKeyFactorMetadata
	actor        identity.ActorID
	coordinator  *kernel.Coordinator
	contributors []kernel.ContributorDescriptor
	creation     *webauthnpg.SecurityKeyCreation
	command      identity.Command
	result       identity.CommandResult
	// runErr is the kernel's own error for this command; the protocol owner
	// redacts callback errors, so the service returns this one instead.
	runErr error
}

func (*securityKeyAssertionPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}
func (*securityKeyAssertionPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{securityKeyAssertOptionsOperation()}
}

func (p *securityKeyAssertionPhase) plan() kernel.MFACompletionPlan {
	return kernel.MFACompletionPlan{ID: identity.CommandID(p.factor.ContinuationID), UserID: p.factor.UserID, ScopeDigest: p.factor.ScopeDigest,
		PolicyVersion: p.bindings.PolicyVersion, FactorVersion: p.factor.FactorAuthorityVersion, ContinuationVersion: p.factor.ContinuationVersion}
}

func (p *securityKeyAssertionPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.creation == nil || c != p.command {
		return invalidEnrollment()
	}
	return p.creation.Validate(c, plan)
}

// ApplyFeature fences the original continuation, charges one continuation
// attempt and records the protocol ceremony in the same Work.
func (p *securityKeyAssertionPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if p == nil || p.creation == nil || c != p.command {
		return identity.FeatureReceipt{}, invalidEnrollment()
	}
	if err := p.continuation.Check(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := SpendSecurityKeyOptionsAttempt(ctx, w, p, c, p.plan()); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.creation.Apply(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: securityKeyAssertOptionsOperation()}, nil
}

func (p *securityKeyAssertionPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p == nil || p.creation == nil || c != p.command {
		return invalidEnrollment()
	}
	if err := p.continuation.Check(ctx, w, p, c); err != nil {
		return err
	}
	return p.creation.Check(ctx, w, p, c)
}

// RecoverParticipant reconciles the original options command through the
// native protocol owner: absent protocol effects prove it never committed.
func (p *securityKeyAssertionPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if p == nil || p.state == nil {
		return kernel.RecoveryUnknown, invalidEnrollment()
	}
	return p.state.config.Store.RecoverSecurityKey(ctx, w, p)
}

// create runs the WebAuthn creation callback for this invocation: the
// anonymous-flow options command records the ceremony and spends the
// continuation attempt in one Work.
func (p *securityKeyAssertionPhase) create(ctx context.Context, input webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	bad := func(err error) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	if p.creation != nil {
		return bad(invalidEnrollment())
	}
	intent, err := input.Intent()
	if err != nil {
		return bad(err)
	}
	creation, err := p.state.config.Store.SecurityKeyAssertionCreation(input, webauthnpg.SecurityKeyContinuationScope{ContinuationID: identity.CommandID(p.request.ContinuationID), PreAuthID: p.request.PreAuthID})
	if err != nil {
		return bad(err)
	}
	defer creation.Discard()
	p.creation = creation
	fields, err := creation.Fields()
	if err != nil {
		return bad(err)
	}
	op := securityKeyAssertOptionsOperation()
	id := intent.Context.CommandID
	b := identity.CommandBinding{CommandID: id, TenantID: p.request.TenantID, AnonymousFlowID: string(p.request.PreAuthID), ActorID: p.actor, ActorKind: authorization.SubjectServiceAccount,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: p.state.config.PolicyID, PolicyVersion: p.state.config.PolicyVersion, CorrelationID: intent.Context.CorrelationID}
	fields = append(fields, identity.FeatureField{Name: "factor.parent-command", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(p.bindings.PrimaryCommandID)}})
	command, err := identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields}, p.request.Cookie)
	if err != nil {
		return bad(err)
	}
	p.command = command
	at, err := securityKeyDatabaseTime(ctx, p.state.pool)
	if err != nil {
		p.runErr = err
		return bad(err)
	}
	life := kernel.LifecyclePlan{EventType: "mfa.security-key.challenge-created.v1"}
	subject := securityKeyFeatureSubject{kind: "authentication_attempt", id: string(p.request.PreAuthID), actor: audit.ActorService}
	result, runErr := runSecurityKeyFeatureFor(ctx, p.coordinator, p.contributors, p, b, command, op, life, nil, at, subject, func(ctx context.Context) error {
		now, err := securityKeyDatabaseTime(ctx, p.state.pool)
		if err != nil {
			return err
		}
		return creation.Generate(ctx, now)
	})
	p.result, p.runErr = result, runErr
	if runErr != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, result.Outcome, runErr
	}
	record, challenge, err := creation.Result(result)
	return record, challenge, result.Outcome, err
}
