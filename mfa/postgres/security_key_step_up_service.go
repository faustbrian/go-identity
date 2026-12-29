package mfapostgres

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// SecurityKeyStepUpPrimary is the current session's custody for one
// security-key step-up command. Command binds the session to the feature
// command; Check fences the original session, synchronizer and current
// primary owners again inside the command's protected Work and must
// propagate every error. Neither grants factor authority.
type SecurityKeyStepUpPrimary interface {
	Check(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error
	Deadline() (time.Time, error)
	Original() (session.Session, error)
	Command(identity.CommandBinding, []identity.FeatureField) (identity.Command, error)
}

// SecurityKeyStepUpPrimarySource authenticates the caller's real current
// session and CSRF synchronizer for a step-up request before anything is
// observed, so a refused caller writes nothing and learns nothing. Options
// uses the request-key owner's assigned command; verify the submitted one.
// Neither consumes, renews or creates anything.
type SecurityKeyStepUpPrimarySource interface {
	PrepareSecurityKeyStepUpOptions(context.Context, mfa.SecurityKeyStepUpOptionsRequest, identity.CommandID) (SecurityKeyStepUpPrimary, error)
	PrepareSecurityKeyStepUpVerify(context.Context, mfa.SecurityKeyStepUpVerifyRequest) (SecurityKeyStepUpPrimary, error)
}

// SecurityKeyActiveStepUpConfig selects security-key step-up proofs for
// organization owner actions. Protocol is the identified WebAuthn
// configuration; its assertions always require user verification. Store is
// the native WebAuthn store with the security-key step-up stage installed.
// OrganizationActions is the closed, non-empty set of owner actions
// (identity.organization.archive, restore, delete, owner-transfer) a proof
// may be issued for. Signing, VerificationKeys, Issuer, Environment and
// Audience are the existing signed reauthentication frame; retain public
// keys while issued proofs may be consumed. TTL caps proof lifetime at
// 1s..5min; the original session may end it earlier. Risk and Counters
// protect options and verify as credential mutations. FactorUpdate also
// selects identity.mfa.factor-update proofs, each bound to the one factor it
// may change; OrganizationActions may then be empty. Disable likewise
// selects identity.mfa.disable proofs, each bound to the key it disables.
// Install SecurityKeyStepUpMigrationSource first,
// SecurityKeyStepUpTargetMigrationSource before selecting FactorUpdate, and
// SecurityKeyDisableMigrationSource through its cutover before selecting
// Disable.
// Owners are borrowed.
type SecurityKeyActiveStepUpConfig struct {
	ConfigurationID, PolicyID     string
	PolicyVersion                 uint64
	MaximumDuration               time.Duration
	Coordinator                   kernel.CoordinatorConfig
	RequestKeys                   kernel.RequestKeyConfig
	Protocol                      webauthn.Config
	Store                         *webauthnpg.Store
	Primary                       SecurityKeyStepUpPrimarySource
	OrganizationActions           []auth.Purpose
	FactorUpdate                  bool
	Disable                       bool
	SigningKey                    FactorVerificationSigningKey
	VerificationKeys              map[string]ed25519.PublicKey
	Issuer, Environment, Audience string
	TTL                           time.Duration
	Risk                          risk.ProtectedProviderAdmissionCustodyConfig
	Counters                      riskpg.Config
}

// Format prevents configuration disclosure.
func (SecurityKeyActiveStepUpConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeyActiveStepUpConfig(redacted)"))
}

// MarshalJSON rejects implicit configuration export.
func (SecurityKeyActiveStepUpConfig) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText rejects implicit configuration export.
func (SecurityKeyActiveStepUpConfig) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

// SecurityKeyActiveStepUpService issues an organization owner action proof
// from the account's confirmed security key. Options creates a WebAuthn
// assertion ceremony bound to the current session, its version, the action
// and the organization; verify verifies the assertion, advances the key's
// signature counter, consumes the ceremony and stores one signed one-use
// proof in a single Work. It issues no session. Concurrent calls own
// separate phases; borrowed owners must outlive them.
//
// The ceremony is bound to the session, its version, the action and the
// organization, not to the account's factor generation. Verify reads and
// fences the current generation in its own Work, and the action consumer
// re-checks the proof's generation when it consumes it, so a removed or
// replaced key is refused at either point. A generation bump that leaves
// the same key confirmed (another factor change for the account) issues the
// proof under the new generation.
type SecurityKeyActiveStepUpService struct{ state *securityKeyStepUpState }

var _ mfa.SecurityKeyStepUpService = (*SecurityKeyActiveStepUpService)(nil)

type securityKeyStepUpState struct {
	pool     *database.Pool
	config   SecurityKeyActiveStepUpConfig
	domain   kernel.Contributor
	counters *riskpg.Repository
	custody  risk.ProtectedProviderAdmissionCustody
	protocol webauthn.Service
	identity [32]byte
	mu       sync.Mutex
	inflight map[identity.CommandID]*securityKeyStepUpPhase
}

// Format prevents diagnostics from traversing service custody.
func (SecurityKeyActiveStepUpService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeyActiveStepUpService(redacted)"))
}

// MarshalJSON rejects implicit service export.
func (SecurityKeyActiveStepUpService) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText rejects implicit service export.
func (SecurityKeyActiveStepUpService) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

// securityKeyStepUpOperation is the step-up's native operation. Options
// issues a challenge and moves no record, so it is record-free; verify
// names the confirmed factor whose credential it advances.
func securityKeyStepUpOperation(verify bool) identity.FeatureOperation {
	if verify {
		return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-step-up-verify", SchemaID: "mfa-security-key-step-up-verify", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	}
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-step-up-options", SchemaID: "mfa-security-key-step-up-options", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted}
}

// NewSecurityKeyActiveStepUpService freezes composition without IO.
func NewSecurityKeyActiveStepUpService(pool *database.Pool, c SecurityKeyActiveStepUpConfig) (*SecurityKeyActiveStepUpService, error) {
	if pool == nil || pool.Raw() == nil || c.Store == nil || nilEnrollmentPrimary(c.Primary) || c.PolicyVersion == 0 ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second || c.TTL < time.Second || c.TTL > 5*time.Minute || c.TTL%time.Microsecond != 0 ||
		c.Coordinator.QueryPolicy == nil || c.Coordinator.MaximumDuration <= 0 || c.Coordinator.MaximumDuration > c.MaximumDuration ||
		c.Counters.CommandCounters == nil || !c.Counters.EnforceLockouts || c.Protocol.TenantID == "" || len(c.Protocol.RelyingParty.Origins) == 0 ||
		c.SigningKey.sign == nil || c.SigningKey.public == nil || len(c.VerificationKeys) < 1 || len(c.VerificationKeys) > 32 {
		return nil, invalidAuthority()
	}
	for _, value := range []string{c.ConfigurationID, c.PolicyID, c.Issuer, c.Environment, c.Audience} {
		if !enrollmentText(value, 128) {
			return nil, invalidAuthority()
		}
	}
	actions, ok := organizationStepUpActions(c.OrganizationActions)
	if !ok || len(actions) == 0 && !c.FactorUpdate && !c.Disable {
		return nil, invalidAuthority()
	}
	c.OrganizationActions = actions
	c.VerificationKeys = maps.Clone(c.VerificationKeys)
	for id, key := range c.VerificationKeys {
		if !factorEvidenceKeyID(id) || len(key) != ed25519.PublicKeySize {
			return nil, invalidAuthority()
		}
		c.VerificationKeys[id] = slices.Clone(key)
	}
	keyID, public := c.SigningKey.public()
	if !bytes.Equal(c.VerificationKeys[keyID], public) {
		return nil, invalidAuthority()
	}
	if c.Coordinator.AdmissionPolicy == nil {
		copy := *c.Coordinator.QueryPolicy
		c.Coordinator.AdmissionPolicy = &copy
	}
	query, admission := *c.Coordinator.QueryPolicy, *c.Coordinator.AdmissionPolicy
	c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &admission
	c.Coordinator.RetainedFingerprintKeys = maps.Clone(c.Coordinator.RetainedFingerprintKeys)
	c.Protocol.RelyingParty.Origins = slices.Clone(c.Protocol.RelyingParty.Origins)
	s := &securityKeyStepUpState{pool: pool, config: c, inflight: map[identity.CommandID]*securityKeyStepUpPhase{}}
	var err error
	if s.domain, err = kernel.NewRepository(pool, kernel.Config{MaximumDuration: c.MaximumDuration}); err != nil {
		return nil, err
	}
	if s.counters, err = riskpg.NewRepository(c.Counters); err != nil {
		return nil, invalidAuthority()
	}
	if s.custody, err = risk.NewProtectedProviderAdmissionCustody(c.Risk); err != nil || s.custody.ValidateCounterPolicy(c.Counters.CommandCounters.Policy) != nil {
		return nil, invalidAuthority()
	}
	for _, verify := range []bool{false, true} {
		policy, err := c.Counters.CommandCounters.Policy.Admit(risk.Action(securityKeyStepUpOperation(verify).OperationID))
		if err != nil || policy.Profile.Class != risk.CredentialMutation {
			return nil, invalidAuthority()
		}
	}
	if s.protocol, err = webauthn.New(c.Protocol, webauthn.Dependencies{Store: &securityKeyStepUpStore{Store: c.Store, state: s}}); err != nil {
		return nil, invalidAuthority()
	}
	frame, err := json.Marshal(struct {
		Configuration, Policy, Namespace, RP string
		PolicyVersion                        uint64
		Duration, TTL                        time.Duration
		Admission, Query, Request            uint64
		Actions                              []auth.Purpose
		Key, Issuer, Environment, Audience   string
		Public                               ed25519.PublicKey
	}{c.ConfigurationID, c.PolicyID, c.RequestKeys.Namespace, c.Protocol.RelyingParty.ID, c.PolicyVersion, c.MaximumDuration, c.TTL, admission.PolicyVersion, query.PolicyVersion, c.RequestKeys.Policy.PolicyVersion, c.OrganizationActions, keyID, c.Issuer, c.Environment, c.Audience, public})
	if err != nil {
		return nil, invalidAuthority()
	}
	s.identity = sha256.Sum256(append([]byte("mfa-security-key-step-up-config-v1\x00"), frame...))
	for _, verify := range []bool{false, true} {
		if _, _, err := s.coordinator(&securityKeyStepUpPhase{state: s, verify: verify}); err != nil {
			return nil, invalidAuthority()
		}
	}
	return &SecurityKeyActiveStepUpService{state: s}, nil
}

func (s *securityKeyStepUpState) coordinator(p kernel.Contributor) (*kernel.Coordinator, []kernel.ContributorDescriptor, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	r, err := kernel.NewContributorRegistry([]kernel.Contributor{s.domain, s.counters, audits, lifecycle, p})
	if err != nil {
		return nil, nil, err
	}
	c, err := kernel.NewCoordinatorWithRequestKeys(s.pool, r, s.config.Coordinator, s.config.RequestKeys)
	return c, r.Descriptors(), err
}

func (s *securityKeyStepUpState) enter(id identity.CommandID, p *securityKeyStepUpPhase) (func(), error) {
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

func (s *securityKeyStepUpState) lookup(id identity.CommandID) *securityKeyStepUpPhase {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inflight[id]
}

// admit checks a request's tenant, origin, action and caller before any IO.
func (s *securityKeyStepUpState) admit(tenant identity.TenantID, origin string, action auth.Purpose, caller authorization.DecisionContext, verify bool) (identity.UserID, error) {
	purpose := slices.Contains(s.config.OrganizationActions, action) || s.config.FactorUpdate && action == mfa.SecurityKeyFactorUpdatePurpose || s.config.Disable && action == mfa.SecurityKeyDisablePurpose
	if tenant != s.config.Protocol.TenantID || !slices.Contains(s.config.Protocol.RelyingParty.Origins, origin) || !purpose {
		return "", identity.ForbiddenError{}
	}
	op := securityKeyStepUpOperation(verify)
	if caller.Validate() != nil || caller.Request.Tenant != authorization.TenantID(tenant) || caller.Request.Subject.Kind != authorization.SubjectUser || caller.Request.Action != authorization.Action(op.OperationID) || caller.Request.Subject.ID == "" {
		return "", identity.ForbiddenError{}
	}
	return identity.UserID(caller.Request.Subject.ID), nil
}

// StepUpOptions authenticates the caller's current session, reads the
// account's confirmed security key and issues assertion options for it,
// bound to the session, its version, the action and the organization. A
// retry with the same key recovers only the original command's metadata and
// never reissues a challenge.
func (s *SecurityKeyActiveStepUpService) StepUpOptions(ctx context.Context, r mfa.SecurityKeyStepUpOptionsRequest) (out mfa.SecurityKeyStepUpOptionsResult, err error) {
	if ctx == nil || s == nil || s.state == nil || r.Validate() != nil {
		return out, invalidAuthority()
	}
	state := s.state
	user, err := state.admit(r.TenantID, r.Origin, r.Purpose, r.Caller, false)
	if err != nil {
		return out, err
	}
	ctx, stop := context.WithTimeout(ctx, state.config.MaximumDuration)
	defer stop()
	op := securityKeyStepUpOperation(false)
	p := &securityKeyStepUpPhase{state: state, user: user, tenant: r.TenantID, action: r.Purpose, organization: r.OrganizationID, target: string(r.FactorID), network: r.Network}
	p.coordinator, p.contributors, err = state.coordinator(p)
	if err != nil {
		return out, err
	}
	intent, err := securityKeyStepUpOptionsIntent(r, state.identity)
	if err != nil {
		return out, err
	}
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}
	admitted, err := p.coordinator.ResolveRequestKey(ctx, scope, r.IdempotencyKey, intent, securityKeyRequestCaller(r.Caller, scope, state.config.RequestKeys.Policy.PolicyVersion))
	if err != nil {
		return out, err
	}
	id := admitted.CommandID
	out.CommandID, out.Outcome = id, identity.CommitOutcomeUnknown
	q := identity.RecoveryQuery{CommandID: id, TenantID: r.TenantID, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, OperationID: op.OperationID}
	// The session is authenticated before the original command is observed,
	// so a refused caller learns nothing of it but its ID.
	if p.primary, err = state.config.Primary.PrepareSecurityKeyStepUpOptions(ctx, r, id); err != nil {
		return out, err
	}
	receipt, found, err := securityKeyMetadata(ctx, p.coordinator, q, r.Caller)
	if found {
		out.Replayed, out.Outcome = true, receipt.Outcome
		return out, err
	}
	if err != nil {
		return out, err
	}
	if err := p.load(ctx); err != nil {
		return out, err
	}
	leave, err := state.enter(id, p)
	if err != nil {
		return out, err
	}
	options, nativeErr := state.protocol.BeginAssertion(ctx, webauthn.BeginAssertionRequest{
		Context:            webauthn.CeremonyContext{CommandID: id, TenantID: r.TenantID, UserID: user, ActorID: identity.ActorID(user), CorrelationID: string(id)},
		Origin:             r.Origin,
		UserHandle:         p.factor.UserHandle,
		AllowedCredentials: [][]byte{p.factor.CredentialID},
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

// StepUpVerify authenticates the caller's current session, verifies the
// assertion for the ceremony OptionsCommandID issued under the same
// session, version, action and organization, and stores one signed one-use
// proof in the same Work that advances the key's counter and consumes the
// ceremony. A ceremony issued for another scope is refused before any
// reservation. A retry of a committed command returns its outcome only,
// never the proof. The retry reads the confirmed key first, so once the key
// is removed a retry of a committed verify is refused with 403;
// RecoverStepUpVerify still reports the committed outcome.
func (s *SecurityKeyActiveStepUpService) StepUpVerify(ctx context.Context, r mfa.SecurityKeyStepUpVerifyRequest) (out mfa.SecurityKeyStepUpVerifyResult, err error) {
	if ctx == nil || s == nil || s.state == nil || r.Validate() != nil {
		return out, invalidAuthority()
	}
	state := s.state
	user, err := state.admit(r.TenantID, r.Origin, r.Purpose, r.Caller, true)
	if err != nil {
		return out, err
	}
	ctx, stop := context.WithTimeout(ctx, state.config.MaximumDuration)
	defer stop()
	defer func() {
		if err != nil {
			out.StepUpProof = mfa.ContinuationProof{}
		}
	}()
	op := securityKeyStepUpOperation(true)
	p := &securityKeyStepUpPhase{state: state, verify: true, user: user, tenant: r.TenantID, action: r.Purpose, organization: r.OrganizationID, target: string(r.FactorID), network: r.Network}
	defer p.destroy()
	// Authenticate the current session and synchronizer before anything is
	// observed, so a refused caller writes nothing and learns no outcome.
	if p.primary, err = state.config.Primary.PrepareSecurityKeyStepUpVerify(ctx, r); err != nil {
		return out, err
	}
	p.coordinator, p.contributors, err = state.coordinator(p)
	if err != nil {
		return out, err
	}
	if err := p.load(ctx); err != nil {
		return out, err
	}
	q := identity.RecoveryQuery{CommandID: r.CommandID, TenantID: r.TenantID, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: p.factor.FactorID}
	receipt, found, err := securityKeyMetadata(ctx, p.coordinator, q, r.Caller)
	if found {
		out.Outcome = receipt.Outcome
		return out, err
	}
	if err != nil {
		return out, err
	}
	out.Outcome = identity.CommitOutcomeUnknown
	leave, err := state.enter(r.CommandID, p)
	if err != nil {
		return out, err
	}
	_, nativeErr := state.protocol.VerifyAssertion(ctx, webauthn.VerifyAssertionRequest{
		Context:    webauthn.CeremonyContext{CommandID: r.CommandID, TenantID: r.TenantID, UserID: user, ActorID: identity.ActorID(user), CorrelationID: string(r.CommandID)},
		CeremonyID: string(r.OptionsCommandID), Origin: r.Origin, Response: r.Response, ExpectedVersion: 1, ExpectedCredentialVersion: p.factor.CredentialVersion,
	})
	leave()
	if p.result.Outcome != 0 {
		out.Outcome = p.result.Outcome
	}
	if p.runErr != nil {
		return out, p.runErr
	}
	if nativeErr != nil {
		if p.result.Outcome == 0 {
			// Refused before any reservation: nothing was written.
			out.Outcome = identity.CommitOutcomeNotCommitted
		}
		return out, securityKeyProtocolError(nativeErr)
	}
	if out.Outcome != identity.CommitOutcomeCommitted || !p.applied {
		return out, identity.UnknownCommitError{CommandID: r.CommandID}
	}
	if !time.Now().Before(p.record.Original.Proof.Proof.ExpiresAt) {
		return out, identity.ForbiddenError{}
	}
	out.StepUpProof, err = mfa.NewContinuationProof(p.record.Original.Proof)
	return out, err
}

// RecoverStepUpOptions reconciles original metadata under current
// result-access permission. It never reissues options.
func (s *SecurityKeyActiveStepUpService) RecoverStepUpOptions(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (out mfa.SecurityKeyStepUpOptionsResult, err error) {
	if ctx == nil || s == nil || s.state == nil || q.OperationID != securityKeyStepUpOperation(false).OperationID {
		return out, invalidAuthority()
	}
	result, err := s.recover(ctx, q, caller, false)
	out.CommandID, out.Outcome = q.CommandID, result.Outcome
	return out, err
}

// RecoverStepUpVerify returns the historical outcome only, never the proof.
func (s *SecurityKeyActiveStepUpService) RecoverStepUpVerify(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (out mfa.SecurityKeyStepUpVerifyResult, err error) {
	if ctx == nil || s == nil || s.state == nil || q.OperationID != securityKeyStepUpOperation(true).OperationID {
		return out, invalidAuthority()
	}
	result, err := s.recover(ctx, q, caller, true)
	out.Outcome = result.Outcome
	return out, err
}

func (s *SecurityKeyActiveStepUpService) recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext, verify bool) (identity.CommandResult, error) {
	ctx, stop := context.WithTimeout(ctx, s.state.config.MaximumDuration)
	defer stop()
	c, _, err := s.state.coordinator(&securityKeyStepUpPhase{state: s.state, verify: verify})
	if err != nil {
		return identity.CommandResult{}, err
	}
	return c.RecoverFeatureCommand(ctx, q, caller)
}

// securityKeyStepUpStore runs assertion creation, the step-up credential
// read and finalization through this service's in-flight invocation for
// the same command; every other protocol operation is the native store's.
type securityKeyStepUpStore struct {
	*webauthnpg.Store
	state *securityKeyStepUpState
}

func (s *securityKeyStepUpStore) CreateCeremony(ctx context.Context, input webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	intent, err := input.Intent()
	if err != nil || intent.Kind != "get" {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, identity.ForbiddenError{}
	}
	p := s.state.lookup(intent.Context.CommandID)
	if p == nil || p.verify {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, identity.ForbiddenError{}
	}
	return p.create(ctx, input)
}

// LoadCredential reads the credential only through the step-up stage, which
// refuses a ceremony stored under another scope before any reservation.
func (s *securityKeyStepUpStore) LoadCredential(ctx context.Context, q webauthn.Lookup, id []byte) (webauthn.Credential, error) {
	p := s.state.lookup(q.Context.CommandID)
	if p == nil || !p.verify {
		return webauthn.Credential{}, webauthn.Denied{}
	}
	return s.Store.LoadSecurityKeyStepUpCredential(ctx, q, id, p.scope)
}

func (s *securityKeyStepUpStore) FinalizeAssertion(ctx context.Context, input webauthn.AssertionTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	m, err := input.Mutation()
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, identity.ForbiddenError{}
	}
	p := s.state.lookup(m.Context.CommandID)
	if p == nil || !p.verify {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, identity.ForbiddenError{}
	}
	return p.finalize(ctx, input)
}

// securityKeyStepUpOptionsIntent is the options command's keyed intent. An
// owner action keeps its original fields exactly; a factor-management
// request adds its target, so a keyed retry across the upgrade replays.
func securityKeyStepUpOptionsIntent(r mfa.SecurityKeyStepUpOptionsRequest, configuration [32]byte) (identity.RequestIntent, error) {
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	fields := []identity.FeatureField{
		text("mfa.security-key.origin", r.Origin),
		text("mfa.security-key.network", r.Network),
		text("mfa.security-key.action", string(r.Purpose)),
		text("mfa.security-key.organization", r.OrganizationID),
		{Name: "mfa.security-key.configuration", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: slices.Clone(configuration[:])}},
	}
	if r.FactorID != "" {
		fields = append(fields, text("mfa.security-key.target", string(r.FactorID)))
	}
	return identity.NewRequestIntent(fields)
}
