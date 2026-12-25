package mfapostgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"sync"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
	"github.com/jackc/pgx/v5"
)

// The request and result types are the mfa domain's security-key
// enrollment port types.
type (
	SecurityKeyOptionsRequest = mfa.SecurityKeyOptionsRequest
	SecurityKeyVerifyRequest  = mfa.SecurityKeyVerifyRequest
	SecurityKeyOptionsResult  = mfa.SecurityKeyOptionsResult
	SecurityKeyVerifyResult   = mfa.SecurityKeyVerifyResult
)

// SecurityKeyEnrollmentPrimarySource is the consumer-owned adapter for the
// original password/session/CSRF owner. Prepare authenticates a new options
// request bound to its command and pending factor; Restore re-authenticates
// a retry from the original retained snapshot; RestoreActivation restores
// the options command's custody for its verify command. None consumes,
// renews or creates anything; the returned custody fences inside the Work.
type SecurityKeyEnrollmentPrimarySource interface {
	PrepareSecurityKeyEnrollment(context.Context, SecurityKeyOptionsRequest, identity.CommandID, string) (SecurityKeyEnrollmentPrimary, error)
	RestoreSecurityKeyEnrollment(context.Context, SecurityKeyOptionsRequest, identity.CommandID, string, []byte) (SecurityKeyEnrollmentPrimary, error)
	RestoreSecurityKeyActivation(context.Context, SecurityKeyVerifyRequest, identity.CommandID, identity.CommandID, string, []byte) (SecurityKeyActivationPrimary, error)
	// AuthenticateSecurityKeySession resolves the bearer to the user's current
	// unrevoked session, checks its CSRF synchronizer, and returns the session
	// ID and version. Verify calls it before admitting the request, so a
	// refused caller writes nothing and learns nothing.
	AuthenticateSecurityKeySession(context.Context, identity.TenantID, bearerauth.BearerCredential, session.CSRFToken, identity.UserID) (string, uint64, error)
}

// SecurityKeyEnrollmentConfig selects native security-key second-factor
// enrollment: registration options create a pending security key and verify
// confirms it as the account's first active factor. An account holds at most
// one security key: options and verify refuse an account with any active
// factor. Protocol is the identified WebAuthn configuration; Store the native
// WebAuthn store with the security-key effect extension installed. Profiles
// must equal the FactorProfiles given to every other MFA owner (SecurityKeys
// set). Install SecurityKeyEnrollmentMigrationSource and
// SecurityKeyFactorMigrationSource before selecting it.
type SecurityKeyEnrollmentConfig struct {
	ConfigurationID, PolicyID string
	PolicyVersion             uint64
	MaximumDuration, TTL      time.Duration
	Coordinator               kernel.CoordinatorConfig
	RequestKeys               kernel.RequestKeyConfig
	Protocol                  webauthn.Config
	Store                     *webauthnpg.Store
	Primary                   SecurityKeyEnrollmentPrimarySource
	ActiveEnvelopeKeyID       string
	Profiles                  FactorProfiles
	// Risk and Counters protect options and verify like TOTP enrollment:
	// counted credential-mutation admission and protected risk evaluation.
	Risk     risk.ProtectedProviderAdmissionCustodyConfig
	Counters riskpg.Config
}

// Format prevents configuration disclosure.
func (SecurityKeyEnrollmentConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeyEnrollmentConfig(redacted)"))
}

// SecurityKeyEnrollmentService runs security-key enrollment through the
// identity kernel and the native WebAuthn protocol owner. It owns no
// transaction, journal or background lifetime.
type SecurityKeyEnrollmentService struct{ state *securityKeyEnrollmentState }

var _ mfa.SecurityKeyEnrollmentService = (*SecurityKeyEnrollmentService)(nil)

type securityKeyEnrollmentState struct {
	pool     *database.Pool
	config   SecurityKeyEnrollmentConfig
	crypto   *envelope.Service
	domain   kernel.Contributor
	counters *riskpg.Repository
	custody  risk.ProtectedProviderAdmissionCustody
	protocol webauthn.Service
	identity [32]byte
	mu       sync.Mutex
	inflight map[identity.CommandID]*securityKeyInvocation
}

// securityKeyInvocation is one synchronous call's custody, looked up by the
// WebAuthn store callback for the same command and removed on return.
type securityKeyInvocation struct {
	options    *securityKeyOptionsPhase
	activation *securityKeyActivationPhase
}

// Format prevents diagnostics from traversing service custody.
func (SecurityKeyEnrollmentService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeyEnrollmentService(redacted)"))
}

func securityKeyOptionsOperation() identity.FeatureOperation { return securityKeyEnrollmentOperation() }

// NewSecurityKeyEnrollmentService freezes composition without IO.
func NewSecurityKeyEnrollmentService(pool *database.Pool, c SecurityKeyEnrollmentConfig, keys *keyring.Provider) (*SecurityKeyEnrollmentService, error) {
	if pool == nil || pool.Raw() == nil || keys == nil || c.Store == nil || nilEnrollmentPrimary(c.Primary) || !c.Profiles.SecurityKeys || c.PolicyVersion == 0 ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second || c.TTL < time.Second || c.TTL > 15*time.Minute || c.TTL%time.Microsecond != 0 ||
		c.Coordinator.QueryPolicy == nil || c.Coordinator.MaximumDuration <= 0 || c.Coordinator.MaximumDuration > c.MaximumDuration ||
		c.Counters.CommandCounters == nil || !c.Counters.EnforceLockouts {
		return nil, invalidEnrollment()
	}
	for _, value := range []string{c.ConfigurationID, c.PolicyID} {
		if !enrollmentText(value, 128) {
			return nil, invalidEnrollment()
		}
	}
	if !enrollmentText(c.ActiveEnvelopeKeyID, 256) || c.Protocol.TenantID == "" {
		return nil, invalidEnrollment()
	}
	if c.Coordinator.AdmissionPolicy == nil {
		copy := *c.Coordinator.QueryPolicy
		c.Coordinator.AdmissionPolicy = &copy
	}
	query, admission := *c.Coordinator.QueryPolicy, *c.Coordinator.AdmissionPolicy
	c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &admission
	c.Coordinator.RetainedFingerprintKeys = maps.Clone(c.Coordinator.RetainedFingerprintKeys)
	s := &securityKeyEnrollmentState{pool: pool, config: c, inflight: map[identity.CommandID]*securityKeyInvocation{}}
	var err error
	if s.domain, err = kernel.NewRepository(pool, kernel.Config{MaximumDuration: c.MaximumDuration}); err != nil {
		return nil, err
	}
	if s.crypto, err = envelope.NewService(keys); err != nil {
		return nil, invalidEnrollment()
	}
	if s.counters, err = riskpg.NewRepository(c.Counters); err != nil {
		return nil, invalidEnrollment()
	}
	if s.custody, err = risk.NewProtectedProviderAdmissionCustody(c.Risk); err != nil || s.custody.ValidateCounterPolicy(c.Counters.CommandCounters.Policy) != nil {
		return nil, invalidEnrollment()
	}
	for _, op := range []identity.FeatureOperation{securityKeyOptionsOperation(), securityKeyActivationOperation()} {
		policy, err := c.Counters.CommandCounters.Policy.Admit(risk.Action(op.OperationID))
		if err != nil || policy.Profile.Class != risk.CredentialMutation {
			return nil, invalidEnrollment()
		}
	}
	if s.protocol, err = webauthn.New(c.Protocol, webauthn.Dependencies{Store: &securityKeyEnrollmentStore{Store: c.Store, state: s}}); err != nil {
		return nil, invalidEnrollment()
	}
	frame, err := json.Marshal(struct {
		Configuration, Policy, Namespace, RP string
		PolicyVersion                        uint64
		TTL, Duration                        time.Duration
		Admission, Query, Request            uint64
	}{c.ConfigurationID, c.PolicyID, c.RequestKeys.Namespace, c.Protocol.RelyingParty.ID, c.PolicyVersion, c.TTL, c.MaximumDuration, c.Coordinator.AdmissionPolicy.PolicyVersion, c.Coordinator.QueryPolicy.PolicyVersion, c.RequestKeys.Policy.PolicyVersion})
	if err != nil {
		return nil, invalidEnrollment()
	}
	s.identity = sha256.Sum256(append([]byte("mfa-security-key-enrollment-config-v1\x00"), frame...))
	if _, _, err := s.coordinator(&securityKeyOptionsPhase{state: s}); err != nil {
		return nil, invalidEnrollment()
	}
	if _, _, err := s.coordinator(&securityKeyActivationPhase{state: s}); err != nil {
		return nil, invalidEnrollment()
	}
	return &SecurityKeyEnrollmentService{state: s}, nil
}

func (s *securityKeyEnrollmentState) coordinator(p kernel.FeatureExecutionContributor) (*kernel.Coordinator, []kernel.ContributorDescriptor, error) {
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

func (s *securityKeyEnrollmentState) enter(id identity.CommandID, inv *securityKeyInvocation) (func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, busy := s.inflight[id]; busy {
		return nil, identity.InProgressError{CommandID: id}
	}
	s.inflight[id] = inv
	return func() {
		s.mu.Lock()
		delete(s.inflight, id)
		s.mu.Unlock()
	}, nil
}

func (s *securityKeyEnrollmentState) lookup(id identity.CommandID) *securityKeyInvocation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inflight[id]
}

func securityKeyRequestCaller(caller authorization.DecisionContext, scope kernel.RequestKeyScope, version uint64) authorization.DecisionContext {
	caller = caller.Clone()
	caller.PolicyRevision = authorization.Revision(version)
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(scope.RouteID)}
	return caller
}

// securityKeyMetadata observes an existing command for a matching retry. It
// returns found=false only when the command was never admitted.
func securityKeyMetadata(ctx context.Context, coordinator *kernel.Coordinator, q identity.RecoveryQuery, caller authorization.DecisionContext) (identity.CommandResult, bool, error) {
	observed, err := coordinator.ObserveCommandAdmission(ctx, q, caller)
	if observed.Absent && err == nil {
		return identity.CommandResult{}, false, nil
	}
	if observed.Validate() != nil {
		if err == nil {
			err = identity.UnavailableError{}
		}
		return identity.CommandResult{}, false, err
	}
	receipt, err := coordinator.RecoverFeatureCommand(ctx, q, caller)
	if receipt.Outcome == identity.CommitOutcomeNotCommitted && receipt.Validate() == nil && errors.Is(err, identity.UnavailableError{}) {
		return receipt, true, identity.NotCommittedError{CommandID: q.CommandID}
	}
	if err == nil {
		switch receipt.Outcome {
		case identity.CommitOutcomeCommitted:
			if receipt.Validate() != nil {
				return identity.CommandResult{}, true, identity.UnavailableError{}
			}
		case identity.CommitOutcomeInProgress:
			err = identity.InProgressError{CommandID: q.CommandID, RetryAfter: receipt.RetryAfter}
		case identity.CommitOutcomeNotCommitted:
			err = identity.NotCommittedError{CommandID: q.CommandID}
		case identity.CommitOutcomeUnknown:
			err = identity.UnknownCommitError{CommandID: q.CommandID}
		case identity.CommitOutcomeInvalid, identity.CommitOutcomeConflict:
			err = identity.UnavailableError{}
		default:
			err = identity.UnavailableError{}
		}
	}
	return receipt, true, err
}

func (s *securityKeyEnrollmentState) userCaller(r authorization.DecisionContext, tenant identity.TenantID, action string) (identity.UserID, error) {
	if r.Validate() != nil || r.Request.Tenant != authorization.TenantID(tenant) || r.Request.Subject.Kind != authorization.SubjectUser || r.Request.Action != authorization.Action(action) || r.Request.Subject.ID == "" {
		return "", identity.ForbiddenError{}
	}
	return identity.UserID(r.Request.Subject.ID), nil
}

// BeginEnrollment admits the original options request, creates the pending
// security key and returns the registration options from that commit.
//
// The factor generation is sealed when the request is first admitted. If it
// advances before Apply (another factor change for the account), the writer's
// fence refuses with a permanent ForbiddenError: a retry with the same key
// recovers that not-committed outcome, and the client starts new options.
func (s *SecurityKeyEnrollmentService) BeginEnrollment(ctx context.Context, r SecurityKeyOptionsRequest) (out SecurityKeyOptionsResult, err error) {
	if ctx == nil || s == nil || s.state == nil || r.IdempotencyKey == (identity.IdempotencyKey{}) || r.TenantID != s.state.config.Protocol.TenantID || len(r.Origin) == 0 || len(r.Origin) > 2048 || len(r.Network) == 0 || len(r.Network) > 128 {
		return out, invalidEnrollment()
	}
	state := s.state
	op := securityKeyOptionsOperation()
	user, err := state.userCaller(r.Caller, r.TenantID, op.OperationID)
	if err != nil {
		return out, err
	}
	ctx, stop := context.WithTimeout(ctx, state.config.MaximumDuration)
	defer stop()
	p := &securityKeyOptionsPhase{state: state, request: r, user: user}
	defer p.destroy()
	coordinator, contributors, err := state.coordinator(p)
	if err != nil {
		return out, err
	}
	p.coordinator, p.contributors = coordinator, contributors
	intent, err := identity.NewRequestIntent([]identity.FeatureField{
		{Name: "mfa.security-key.origin", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: r.Origin}},
		{Name: "mfa.security-key.network", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: r.Network}},
		{Name: "mfa.security-key.configuration", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: state.identity[:]}},
	})
	if err != nil {
		return out, err
	}
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}
	caller := securityKeyRequestCaller(r.Caller, scope, state.config.RequestKeys.Policy.PolicyVersion)
	binding, wire, err := coordinator.ResolvePreparedRequestKey(ctx, scope, r.IdempotencyKey, intent, caller, kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op}, p)
	defer clear(wire)
	if err != nil {
		// The kernel redacts the preparation owner's error; this owner's own
		// denial keeps its class.
		if p.prepErr != nil {
			return out, p.prepErr
		}
		return out, err
	}
	id := binding.Admission.CommandID
	out.CommandID, out.Outcome = id, identity.CommitOutcomeUnknown
	q := identity.RecoveryQuery{CommandID: id, TenantID: r.TenantID, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, OperationID: op.OperationID}
	if err := p.restoreInput(ctx, binding, wire); err != nil {
		return out, err
	}
	q.RecordID = p.input.FactorID
	// The original primary is restored first, so recovery of an interrupted
	// original attempt reconciles its exact primary one-use marker. A caller
	// it refuses learns nothing of the original command but its ID.
	if p.primary, err = state.config.Primary.RestoreSecurityKeyEnrollment(ctx, r, id, p.input.FactorID, p.input.Primary); err != nil {
		return SecurityKeyOptionsResult{CommandID: id}, err
	}
	out.FactorID, out.ExpiresAt = p.input.FactorID, p.input.CreatedAt.Add(state.config.TTL)
	receipt, found, err := securityKeyMetadata(ctx, coordinator, q, r.Caller)
	if found {
		out.Replayed, out.Outcome = true, receipt.Outcome
		return out, err
	}
	if err != nil {
		return out, err
	}
	leave, err := state.enter(id, &securityKeyInvocation{options: p})
	if err != nil {
		return out, err
	}
	options, nativeErr := state.protocol.BeginRegistration(ctx, webauthn.BeginRegistrationRequest{
		Context:    webauthn.CeremonyContext{CommandID: id, TenantID: r.TenantID, UserID: user, ActorID: identity.ActorID(user), CorrelationID: string(id)},
		UserHandle: p.input.UserHandle, Origin: r.Origin,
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
	out.Options = options
	return out, nil
}

// VerifyEnrollment verifies the browser's registration under the client's
// own verify command and confirms the pending security key in the same Work.
// A retry with the same CommandID and request recovers only that command's
// metadata; a changed request under a committed CommandID is a conflict, and
// one racing the original is refused by the kernel's command fence. A factor
// generation that advances before Apply is a permanent ForbiddenError for
// this verify command.
func (s *SecurityKeyEnrollmentService) VerifyEnrollment(ctx context.Context, r SecurityKeyVerifyRequest) (out SecurityKeyVerifyResult, err error) {
	if ctx == nil || s == nil || s.state == nil || r.TenantID != s.state.config.Protocol.TenantID || len(r.Response) == 0 || len(r.Response) > 128<<10 || len(r.Origin) == 0 || len(r.Origin) > 2048 || len(r.Network) == 0 || len(r.Network) > 128 {
		return out, invalidEnrollment()
	}
	id, err := identity.ParseCommandID(string(r.CommandID))
	if err != nil || string(id) == r.CeremonyID {
		return out, invalidEnrollment()
	}
	parent, err := identity.ParseCommandID(r.CeremonyID)
	if err != nil {
		return out, identity.ForbiddenError{}
	}
	state := s.state
	op := securityKeyActivationOperation()
	user, err := state.userCaller(r.Caller, r.TenantID, op.OperationID)
	if err != nil {
		return out, err
	}
	ctx, stop := context.WithTimeout(ctx, state.config.MaximumDuration)
	defer stop()
	// Authenticate the current session and synchronizer before anything is
	// observed, so a refused caller writes nothing and learns no outcome.
	sessionID, sessionVersion, err := state.config.Primary.AuthenticateSecurityKeySession(ctx, r.TenantID, r.Session, r.CSRFToken, user)
	if err != nil {
		return SecurityKeyVerifyResult{}, err
	}
	p := &securityKeyActivationPhase{state: state, request: r, user: user, parent: parent}
	defer p.destroy()
	// The options command's original session must still be the caller's, at
	// the same version; a rotated or foreign session writes nothing.
	if err := p.loadOptions(ctx, false); err != nil {
		return SecurityKeyVerifyResult{}, err
	}
	if sessionID != p.loaded.SessionID || sessionVersion != p.loaded.SessionVersion {
		return SecurityKeyVerifyResult{}, identity.ForbiddenError{}
	}
	coordinator, contributors, err := state.coordinator(p)
	if err != nil {
		return out, err
	}
	p.coordinator, p.contributors = coordinator, contributors
	digest := securityKeyVerifyDigest(state.identity, r)
	input := p.loaded
	input.RequestDigest = digest
	p.input = &input
	out.CommandID, out.FactorID = id, input.FactorID
	q := identity.RecoveryQuery{CommandID: id, TenantID: r.TenantID, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: input.FactorID}
	if replay, found, err := p.replay(ctx, q, digest); found {
		return replay, err
	} else if err != nil {
		return out, err
	}
	out.Outcome = identity.CommitOutcomeUnknown
	// A concurrent attempt under the same command may have committed between
	// the first observation and any later refusal; its outcome wins.
	refusal := func(err error) (SecurityKeyVerifyResult, error) {
		var refused identity.ForbiddenError
		var denied identity.ProofDeniedError
		if errors.As(err, &refused) || errors.As(err, &denied) {
			if replay, found, replayErr := p.replay(ctx, q, digest); found {
				return replay, replayErr
			}
		}
		return out, err
	}
	if err := p.loadPending(ctx); err != nil {
		return refusal(err)
	}
	if p.loaded.FactorID != input.FactorID {
		return refusal(identity.ForbiddenError{})
	}
	at, err := securityKeyDatabaseTime(ctx, state.pool)
	if err != nil {
		return out, err
	}
	input = p.loaded
	input.RequestDigest, input.CreatedAt = digest, at
	p.input = &input
	if p.primary, err = state.config.Primary.RestoreSecurityKeyActivation(ctx, r, id, parent, input.FactorID, p.snapshot); err != nil {
		return refusal(err)
	}
	leave, err := state.enter(id, &securityKeyInvocation{activation: p})
	if err != nil {
		return out, err
	}
	_, nativeErr := state.protocol.VerifyRegistration(ctx, webauthn.VerifyRegistrationRequest{
		Context:    webauthn.CeremonyContext{CommandID: id, TenantID: r.TenantID, UserID: user, ActorID: identity.ActorID(user), CorrelationID: string(id)},
		CeremonyID: r.CeremonyID, Origin: r.Origin, Response: r.Response, ExpectedVersion: 1,
	})
	leave()
	if p.result.Outcome != 0 {
		out.Outcome = p.result.Outcome
	}
	err = p.runErr
	if err == nil && nativeErr != nil {
		err = securityKeyProtocolError(nativeErr)
	}
	if err != nil {
		return refusal(err)
	}
	if out.Outcome != identity.CommitOutcomeCommitted {
		return out, identity.UnknownCommitError{CommandID: id}
	}
	out.Activated = true
	return out, nil
}

// replay observes an existing verify command for this caller. found=false
// means the command was never admitted. A committed command answers only a
// request matching the digest its activation retained: a missing row, a NULL
// digest or another request conflicts, and an unreadable digest is unknown
// (repeat the same request), never a conflict.
func (p *securityKeyActivationPhase) replay(ctx context.Context, q identity.RecoveryQuery, digest [32]byte) (SecurityKeyVerifyResult, bool, error) {
	out := SecurityKeyVerifyResult{CommandID: q.CommandID, FactorID: q.RecordID}
	receipt, found, err := securityKeyMetadata(ctx, p.coordinator, q, p.request.Caller)
	if !found {
		return out, false, err
	}
	if receipt.Outcome == identity.CommitOutcomeCommitted && err == nil {
		retained, readErr := p.retainedDigest(ctx, q.CommandID)
		var refused identity.ForbiddenError
		switch {
		case readErr != nil && !errors.As(readErr, &refused):
			return SecurityKeyVerifyResult{CommandID: q.CommandID, Outcome: identity.CommitOutcomeUnknown}, true, readErr
		case readErr != nil, retained != digest:
			return SecurityKeyVerifyResult{CommandID: q.CommandID}, true, identity.ConflictError{CommandID: q.CommandID}
		}
	}
	out.Replayed, out.Outcome = true, receipt.Outcome
	return out, true, err
}

// securityKeyVerifyDigest is a verify request's retained intent: the
// configuration, ceremony, origin and the exact browser response. The
// network is excluded so a client retrying from another address recovers.
func securityKeyVerifyDigest(configuration [32]byte, r SecurityKeyVerifyRequest) [32]byte {
	response := sha256.Sum256(r.Response)
	h := sha256.New()
	_, _ = h.Write([]byte("mfa-security-key-register-verify-request-v1\x00"))
	_, _ = h.Write(configuration[:])
	for _, part := range []string{r.CeremonyID, r.Origin} {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	_, _ = h.Write(response[:])
	return [32]byte(h.Sum(nil))
}

// retainedDigest reads the request digest the committed activation recorded
// on the factor it confirmed. A factor confirmed before the digest existed,
// or one since removed, has none and cannot be matched.
func (p *securityKeyActivationPhase) retainedDigest(ctx context.Context, id identity.CommandID) ([32]byte, error) {
	activation, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
	if err != nil {
		return [32]byte{}, identity.ForbiddenError{}
	}
	var retained []byte
	err = p.state.pool.Raw().QueryRow(ctx, `SELECT activation_request_digest FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2 AND activation_purpose='identity.mfa.security-key-register-verify' AND activation_command_id=$3`, string(p.request.TenantID), string(p.user), activation).Scan(&retained)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && len(retained) != 32 {
		return [32]byte{}, identity.ForbiddenError{}
	}
	if err != nil {
		return [32]byte{}, enrollmentReadError(ctx)
	}
	return [32]byte(retained), nil
}

// securityKeyProtocolError maps the WebAuthn owner's errors to identity
// errors at the service boundary: a denied or replayed ceremony is a
// definite denial, a malformed response invalid input. No protocol field
// name reaches the caller.
func securityKeyProtocolError(err error) error {
	var denied webauthn.Denied
	var replay webauthn.Replay
	var invalid webauthn.Invalid
	var unavailable webauthn.Unavailable
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.As(err, &denied):
		return identity.ProofDeniedError{}
	case errors.As(err, &replay):
		return identity.ForbiddenError{}
	case errors.As(err, &invalid):
		return identity.InvalidInputError{Field: "security_key_response"}
	case errors.As(err, &unavailable):
		return identity.UnavailableError{}
	}
	return identity.UnavailableError{}
}

// securityKeyEnrollmentStore runs registration creation and finalization
// through the native MFA writers for the in-flight invocation of the same
// command. Every other protocol operation is the native store's.
type securityKeyEnrollmentStore struct {
	*webauthnpg.Store
	state *securityKeyEnrollmentState
}

func (s *securityKeyEnrollmentStore) CreateCeremony(ctx context.Context, input webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	intent, err := input.Intent()
	if err != nil || intent.Kind != "create" {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, identity.ForbiddenError{}
	}
	inv := s.state.lookup(intent.Context.CommandID)
	if inv == nil || inv.options == nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, identity.ForbiddenError{}
	}
	return inv.options.create(ctx, input)
}

func (s *securityKeyEnrollmentStore) FinalizeRegistration(ctx context.Context, input webauthn.RegistrationTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	m, err := input.Mutation()
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	inv := s.state.lookup(m.Context.CommandID)
	if inv == nil || inv.activation == nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, identity.ForbiddenError{}
	}
	return inv.activation.finalize(ctx, input)
}

// securityKeyOptionsInput is the original options request's sealed custody
// in the kernel request-key preparation. A retry restores it unchanged.
type securityKeyOptionsInput struct {
	Schema           uint32
	Binding          identity.CommandBinding
	FactorID         string
	AuthorityVersion uint64
	CreatedAt        time.Time
	UserHandle       []byte
	Origin           string
	SessionID        string
	SessionVersion   uint64
	Primary          []byte
}

// securityKeyOptionsPhase is one options invocation's registered participant.
type securityKeyOptionsPhase struct {
	state        *securityKeyEnrollmentState
	request      SecurityKeyOptionsRequest
	user         identity.UserID
	input        *securityKeyOptionsInput
	primary      SecurityKeyEnrollmentPrimary
	coordinator  *kernel.Coordinator
	contributors []kernel.ContributorDescriptor
	write        *SecurityKeyEnrollmentWrite
	command      identity.Command
	counters     kernel.CommandCounterPlan
	risk         *risk.ProtectedProviderAdmission
	result       identity.CommandResult
	// runErr is the kernel's own error for this command; the protocol owner
	// redacts callback errors, so the service returns this one instead.
	runErr error
	// prepErr is this owner's own error from PrepareRequestKey.
	prepErr error
}

func (*securityKeyOptionsPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}
func (*securityKeyOptionsPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{securityKeyOptionsOperation()}
}
func (p *securityKeyOptionsPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.write == nil || c != p.command {
		return invalidEnrollment()
	}
	return p.write.Validate(c, plan)
}
func (p *securityKeyOptionsPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if p == nil || p.write == nil || c != p.command {
		return identity.FeatureReceipt{}, invalidEnrollment()
	}
	if err := checkSecurityKeyRisk(ctx, w, p.risk); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.write.Apply(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: securityKeyOptionsOperation(), BeforeVersion: 0, AfterVersion: 1}, nil
}
func (p *securityKeyOptionsPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p == nil || p.write == nil || c != p.command {
		return invalidEnrollment()
	}
	if err := p.write.Check(ctx, w, p, c); err != nil {
		return err
	}
	return checkSecurityKeyRisk(ctx, w, p.risk)
}

// RecoverParticipant reconciles the original options command. A retry holds
// no protocol creation, so it restores a recovery-only writer from the
// original retained input and primary.
func (p *securityKeyOptionsPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if p == nil {
		return kernel.RecoveryUnknown, invalidEnrollment()
	}
	if p.write != nil {
		return p.write.Recover(ctx, w, p)
	}
	if p.input == nil || p.primary == nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	in, c := p.input, p.state.config
	m := PendingSecurityKeyMetadata{TenantID: in.Binding.TenantID, UserID: in.Binding.UserID, FactorID: in.FactorID, CreationCommandID: in.Binding.CommandID,
		AuthorityVersion: in.AuthorityVersion, RPID: c.Protocol.RelyingParty.ID, Origin: in.Origin, RPVersion: c.Protocol.RelyingParty.Version,
		UserHandle: in.UserHandle, CreatedAt: in.CreatedAt.UTC().Round(0), ExpiresAt: in.CreatedAt.Add(c.TTL).UTC().Round(0)}
	return newSecurityKeyEnrollmentRecovery(m, c.Store, p.primary).Recover(ctx, w, p)
}

// checkSecurityKeyRisk rechecks the protected risk admission at database time.
func checkSecurityKeyRisk(ctx context.Context, w kernel.Work, a *risk.ProtectedProviderAdmission) error {
	if a == nil {
		return invalidEnrollment()
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	return a.CheckAt(ctx, now)
}

// admitSecurityKeyCommand adds the protected command counters and evaluates
// protected risk for one command, exactly once before its reservation.
func (s *securityKeyEnrollmentState) admitSecurityKeyCommand(ctx context.Context, command identity.Command, b identity.CommandBinding, sessionID, network string, at time.Time) (identity.Command, kernel.CommandCounterPlan, *risk.ProtectedProviderAdmission, error) {
	command, counters, err := s.counters.PrepareCommandCounters(command, risk.Subject{User: string(b.UserID), Session: sessionID, Network: network}, at)
	if err != nil {
		return identity.Command{}, kernel.CommandCounterPlan{}, nil, err
	}
	scope := risk.Context{Tenant: string(b.TenantID), Operation: risk.Action(b.OperationID), Attempt: string(b.CommandID)}
	assessment, err := s.config.Risk.Evaluation.EvaluateProtectedProviders(ctx, risk.EvaluateRequest{Context: scope, Phase: risk.NonIssuing})
	if err != nil {
		return identity.Command{}, kernel.CommandCounterPlan{}, nil, enrollmentReadError(ctx)
	}
	admission, err := s.custody.Prepare(ctx, assessment, scope)
	if err != nil {
		return identity.Command{}, kernel.CommandCounterPlan{}, nil, err
	}
	now, err := securityKeyDatabaseTime(ctx, s.pool)
	if err != nil {
		return identity.Command{}, kernel.CommandCounterPlan{}, nil, err
	}
	if err := admission.CheckAt(ctx, now); err != nil {
		return identity.Command{}, kernel.CommandCounterPlan{}, nil, err
	}
	return command, counters, &admission, nil
}

func (p *securityKeyOptionsPhase) inputAAD(k kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	if p == nil || p.state == nil || k.Namespace != p.state.config.RequestKeys.Namespace || k.Scope.RouteID != securityKeyOptionsOperation().OperationID || k.Scope.Method != "POST" || k.Feature.Contributor != p.Descriptor() || k.Feature.Operation != securityKeyOptionsOperation() || k.PolicyVersion != p.state.config.RequestKeys.Policy.PolicyVersion || k.IntentDigest == ([32]byte{}) || k.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, invalidEnrollment()
	}
	return securityKeyInputAAD(k, p.state.identity)
}

func securityKeyInputAAD(k kernel.RequestKeyPreparationBinding, configuration [32]byte) (envelope.Context, error) {
	frame, err := json.Marshal(struct {
		Namespace             string
		Scope                 kernel.RequestKeyScope
		Admission             kernel.RequestKeyAdmission
		Feature               kernel.FeatureRegistration
		Policy                uint64
		Intent, Configuration [32]byte
	}{k.Namespace, k.Scope, k.Admission, k.Feature, k.PolicyVersion, k.IntentDigest, configuration})
	if err != nil {
		return envelope.Context{}, invalidEnrollment()
	}
	digest := sha256.Sum256(frame)
	clear(frame)
	return envelope.NewContext(map[string]string{"profile": "mfa-security-key-options-input-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (s *securityKeyEnrollmentState) seal(ctx context.Context, aad envelope.Context, plain []byte) ([]byte, error) {
	if ctx == nil || len(plain) == 0 || len(plain) > maximumEnrollmentCustody {
		return nil, invalidEnrollment()
	}
	sealed, err := s.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, Context: aad, KeyReference: s.config.ActiveEnvelopeKeyID})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) > maximumEnrollmentCustody {
		clear(wire)
		return nil, identity.UnavailableError{}
	}
	return wire, nil
}

func (s *securityKeyEnrollmentState) open(ctx context.Context, aad envelope.Context, wire []byte) ([]byte, error) {
	if ctx == nil || len(wire) == 0 || len(wire) > maximumEnrollmentCustody {
		return nil, invalidEnrollment()
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return nil, invalidEnrollment()
	}
	plain, err := s.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	if cause := identity.CallerCause(ctx); cause != nil {
		clear(plain)
		return nil, cause
	}
	if err != nil || len(plain) == 0 || len(plain) > maximumEnrollmentCustody {
		clear(plain)
		return nil, identity.UnavailableError{}
	}
	return plain, nil
}

// PrepareRequestKey authenticates the original options request, selects the
// pending factor and its WebAuthn user handle, and seals them with the
// primary snapshot. It runs once per original command.
func (p *securityKeyOptionsPhase) PrepareRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	wire, err := p.prepareRequestKey(ctx, k, intent)
	p.prepErr = err
	return wire, err
}

func (p *securityKeyOptionsPhase) prepareRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, _ identity.RequestIntent) ([]byte, error) {
	aad, err := p.inputAAD(k)
	if err != nil {
		return nil, err
	}
	r := p.request
	if k.Scope.TenantID != r.TenantID || k.Scope.ActorID != identity.ActorID(p.user) || k.Scope.ActorKind != authorization.SubjectUser {
		return nil, identity.ForbiddenError{}
	}
	factor, err := identity.NewCommandID()
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	primary, err := p.state.config.Primary.PrepareSecurityKeyEnrollment(ctx, r, k.Admission.CommandID, string(factor))
	if err != nil {
		return nil, err
	}
	original, err := primary.Original()
	if err != nil {
		return nil, err
	}
	session, err := original.Bindings()
	if err != nil {
		return nil, identity.ForbiddenError{}
	}
	// A genuine session of another tenant or user is a definite proof denial
	// (DEVELOP-8905), not a malformed binding.
	if session.TenantID != r.TenantID || session.UserID != p.user {
		return nil, identity.ProofDeniedError{}
	}
	snapshot, err := primary.Snapshot()
	if err != nil {
		return nil, err
	}
	defer clear(snapshot)
	var version string
	var at time.Time
	err = p.state.pool.Raw().QueryRow(ctx, `SELECT version::text,clock_timestamp() FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`, string(r.TenantID), string(p.user)).Scan(&version, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, identity.ForbiddenError{}
	}
	if err != nil {
		return nil, enrollmentReadError(ctx)
	}
	authority, err := strconv.ParseUint(version, 10, 64)
	// An account with an active factor is refused in create, before this
	// fresh command's reservation, so the denial keeps its class.
	if err != nil || authority == 0 || authority == ^uint64(0) {
		return nil, identity.ForbiddenError{}
	}
	handle, err := p.userHandle(ctx)
	if err != nil {
		return nil, err
	}
	op := securityKeyOptionsOperation()
	b := identity.CommandBinding{CommandID: k.Admission.CommandID, TenantID: r.TenantID, UserID: p.user, ActorID: identity.ActorID(p.user), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: p.state.config.PolicyID, PolicyVersion: p.state.config.PolicyVersion,
		CorrelationID: string(k.Admission.CommandID), RecordID: string(factor)}
	input := securityKeyOptionsInput{Schema: 1, Binding: b, FactorID: string(factor), AuthorityVersion: authority, CreatedAt: at.UTC().Truncate(time.Microsecond), UserHandle: handle, Origin: r.Origin, SessionID: session.SessionID, SessionVersion: session.Version, Primary: snapshot}
	plain, err := json.Marshal(input)
	if err != nil {
		return nil, invalidEnrollment()
	}
	defer clear(plain)
	return p.state.seal(ctx, aad, plain)
}

// userHandle reuses the account's existing RP-wide handle, or selects a new
// random one that the protocol creation effect registers.
func (p *securityKeyOptionsPhase) userHandle(ctx context.Context) ([]byte, error) {
	var handle []byte
	err := p.state.pool.Raw().QueryRow(ctx, `SELECT user_handle FROM webauthn.user_handles WHERE rp_id=$1 AND tenant_id=$2 AND user_id=$3`, p.state.config.Protocol.RelyingParty.ID, string(p.request.TenantID), string(p.user)).Scan(&handle)
	if err == nil && len(handle) == 32 {
		return handle, nil
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, enrollmentReadError(ctx)
	}
	if err == nil {
		return nil, identity.ForbiddenError{}
	}
	handle = make([]byte, 32)
	if _, err := rand.Read(handle); err != nil {
		return nil, identity.UnavailableError{}
	}
	return handle, nil
}

func (p *securityKeyOptionsPhase) restoreInput(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) error {
	aad, err := p.inputAAD(k)
	if err != nil {
		return err
	}
	plain, err := p.state.open(ctx, aad, wire)
	if err != nil {
		return err
	}
	defer clear(plain)
	var input securityKeyOptionsInput
	if decodeEnrollmentJSON(plain, &input) != nil || input.Schema != 1 || input.Binding.CommandID != k.Admission.CommandID || input.Binding.TenantID != p.request.TenantID ||
		input.Binding.UserID != p.user || input.Binding.RecordID != input.FactorID || len(input.UserHandle) != 32 || len(input.Primary) == 0 || input.AuthorityVersion == 0 || input.Origin != p.request.Origin || input.SessionID == "" {
		clear(input.Primary)
		return invalidEnrollment()
	}
	p.input = &input
	return nil
}

// create runs the WebAuthn creation callback for this invocation: the native
// pending writer persists the factor and protocol ceremony in one Work.
func (p *securityKeyOptionsPhase) create(ctx context.Context, input webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	bad := func(err error) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	if p.input == nil || p.primary == nil || p.write != nil {
		return bad(invalidEnrollment())
	}
	// One security key per account, and only as its first active factor.
	var active int32
	if err := p.state.pool.Raw().QueryRow(ctx, `SELECT active_factors FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`, string(p.input.Binding.TenantID), string(p.user)).Scan(&active); err != nil {
		p.runErr = enrollmentReadError(ctx)
		return bad(p.runErr)
	}
	if active != 0 {
		p.runErr = identity.ForbiddenError{}
		return bad(p.runErr)
	}
	pending, err := NewPreparedSecurityKeyEnrollment(input, SecurityKeyEnrollmentPreparation{FactorID: p.input.FactorID, AuthorityVersion: p.input.AuthorityVersion, CreatedAt: p.input.CreatedAt, TTL: p.state.config.TTL})
	if err != nil {
		return bad(err)
	}
	write, err := NewSecurityKeyEnrollmentWrite(pending, p.state.config.Store, p.primary, p.state.config.Profiles)
	if err != nil {
		return bad(err)
	}
	defer write.Discard()
	p.write = write
	fields, err := write.Fields()
	if err != nil {
		return bad(err)
	}
	command, err := p.primary.Command(p.input.Binding, fields)
	if err != nil {
		return bad(err)
	}
	command, p.counters, p.risk, err = p.state.admitSecurityKeyCommand(ctx, command, p.input.Binding, p.input.SessionID, p.request.Network, p.input.CreatedAt)
	if err != nil {
		p.runErr = err
		return bad(err)
	}
	p.command = command
	life := kernel.LifecyclePlan{EventType: "factor.enrollment-created.v1", BeforeVersion: 0, AfterVersion: 1}
	result, runErr := runSecurityKeyFeature(ctx, p.coordinator, p.contributors, p, p.input.Binding, command, securityKeyOptionsOperation(), life, &p.counters, p.input.CreatedAt, func(ctx context.Context) error {
		now, err := securityKeyDatabaseTime(ctx, p.state.pool)
		if err != nil {
			return err
		}
		return write.Generate(ctx, now)
	})
	p.result, p.runErr = result, runErr
	if runErr != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, result.Outcome, runErr
	}
	record, challenge, err := write.Result(result)
	return record, challenge, result.Outcome, err
}

func (p *securityKeyOptionsPhase) destroy() {
	if p.input != nil {
		clear(p.input.Primary)
	}
}

func securityKeyDatabaseTime(ctx context.Context, pool *database.Pool) (time.Time, error) {
	var now time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, enrollmentReadError(ctx)
	}
	return now.UTC().Truncate(time.Microsecond), nil
}

// runSecurityKeyFeature drives one registered feature through the kernel:
// reservation, generation outside SQL, Apply, final Check and commit.
func runSecurityKeyFeature(ctx context.Context, coordinator *kernel.Coordinator, contributors []kernel.ContributorDescriptor, owner kernel.FeatureExecutionContributor, b identity.CommandBinding, command identity.Command, op identity.FeatureOperation, life kernel.LifecyclePlan, counters *kernel.CommandCounterPlan, at time.Time, generate func(context.Context) error) (identity.CommandResult, error) {
	return runSecurityKeyFeatureFor(ctx, coordinator, contributors, owner, b, command, op, life, counters, at, securityKeyFeatureSubject{kind: "factor", id: b.RecordID, actor: audit.ActorHuman}, generate)
}

// securityKeyFeatureSubject names the audited subject and actor kind: a
// self-service factor command audits its factor and a human, an anonymous
// MFA-continuation command its authentication attempt and the service actor.
type securityKeyFeatureSubject struct {
	kind, id string
	actor    audit.ActorKind
}

func runSecurityKeyFeatureFor(ctx context.Context, coordinator *kernel.Coordinator, contributors []kernel.ContributorDescriptor, owner kernel.FeatureExecutionContributor, b identity.CommandBinding, command identity.Command, op identity.FeatureOperation, life kernel.LifecyclePlan, counters *kernel.CommandCounterPlan, at time.Time, subject securityKeyFeatureSubject, generate func(context.Context) error) (identity.CommandResult, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return identity.CommandResult{}, err
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: at, Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: subject.actor, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: subject.kind, ID: subject.id},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subject.kind, "aggregate.id": subject.id,
			"aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10), "retention.class": "protected"}})
	if err != nil {
		return identity.CommandResult{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, subject.kind, seed)
	if err != nil {
		return identity.CommandResult{}, err
	}
	declaration := kernel.CommandPlan{Contributors: contributors, SubjectType: subject.kind, Feature: &kernel.FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}, Lifecycle: &life, CommandCounters: counters,
		Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}}
	plan, err := coordinator.PrepareCommandPlan(b, command, declaration)
	if err != nil {
		return identity.CommandResult{}, err
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, b, command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return result, err
	}
	if generate != nil {
		if err := generate(ctx); err != nil {
			return identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeNotCommitted}, err
		}
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeUnknown}, err
	}
	// Abort after Commit is a no-op; on an early return it rolls the Work
	// back, and the caller already returns that path's own error.
	defer func() {
		_, _ = coordinator.Abort(w, identity.UnavailableError{})
	}()
	provisional, err := coordinator.ApplyFeature(ctx, w, command)
	if err != nil {
		return coordinator.Abort(w, err)
	}
	return coordinator.Commit(w, provisional)
}

// securityKeyActivationInput is one verify attempt's custody, read from the
// options command: the pending factor, its current generation, the original
// session for counters and the request digest the activation retains.
type securityKeyActivationInput struct {
	Schema           uint32
	Parent           identity.CommandID
	FactorID         string
	AuthorityVersion uint64
	SessionID        string
	SessionVersion   uint64
	RequestDigest    [32]byte
	CreatedAt        time.Time
}

// securityKeyActivationPhase is one verify invocation's registered participant.
type securityKeyActivationPhase struct {
	state         *securityKeyEnrollmentState
	request       SecurityKeyVerifyRequest
	user          identity.UserID
	parent        identity.CommandID
	input         *securityKeyActivationInput
	loaded        securityKeyActivationInput
	pendingLoaded bool
	snapshot      []byte
	primary       SecurityKeyActivationPrimary
	coordinator   *kernel.Coordinator
	contributors  []kernel.ContributorDescriptor
	write         *SecurityKeyActivationWrite
	command       identity.Command
	counters      kernel.CommandCounterPlan
	risk          *risk.ProtectedProviderAdmission
	result        identity.CommandResult
	// runErr is the kernel's own error for this command; the protocol owner
	// redacts callback errors, so the service returns this one instead.
	runErr error
}

func (*securityKeyActivationPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}
func (*securityKeyActivationPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{securityKeyActivationOperation()}
}
func (p *securityKeyActivationPhase) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if p == nil || p.write == nil || c != p.command {
		return invalidEnrollment()
	}
	return p.write.Validate(c, plan)
}
func (p *securityKeyActivationPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if p == nil || p.write == nil || c != p.command {
		return identity.FeatureReceipt{}, invalidEnrollment()
	}
	if err := checkSecurityKeyRisk(ctx, w, p.risk); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.write.Apply(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	life, err := p.write.Lifecycle()
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: securityKeyActivationOperation(), BeforeVersion: life.BeforeVersion, AfterVersion: life.AfterVersion}, nil
}
func (p *securityKeyActivationPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if p == nil || p.write == nil || c != p.command {
		return invalidEnrollment()
	}
	if err := p.write.Check(ctx, w, p, c); err != nil {
		return err
	}
	return checkSecurityKeyRisk(ctx, w, p.risk)
}

// RecoverParticipant reconciles the original verify command; a retry restores
// a recovery-only writer for the exact pending factor from the sealed input.
func (p *securityKeyActivationPhase) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if p == nil {
		return kernel.RecoveryUnknown, invalidEnrollment()
	}
	if p.write != nil {
		return p.write.Recover(ctx, w, p)
	}
	if p.input == nil {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return newSecurityKeyActivationRecovery(p.state.config.Store, p.request.TenantID, p.user, SecurityKeyActivationPreparation{FactorID: p.input.FactorID, AuthorityVersion: p.input.AuthorityVersion, RequestDigest: p.input.RequestDigest}).Recover(ctx, w, p)
}

// loadPending selects the caller's pending security key created by the
// options ceremony, its current factor generation and the options command's
// retained input from its request-key preparation.
func (p *securityKeyActivationPhase) loadPending(ctx context.Context) error {
	return p.loadOptions(ctx, true)
}

// loadOptions reads the options command's retained input. With pending set
// it requires the factor to be the caller's unconfirmed pending key and the
// account to have no active factor; without it, it only identifies the
// options command's original session for the pre-admission session check.
func (p *securityKeyActivationPhase) loadOptions(ctx context.Context, pending bool) error {
	parent, err := base64.RawURLEncoding.Strict().DecodeString(string(p.parent))
	if err != nil {
		return identity.ForbiddenError{}
	}
	s := p.state
	var factor, authority string
	var active int32
	var fingerprint, wire []byte
	var keyVersion int64
	op := securityKeyOptionsOperation()
	err = s.pool.Raw().QueryRow(ctx, `SELECT e.factor_id,a.version::text,a.active_factors,k.fingerprint,k.fingerprint_key_version,
CASE WHEN octet_length(k.request_preparation_ciphertext)<=$6 THEN k.request_preparation_ciphertext ELSE ''::bytea END
FROM identity_mfa.security_key_enrollments e JOIN identity_mfa.factor_authorities a USING(tenant_id,user_id)
JOIN identity.request_key_mappings k ON k.command_id=e.created_command_id AND k.tenant_id=e.tenant_id
JOIN identity.commands c ON c.command_id=e.created_command_id AND c.tenant_id=e.tenant_id AND c.purpose=e.created_purpose
WHERE e.tenant_id=$1 AND e.user_id=$2 AND e.created_command_id=$3 AND e.created_purpose=$4 AND c.state='committed'
AND ($7 OR NOT EXISTS(SELECT 1 FROM identity_mfa.security_key_factors f WHERE f.tenant_id=e.tenant_id AND f.factor_id=e.factor_id))
AND k.namespace=$5 AND k.actor_id=e.user_id AND k.actor_kind='user' AND k.method='POST' AND k.route_id=e.created_purpose`,
		string(p.request.TenantID), string(p.user), parent, op.OperationID, s.config.RequestKeys.Namespace, maximumEnrollmentCustody, !pending).Scan(&factor, &authority, &active, &fingerprint, &keyVersion, &wire)
	defer clear(wire)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.ForbiddenError{}
	}
	if err != nil {
		return enrollmentReadError(ctx)
	}
	current, err := strconv.ParseUint(authority, 10, 64)
	// One security key per account: a confirmed factor refuses activation.
	if err != nil || current == 0 || pending && active != 0 || len(fingerprint) != 32 || keyVersion < 1 || keyVersion > 4294967295 || len(wire) == 0 {
		return identity.ForbiddenError{}
	}
	k := kernel.RequestKeyPreparationBinding{Namespace: s.config.RequestKeys.Namespace,
		Scope:         kernel.RequestKeyScope{TenantID: p.request.TenantID, ActorID: identity.ActorID(p.user), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID},
		Admission:     kernel.RequestKeyAdmission{CommandID: p.parent, FingerprintKeyVersion: uint32(keyVersion)},
		Feature:       kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: op},
		PolicyVersion: s.config.RequestKeys.Policy.PolicyVersion, IntentDigest: [32]byte(fingerprint)}
	aad, err := securityKeyInputAAD(k, s.identity)
	if err != nil {
		return err
	}
	plain, err := s.open(ctx, aad, wire)
	if err != nil {
		return err
	}
	defer clear(plain)
	var input securityKeyOptionsInput
	if decodeEnrollmentJSON(plain, &input) != nil || input.Schema != 1 || input.Binding.CommandID != p.parent || input.Binding.TenantID != p.request.TenantID || input.Binding.UserID != p.user || input.FactorID != factor || len(input.Primary) == 0 || input.SessionID == "" {
		clear(input.Primary)
		return identity.ForbiddenError{}
	}
	clear(p.snapshot)
	p.snapshot = input.Primary
	p.loaded = securityKeyActivationInput{Schema: 1, Parent: p.parent, FactorID: factor, AuthorityVersion: current, SessionID: input.SessionID, SessionVersion: input.SessionVersion}
	p.pendingLoaded = pending
	return nil
}

func (p *securityKeyActivationPhase) finalize(ctx context.Context, input webauthn.RegistrationTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	bad := func(err error) (webauthn.Credential, identity.CommitOutcome, error) {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	if p.primary == nil || p.write != nil || p.input == nil {
		return bad(invalidEnrollment())
	}
	write, err := NewSecurityKeyActivationWrite(p.state.config.Store, input, SecurityKeyActivationPreparation{FactorID: p.input.FactorID, AuthorityVersion: p.input.AuthorityVersion, RequestDigest: p.input.RequestDigest}, p.primary)
	if err != nil {
		return bad(err)
	}
	p.write = write
	fields, err := write.Fields()
	if err != nil {
		return bad(err)
	}
	life, err := write.Lifecycle()
	if err != nil {
		return bad(err)
	}
	m, err := input.Mutation()
	if err != nil {
		return bad(err)
	}
	op := securityKeyActivationOperation()
	b := identity.CommandBinding{CommandID: m.Context.CommandID, TenantID: p.request.TenantID, UserID: p.user, ActorID: identity.ActorID(p.user), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: p.state.config.PolicyID, PolicyVersion: p.state.config.PolicyVersion,
		CorrelationID: m.Context.CorrelationID, RecordID: p.input.FactorID}
	command, err := p.primary.Command(b, fields)
	if err != nil {
		return bad(err)
	}
	command, p.counters, p.risk, err = p.state.admitSecurityKeyCommand(ctx, command, b, p.input.SessionID, p.request.Network, p.input.CreatedAt)
	if err != nil {
		p.runErr = err
		return bad(err)
	}
	p.command = command
	result, runErr := runSecurityKeyFeature(ctx, p.coordinator, p.contributors, p, b, command, op, life, &p.counters, p.input.CreatedAt, nil)
	p.result, p.runErr = result, runErr
	if runErr != nil {
		return webauthn.Credential{}, result.Outcome, runErr
	}
	credential, err := write.Result(result)
	return credential, result.Outcome, err
}

func (p *securityKeyActivationPhase) destroy() {
	clear(p.snapshot)
}
