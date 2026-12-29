package mfapostgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// SecurityKeyFactorUpdatePrimarySource authenticates the caller's real
// current session and CSRF synchronizer for the keyed factor-update command
// the request-key owner assigned, before the factor, the proof or the
// command is observed, so a refused caller writes nothing and learns
// nothing. It verifies no factor proof and writes nothing; Check on the
// returned custody fences the session again inside the command's Work.
type SecurityKeyFactorUpdatePrimarySource interface {
	PrepareSecurityKeyFactorUpdate(context.Context, mfa.FactorUpdateRequest, identity.CommandID) (SecurityKeyStepUpPrimary, error)
}

// SecurityKeyFactorUpdateConfig selects the account holder's own removal of
// a confirmed security key. Primary and Sessions borrow the native session
// owners; Sessions revokes the subject's sessions in the removing Work.
// MaximumAge bounds the factor-management proof's age and PrimaryMaximumAge
// the session's primary authentication; both are positive and at most five
// minutes. Removing the account's last active factor additionally requires
// the email RemovalRecoveryPath with its native RemovalRecovery owner; with
// the zero path such a removal is refused and nothing is written.
type SecurityKeyFactorUpdateConfig struct {
	Primary             SecurityKeyFactorUpdatePrimarySource
	Sessions            RecoveryRegenerationSessionEffects
	MaximumAge          time.Duration
	PrimaryMaximumAge   time.Duration
	RemovalRecoveryPath auth.RecoveryPath
	RemovalRecovery     FactorRemovalRecoverySource
}

// Format redacts borrowed native owners and deployment policy.
func (SecurityKeyFactorUpdateConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeyFactorUpdateConfig(redacted)"))
}

// MarshalJSON rejects implicit native configuration export.
func (SecurityKeyFactorUpdateConfig) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText rejects implicit native configuration export.
func (SecurityKeyFactorUpdateConfig) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

// SecurityKeyFactorUpdateService removes the caller's own confirmed security
// key under identity.mfa.factor-update. It requires a fresh security-key
// step-up proof issued for factor management, bound to the current session
// and naming exactly the key being removed, and consumes it once. The proof
// may come from any of the caller's own confirmed security keys, not only the
// one being removed, so a key the user still holds can remove a lost one; the
// asserting key must still be confirmed at the proof's factor generation in
// the removing Work. In one
// Work it erases the confirmed factor and its enrollment (the factor
// reference remains), revokes the key's WebAuthn credential, advances the
// account factor generation (which fences every proof and session factor
// observed under the old one), lowers the active-factor count, revokes the
// subject's sessions and records the effect and audit. Removing the last
// active factor additionally requires the selected email recovery path. It
// supports Remove only: Rename and Replace are refused. It borrows the
// step-up service's owners and creates no transaction, journal or goroutine.
type SecurityKeyFactorUpdateService struct{ state *securityKeyFactorUpdateState }

var _ mfa.FactorManagementService = (*SecurityKeyFactorUpdateService)(nil)

type securityKeyFactorUpdateState struct {
	stepup *securityKeyStepUpState
	config SecurityKeyFactorUpdateConfig
	// disablePrimary is set instead of config.Primary for MFA disable.
	disablePrimary SecurityKeyDisablePrimarySource
	source         *FactorVerificationSource
	validator      *auth.AuthorityAuthenticator
	identity       [32]byte
}

// Format prevents diagnostics from traversing service custody.
func (SecurityKeyFactorUpdateService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeyFactorUpdateService(redacted)"))
}

// MarshalJSON rejects implicit service export.
func (SecurityKeyFactorUpdateService) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText rejects implicit service export.
func (SecurityKeyFactorUpdateService) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

// securityKeyFactorUpdateOperation is the removal's native operation: the
// public factor-update operation under the security-key removal schema.
func securityKeyFactorUpdateOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.factor-update", SchemaID: "mfa-security-key-remove", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// NewSecurityKeyFactorUpdateService freezes composition without IO. The
// step-up service must select FactorUpdate. Install
// SecurityKeyFactorUpdateMigrationSource and the selected session-effect
// migrations before calls begin.
func NewSecurityKeyFactorUpdateService(stepup *SecurityKeyActiveStepUpService, c SecurityKeyFactorUpdateConfig) (*SecurityKeyFactorUpdateService, error) {
	if stepup == nil || stepup.state == nil || !stepup.state.config.FactorUpdate || nilEnrollmentPrimary(c.Primary) || nilEnrollmentPrimary(c.Sessions) ||
		c.MaximumAge <= 0 || c.MaximumAge > 5*time.Minute || c.PrimaryMaximumAge <= 0 || c.PrimaryMaximumAge > 5*time.Minute {
		return nil, invalidAuthority()
	}
	if c.RemovalRecoveryPath != auth.RecoveryPathUnspecified && c.RemovalRecoveryPath != auth.RecoveryPathEmail ||
		c.RemovalRecoveryPath == auth.RecoveryPathUnspecified && !nilEnrollmentPrimary(c.RemovalRecovery) ||
		c.RemovalRecoveryPath == auth.RecoveryPathEmail && (nilEnrollmentPrimary(c.RemovalRecovery) || c.RemovalRecovery.FactorRemovalRecoveryIdentity() == ([32]byte{})) {
		return nil, invalidAuthority()
	}
	return newSecurityKeyFactorMutation(&securityKeyFactorUpdateState{stepup: stepup.state, config: c}, securityKeyFactorUpdateOperation(), "mfa-security-key-factor-update-config-v1")
}

// newSecurityKeyFactorMutation freezes the shared proof source, validator,
// counter policy and configuration identity of a removal or disable owner.
func newSecurityKeyFactorMutation(s *securityKeyFactorUpdateState, op identity.FeatureOperation, domain string) (*SecurityKeyFactorUpdateService, error) {
	c := s.config
	step := s.stepup.config
	var err error
	if s.source, err = NewSecurityKeyFactorVerificationSource(s.stepup.pool, min(step.MaximumDuration, 5*time.Second)); err != nil {
		return nil, err
	}
	trust := actionFactorTrust{issuer: step.Issuer, environment: step.Environment, audience: step.Audience, keys: step.VerificationKeys}
	if s.validator, err = newActionFactorValidator(trust, s.source, step.Coordinator.QueryPolicy.Clock, step.MaximumDuration); err != nil {
		return nil, err
	}
	admitted, err := step.Counters.CommandCounters.Policy.Admit(risk.Action(op.OperationID))
	if err != nil || admitted.Profile.Class != risk.CredentialMutation {
		return nil, invalidAuthority()
	}
	type removalIdentity struct {
		Path     auth.RecoveryPath
		Identity [32]byte
	}
	var removal *removalIdentity
	if c.RemovalRecoveryPath == auth.RecoveryPathEmail {
		removal = &removalIdentity{Path: c.RemovalRecoveryPath, Identity: c.RemovalRecovery.FactorRemovalRecoveryIdentity()}
	}
	frame, err := json.Marshal(struct {
		StepUp                [32]byte
		FactorAge, PrimaryAge time.Duration
		Removal               *removalIdentity `json:",omitempty"`
	}{s.stepup.identity, c.MaximumAge, c.PrimaryMaximumAge, removal})
	if err != nil {
		return nil, invalidAuthority()
	}
	s.identity = sha256.Sum256(append([]byte(domain+"\x00"), frame...))
	probe := &securityKeyFactorUpdatePhase{state: s}
	if op == securityKeyDisableOperation() {
		probe.disable = &mfa.DisableRequest{}
	}
	if _, _, err := s.coordinator(probe); err != nil {
		return nil, invalidAuthority()
	}
	return &SecurityKeyFactorUpdateService{state: s}, nil
}

// RemovalConfigured reports immutable selection of the email recovery path
// a last-factor removal needs, not current recovery eligibility.
func (s *SecurityKeyFactorUpdateService) RemovalConfigured() bool {
	return s != nil && s.state != nil && s.state.removalConfigured()
}

func (s *securityKeyFactorUpdateState) removalConfigured() bool {
	return s.config.RemovalRecoveryPath == auth.RecoveryPathEmail && !nilEnrollmentPrimary(s.config.RemovalRecovery)
}

func (s *securityKeyFactorUpdateState) coordinator(p *securityKeyFactorUpdatePhase) (*kernel.Coordinator, []kernel.ContributorDescriptor, error) {
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	r, err := kernel.NewContributorRegistry([]kernel.Contributor{s.stepup.domain, s.stepup.counters, audits, lifecycle, p})
	if err != nil {
		return nil, nil, err
	}
	c, err := kernel.NewCoordinatorWithRequestKeys(s.stepup.pool, r, s.stepup.config.Coordinator, s.stepup.config.RequestKeys)
	return c, r.Descriptors(), err
}

// requestIntent binds the request's own input: the target, the action and
// expected version, the presented proof, the origin and network, the
// session credential's digest and this configuration.
func (s *securityKeyFactorUpdateState) requestIntent(r mfa.FactorUpdateRequest) (identity.RequestIntent, error) {
	proof, err := json.Marshal(r.FactorProof)
	if err != nil || len(proof) > 32768 {
		return identity.RequestIntent{}, invalidAuthority()
	}
	proofDigest := sha256.Sum256(proof)
	clear(proof)
	session := sha256.Sum256([]byte(r.Session.Token()))
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	number := func(name string, value uint64) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: value}}
	}
	data := func(name string, value []byte) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: slices.Clone(value)}}
	}
	return identity.NewRequestIntent([]identity.FeatureField{
		text("mfa.security-key.target", string(r.FactorID)),
		number("mfa.security-key.action", uint64(r.Action)),
		number("mfa.security-key.expected", r.ExpectedVersion),
		data("mfa.security-key.proof", proofDigest[:]),
		text("mfa.security-key.origin", r.Origin),
		text("mfa.security-key.network", r.Network),
		data("mfa.security-key.session", session[:]),
		data("mfa.security-key.configuration", s.identity[:]),
	})
}

// FactorUpdate removes the caller's own confirmed security key. The
// session is authenticated before the original command is observed. A
// retry of an admitted command returns only its outcome and never repeats
// the removal or reports fresh factor state; RecoverFactorUpdate reports the
// committed outcome. A proof for another factor, session or purpose, a
// stale generation, an unselected last-factor removal and any action but
// Remove are refused before anything is written.
func (s *SecurityKeyFactorUpdateService) FactorUpdate(ctx context.Context, r mfa.FactorUpdateRequest) (out mfa.FactorUpdateResult, err error) {
	if ctx == nil || s == nil || s.state == nil || r.Validate() != nil {
		return out, invalidAuthority()
	}
	state := s.state
	step := state.stepup.config
	op := securityKeyFactorUpdateOperation()
	if r.Action != mfa.Remove || r.FactorProof.Method != "security-key" || r.TenantID != step.Protocol.TenantID || !slices.Contains(step.Protocol.RelyingParty.Origins, r.Origin) {
		return out, identity.ForbiddenError{}
	}
	ctx, stop := context.WithTimeout(ctx, step.MaximumDuration)
	defer stop()
	defer func() {
		if cause := identity.UncommittedCause(ctx, out.Outcome); cause != nil {
			err = cause
		}
		if err != nil {
			out.Factor = mfa.FactorProjection{}
		}
	}()
	user := identity.UserID(r.Caller.Request.Subject.ID)
	p := &securityKeyFactorUpdatePhase{state: state, request: r, user: user}
	defer p.destroy()
	if p.coordinator, p.contributors, err = state.coordinator(p); err != nil {
		return out, err
	}
	if err = authorizeMFAActionPolicy(ctx, step.Coordinator.AdmissionPolicy, r.Caller, authorization.Action(op.OperationID)); err != nil {
		return out, err
	}
	intent, err := state.requestIntent(r)
	if err != nil {
		return out, err
	}
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: op.OperationID}
	admitted, err := p.coordinator.ResolveRequestKey(ctx, scope, r.IdempotencyKey, intent, securityKeyRequestCaller(r.Caller, scope, step.RequestKeys.Policy.PolicyVersion))
	if err != nil {
		return out, err
	}
	id := admitted.CommandID
	out.CommandID, out.Outcome = id, identity.CommitOutcomeUnknown
	if r.CommandID != "" && r.CommandID != id {
		return out, identity.ConflictError{}
	}
	// The caller's own proof naming this command is a definite refusal.
	if string(r.FactorProof.ID) == string(id) {
		return out, identity.ProofDeniedError{}
	}
	if p.primary, err = state.config.Primary.PrepareSecurityKeyFactorUpdate(ctx, r, id); err != nil {
		return out, err
	}
	q := identity.RecoveryQuery{CommandID: id, TenantID: r.TenantID, UserID: user, ActorID: identity.ActorID(user), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, RecordID: string(user)}
	receipt, found, err := securityKeyMetadata(ctx, p.coordinator, q, r.Caller)
	if found {
		out.Outcome = receipt.Outcome
		return out, err
	}
	if err != nil {
		return out, err
	}
	if err = p.load(ctx); err != nil {
		// Refused before any reservation: nothing was written.
		out.Outcome = identity.CommitOutcomeNotCommitted
		return out, err
	}
	result, err := p.run(ctx, id)
	if result.Outcome != 0 {
		out.Outcome = result.Outcome
	} else if err != nil {
		out.Outcome = identity.CommitOutcomeNotCommitted
	}
	if err != nil {
		return out, err
	}
	if out.Outcome != identity.CommitOutcomeCommitted || !p.applied {
		return out, identity.UnknownCommitError{CommandID: id}
	}
	out.Factor = p.result
	return out, nil
}

// RecoverFactorUpdate resolves a removal's historical outcome under current
// result-access policy without credentials, proof reuse or fresh factor
// state.
func (s *SecurityKeyFactorUpdateService) RecoverFactorUpdate(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (out mfa.FactorUpdateResult, err error) {
	if ctx == nil || s == nil || s.state == nil || q.OperationID != securityKeyFactorUpdateOperation().OperationID {
		return out, invalidAuthority()
	}
	ctx, stop := context.WithTimeout(ctx, s.state.stepup.config.MaximumDuration)
	defer stop()
	if q.RecordID == "" {
		q.RecordID = string(q.UserID)
	}
	c, _, err := s.state.coordinator(&securityKeyFactorUpdatePhase{state: s.state})
	if err != nil {
		return out, err
	}
	result, err := c.RecoverFeatureCommand(ctx, q, caller)
	out.CommandID, out.Outcome = q.CommandID, result.Outcome
	return out, err
}

// Format redacts borrowed owners and the configuration identity.
func (securityKeyFactorUpdateState) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.securityKeyFactorUpdateState(redacted)"))
}

// LogValue emits only a fixed redaction marker.
func (securityKeyFactorUpdateState) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.securityKeyFactorUpdateState(redacted)")
}

// MarshalJSON rejects implicit service custody export.
func (securityKeyFactorUpdateState) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText rejects implicit service custody export.
func (securityKeyFactorUpdateState) MarshalText() ([]byte, error) { return nil, invalidAuthority() }
