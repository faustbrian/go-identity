package mfapostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
)

// FactorUpdatePrimarySource authenticates actual current session/CSRF custody
// for the owner-derived keyed command. Restore accepts only input bytes already
// authenticated by MFA's original envelope. Neither operation verifies or uses
// a factor proof; protected current-state checks remain mandatory.
type FactorUpdatePrimarySource interface {
	PrepareFactorUpdate(context.Context, mfa.FactorUpdateRequest, identity.CommandID) (TOTPActivePrimary, session.GetResult, error)
	RestoreFactorUpdate(context.Context, mfa.FactorUpdateRequest, identity.CommandID, []byte) (TOTPActivePrimary, error)
}

// FactorRemovalRecoverySource borrows the selected native recovery workflow.
// It must fence current usable recovery authority in the caller's exact Work,
// not return a cached absence assertion or open another transaction. Identity
// versions its immutable selected policy; checks retain no Work or credentials.
type FactorRemovalRecoverySource interface {
	FactorRemovalRecoveryIdentity() [32]byte
	CheckFactorRemovalRecovery(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error
}

// FactorUpdateConfig selects bounded primary/factor freshness and real enlisted
// session effects. Both ages are positive and at most five minutes. Primary and
// Sessions borrow native owners; they cannot open transactions or retain Work.
// Default selection supports TOTP rename; explicit email recovery selection
// adds removal of the sole active TOTP. Explicit Replacement adds a pending
// same-profile successor. NewOTPFactorUpdateService selects confirmed email OTP
// rename and, with explicit email recovery, sole-active-OTP removal. Replacement
// selects an unconfirmed same-email OTP successor under that constructor.
type FactorUpdateConfig struct {
	Primary           FactorUpdatePrimarySource
	Sessions          RecoveryRegenerationSessionEffects
	MaximumAge        time.Duration
	PrimaryMaximumAge time.Duration
	// Zero preserves rename-only compatibility. Email requires a composed native
	// request/completion owner; unsupported paths and missing authority deny.
	RemovalRecoveryPath auth.RecoveryPath
	RemovalRecovery     FactorRemovalRecoverySource
	// Replacement explicitly selects a same-method pending successor. The
	// OTP-native constructor retains the predecessor's exact verified email.
	// Nil preserves rename/removal-only behavior and retained config identity.
	Replacement *TOTPReplacementConfig
}

// TOTPReplacementConfig selects the complete pending successor recovery set.
// RecoveryCodes is 1..64; zero is not a default or a permission to omit recovery.
// The existing enrollment owner supplies its immutable method profile and TTL.
// NewOTPFactorUpdateService selects OTP, never TOTP cryptographic material.
type TOTPReplacementConfig struct {
	RecoveryCodes uint32
}

// FactorUpdateService owns keyed, optimistic native factor metadata management
// with original proof consumption, session revocation and lifecycle/audit.
// It borrows existing enrollment, step-up and coordinator owners and creates
// no private transaction, journal, authority or goroutine. Explicit replacement
// borrows existing enrollment generation for its pending successor.
type FactorUpdateService struct{ state func() *factorUpdateState }

type factorUpdateState struct {
	shared         *totpEnrollmentState
	stepup         *activeStepUpState
	otp            *otpActiveState
	config         FactorUpdateConfig
	source         *FactorVerificationSource
	validator      *auth.AuthorityAuthenticator
	identity       [32]byte
	operation      identity.FeatureOperation
	disablePrimary DisablePrimarySource
}

// NewFactorUpdateService freezes native composition without IO. Enrollment and
// step-up must share their exact original owner. Install management metadata,
// proof-use and selected session-effect migrations before calls begin.
func NewFactorUpdateService(enrollment *TOTPEnrollmentService, stepup *TOTPActiveStepUpService, c FactorUpdateConfig) (*FactorUpdateService, error) {
	return newFactorMutationService(enrollment, stepup, c, factorUpdateOperation(), nil)
}

func newFactorMutationService(enrollment *TOTPEnrollmentService, stepup *TOTPActiveStepUpService, c FactorUpdateConfig, operation identity.FeatureOperation, disablePrimary DisablePrimarySource) (*FactorUpdateService, error) {
	if enrollment == nil || enrollment.state == nil || stepup == nil || stepup.state == nil || (nilEnrollmentPrimary(c.Primary) && nilEnrollmentPrimary(disablePrimary)) || nilEnrollmentPrimary(c.Sessions) || c.MaximumAge <= 0 || c.MaximumAge > 5*time.Minute || c.PrimaryMaximumAge <= 0 || c.PrimaryMaximumAge > 5*time.Minute {
		return nil, invalidAuthority()
	}
	s := &factorUpdateState{shared: enrollment.state(), stepup: stepup.state(), config: c, operation: operation, disablePrimary: disablePrimary}
	if c.Replacement != nil {
		if c.Replacement.RecoveryCodes == 0 || c.Replacement.RecoveryCodes > 64 || operation != factorUpdateOperation() {
			return nil, invalidAuthority()
		}
		copy := *c.Replacement
		s.config.Replacement = &copy
	}
	if c.RemovalRecoveryPath != auth.RecoveryPathUnspecified && c.RemovalRecoveryPath != auth.RecoveryPathEmail || c.RemovalRecoveryPath == auth.RecoveryPathUnspecified && !nilEnrollmentPrimary(c.RemovalRecovery) || c.RemovalRecoveryPath == auth.RecoveryPathEmail && (nilEnrollmentPrimary(c.RemovalRecovery) || c.RemovalRecovery.FactorRemovalRecoveryIdentity() == ([32]byte{})) {
		return nil, invalidAuthority()
	}
	if s.shared == nil || s.stepup == nil || s.stepup.shared != s.shared || len(s.stepup.config.VerificationKeys) > 32 {
		return nil, invalidAuthority()
	}
	return configureFactorMutation(s)
}

func configureFactorMutation(s *factorUpdateState) (*FactorUpdateService, error) {
	c, operation := s.config, s.operation
	profile := s.evidenceProfile()
	var err error
	if s.otp != nil {
		s.source, err = NewOTPFactorVerificationSource(s.shared.pool, s.shared.config.MaximumDuration)
	} else {
		s.source, err = NewFactorVerificationSource(s.shared.pool, s.shared.config.MaximumDuration)
	}
	if err != nil {
		return nil, err
	}
	keys := make([]auth.AuthorityKey, 0, len(profile.keys))
	for id, key := range profile.keys {
		keys = append(keys, auth.AuthorityKey{ID: id, PublicKey: key})
	}
	s.validator, err = auth.NewAuthorityAuthenticator(auth.AuthorityConfig{Issuer: profile.issuer, Environment: profile.environment, Audience: profile.audience, Algorithm: "EdDSA", Profile: "shared-issuer-v1", AccessKeys: keys, EvidenceKeys: keys, Source: factorReauthenticationOnlySource{s.source}, Clock: s.shared.config.Coordinator.QueryPolicy.Clock, ReadTimeout: s.shared.config.MaximumDuration, ClockUncertainty: time.Millisecond, MaximumDelegationDepth: 1})
	if err != nil {
		return nil, invalidAuthority()
	}
	admitted, err := s.shared.config.Counters.CommandCounters.Policy.Admit(risk.Action(operation.OperationID))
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
		Shared, StepUp        [32]byte
		FactorAge, PrimaryAge time.Duration
		Removal               *removalIdentity       `json:",omitempty"`
		Replacement           *TOTPReplacementConfig `json:",omitempty"`
	}{s.shared.identity, profile.identity, c.MaximumAge, c.PrimaryMaximumAge, removal, s.config.Replacement})
	if err != nil {
		return nil, invalidAuthority()
	}
	s.identity = sha256.Sum256(frame)
	clear(frame)
	if operation != factorUpdateOperation() {
		frame, err = json.Marshal(struct {
			Base      [32]byte
			Operation identity.FeatureOperation
		}{s.identity, operation})
		if err != nil {
			return nil, invalidAuthority()
		}
		s.identity = sha256.Sum256(frame)
		clear(frame)
	}
	return &FactorUpdateService{state: func() *factorUpdateState { return s }}, nil
}

func factorUpdateOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.factor-update", SchemaID: "mfa-factor-update", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// RemovalConfigured reports immutable profile selection for migration and
// transport composition, not current recovery eligibility or authentication.
func (s *FactorUpdateService) RemovalConfigured() bool {
	if s == nil || s.state == nil {
		return false
	}
	state := s.state()
	return state != nil && state.config.RemovalRecoveryPath == auth.RecoveryPathEmail && !nilEnrollmentPrimary(state.config.RemovalRecovery)
}

// ReplacementConfigured reports explicit immutable pending-replacement
// selection, not current factor authority or completion of the ceremony.
func (s *FactorUpdateService) ReplacementConfigured() bool {
	return s != nil && s.state != nil && s.state() != nil && s.state().config.Replacement != nil
}

func (s *factorUpdateState) requestIntent(r mfa.FactorUpdateRequest) (identity.RequestIntent, error) {
	wire, err := json.Marshal(struct {
		Tenant, User, Factor, Name, Origin, Network string
		Action                                      mfa.FactorUpdateAction
		Expected                                    uint64
		Proof                                       auth.Proof
		Cookie                                      bool
	}{string(r.TenantID), string(r.Caller.Request.Subject.ID), string(r.FactorID), r.Name, r.Origin, r.Network, r.Action, r.ExpectedVersion, r.FactorProof, r.CSRFToken != (session.CSRFToken{})})
	if err != nil || len(wire) > 32768 {
		clear(wire)
		return identity.RequestIntent{}, invalidAuthority()
	}
	defer clear(wire)
	key := s.shared.config.intentKey()
	defer clear(key[:])
	digest := func(domain string, raw []byte) []byte {
		mac := hmac.New(sha256.New, key[:])
		_, _ = mac.Write([]byte("mfa-factor-update-input-v1\x00" + domain + "\x00"))
		_, _ = mac.Write(raw)
		return mac.Sum(nil)
	}
	return identity.NewRequestIntent([]identity.FeatureField{{Name: "factor.input", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest("body", wire)}}, {Name: "factor.session", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest("session", []byte(r.Session.Token()))}}, {Name: "factor.configuration", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: slices.Clone(s.identity[:])}}})
}

// FactorUpdate reuses the existing immutable keyed input and protected command
// owner. Fresh rename consumes the exact signed factor proof, updates metadata
// optimistically and revokes subject sessions atomically. Retry/unknown/recovery
// never repeat mutation or fabricate fresh metadata. Unsupported actions deny.
func (s *FactorUpdateService) FactorUpdate(ctx context.Context, r mfa.FactorUpdateRequest) (out mfa.FactorUpdateResult, err error) {
	if ctx == nil || s == nil || s.state == nil || r.Validate() != nil {
		return out, invalidAuthority()
	}
	state := s.state()
	if state == nil || state.operation != factorUpdateOperation() {
		return out, invalidAuthority()
	}
	return s.executeFactorMutation(ctx, &factorUpdatePhase{state: state, request: r})
}

func (s *FactorUpdateService) executeFactorMutation(ctx context.Context, p *factorUpdatePhase) (out mfa.FactorUpdateResult, err error) {
	state, r := p.state, p.request
	selected := state != nil && (r.Action == mfa.Rename || r.Action == mfa.Remove && state.config.RemovalRecoveryPath == auth.RecoveryPathEmail && !nilEnrollmentPrimary(state.config.RemovalRecovery) || r.Action == mfa.Replace && state.config.Replacement != nil)
	if !selected || r.FactorProof.Method != state.method() || !slices.Contains(state.evidenceProfile().origins, r.Origin) {
		return out, identity.ForbiddenError{}
	}
	ctx, stop := context.WithTimeout(ctx, state.shared.config.MaximumDuration)
	defer stop()
	defer p.destroy()
	defer finishFactorMutation(ctx, &out, &err)
	p.coordinator, p.registry, err = state.shared.coordinator(p)
	if err != nil {
		return out, err
	}
	if err = authorizeNativeMFAAction(ctx, state.shared, r.Caller, authorization.Action(state.operation.OperationID)); err != nil {
		return out, err
	}
	intent, err := p.requestIntent()
	if err != nil {
		return out, err
	}
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(r.Caller.Request.Subject.ID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: p.operation().OperationID}
	caller := r.Caller.Clone()
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(scope.RouteID)}
	caller.PolicyRevision = authorization.Revision(state.shared.config.RequestKeys.Policy.PolicyVersion)
	k, wire, err := p.coordinator.ResolvePreparedRequestKey(ctx, scope, r.IdempotencyKey, intent, caller, kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}, p)
	defer clear(wire)
	if err != nil {
		return out, err
	}
	out.CommandID, out.Outcome = k.Admission.CommandID, identity.CommitOutcomeUnknown
	if r.CommandID != "" && r.CommandID != out.CommandID {
		return out, identity.ConflictError{}
	}
	if err = p.restoreInput(ctx, k, wire); err != nil {
		return out, err
	}
	if err = p.buildCommand(); err != nil {
		return out, err
	}
	run, err := p.coordinator.ExecutePreparedFeature(ctx, p.command, p.plan)
	if run.Outcome != 0 {
		out.Outcome = run.Outcome
	}
	if err == nil && run.Outcome == identity.CommitOutcomeCommitted && p.applied {
		if !time.Now().Before(p.input.Until) {
			return out, identity.ForbiddenError{}
		}
		out.Factor = p.result
		if r.Action == mfa.Replace {
			out.Replacement, err = p.replacementDelivery(ctx)
		}
	}
	return out, err
}

// This direct defer owns final delivery custody after the protected command
// returns; preparation cleanup owns separate generation/input buffers.
func finishFactorMutation(ctx context.Context, out *mfa.FactorUpdateResult, err *error) {
	if recover() != nil {
		*err = identity.UnavailableError{}
	}
	if cause := identity.UncommittedCause(ctx, out.Outcome); cause != nil {
		*err = cause
	}
	if *err != nil {
		out.Factor = mfa.FactorProjection{}
		if out.Replacement != nil {
			for _, code := range out.Replacement.RecoveryMaterial.Codes {
				code.Destroy()
			}
			clear(out.Replacement.RecoveryMaterial.Codes)
			out.Replacement.RecoveryMaterial.Codes = nil
		}
		out.Replacement = nil
	}
}

// RecoverFactorUpdate resolves historical outcome under current access policy
// without credentials, proof reuse, fresh metadata or new session issuance.
func (s *FactorUpdateService) RecoverFactorUpdate(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (out mfa.FactorUpdateResult, err error) {
	if ctx == nil || s == nil || s.state == nil {
		return out, invalidAuthority()
	}
	state := s.state()
	if state == nil || q.OperationID != state.operation.OperationID {
		return out, invalidAuthority()
	}
	ctx, stop := context.WithTimeout(ctx, state.shared.config.MaximumDuration)
	defer stop()
	if q.RecordID == "" {
		q.RecordID = string(q.UserID)
	}
	p := &factorUpdatePhase{state: state}
	c, _, err := state.shared.coordinator(p)
	if err != nil {
		return out, err
	}
	result, err := c.RecoverFeatureCommand(ctx, q, caller)
	out.CommandID, out.Outcome = q.CommandID, result.Outcome
	return out, err
}

// Format redacts borrowed native owners and deployment policy.
func (FactorUpdateConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.FactorUpdateConfig(redacted)"))
}

// MarshalJSON rejects implicit native configuration export.
func (FactorUpdateConfig) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText rejects implicit native configuration export.
func (FactorUpdateConfig) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

var _ mfa.FactorManagementService = (*FactorUpdateService)(nil)
