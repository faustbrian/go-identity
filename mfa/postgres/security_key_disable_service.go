package mfapostgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// SecurityKeyDisablePrimarySource authenticates the caller's real current
// session and CSRF synchronizer for the keyed disable command the request-key
// owner assigned, before the key, the proof or the command is observed. It
// verifies no factor proof and writes nothing.
type SecurityKeyDisablePrimarySource interface {
	PrepareSecurityKeyDisable(context.Context, mfa.DisableRequest, identity.CommandID) (SecurityKeyStepUpPrimary, error)
}

// SecurityKeyDisableConfig selects MFA disable over the account's confirmed
// security key. Primary and Sessions borrow the native session owners;
// Sessions revokes the subject's sessions in the disabling Work. Disable
// removes the account's sole active factor, so RecoveryPath must be email
// with its native Recovery owner. Both maximum ages are positive and at most
// five minutes.
type SecurityKeyDisableConfig struct {
	Primary                       SecurityKeyDisablePrimarySource
	Sessions                      RecoveryRegenerationSessionEffects
	RecoveryPath                  auth.RecoveryPath
	Recovery                      FactorRemovalRecoverySource
	MaximumAge, PrimaryMaximumAge time.Duration
}

// Format redacts borrowed native owners and deployment policy.
func (SecurityKeyDisableConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeyDisableConfig(redacted)"))
}

// LogValue emits only a fixed redaction marker.
func (SecurityKeyDisableConfig) LogValue() slog.Value {
	return slog.StringValue("mfapostgres.SecurityKeyDisableConfig(redacted)")
}

// MarshalJSON rejects implicit native configuration export.
func (SecurityKeyDisableConfig) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText rejects implicit native configuration export.
func (SecurityKeyDisableConfig) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

// SecurityKeyDisableService is identity.mfa.disable over the account's
// confirmed security key. It requires a fresh security-key step-up proof for
// disable, bound to the current session and naming that key, and consumes it
// once. The key must be the account's sole active factor and no other factor
// method may be live: a confirmed TOTP or OTP factor, or the recovery set of a
// live factor, always refuses, and an unexpired pending TOTP or OTP enrollment
// refuses OneFactor. Expired abandoned enrollments never block disable.
// OneFactor names the key; AllFactors resolves it, erases every pending
// security-key enrollment and retires every pending TOTP and OTP enrollment
// with its recovery set, as TOTP disable retires its pending siblings. In one
// Work it erases the confirmed factor and its enrollment (the factor
// reference remains), revokes the WebAuthn credential, advances the factor
// generation, sets the active count to zero with the email recovery path
// kept, revokes the subject's sessions and records the effect and audit. It
// borrows the step-up service's owners and creates no transaction, journal
// or goroutine.
type SecurityKeyDisableService struct {
	mutation *SecurityKeyFactorUpdateService
}

var _ mfa.DisableService = (*SecurityKeyDisableService)(nil)

// Format prevents diagnostics from traversing service custody.
func (SecurityKeyDisableService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeyDisableService(redacted)"))
}

// LogValue delegates to the redacted Format.
func (x SecurityKeyDisableService) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }

// MarshalJSON rejects implicit service export.
func (SecurityKeyDisableService) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText rejects implicit service export.
func (SecurityKeyDisableService) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

// NewSecurityKeyDisableService freezes composition without IO. The step-up
// service must select Disable. Install SecurityKeyDisableMigrationSource
// through its cutover and the selected session-effect migrations before
// calls begin.
func NewSecurityKeyDisableService(stepup *SecurityKeyActiveStepUpService, c SecurityKeyDisableConfig) (*SecurityKeyDisableService, error) {
	if stepup == nil || stepup.state == nil || !stepup.state.config.Disable || nilEnrollmentPrimary(c.Primary) || nilEnrollmentPrimary(c.Sessions) ||
		c.RecoveryPath != auth.RecoveryPathEmail || nilEnrollmentPrimary(c.Recovery) || c.Recovery.FactorRemovalRecoveryIdentity() == ([32]byte{}) ||
		c.MaximumAge <= 0 || c.MaximumAge > 5*time.Minute || c.PrimaryMaximumAge <= 0 || c.PrimaryMaximumAge > 5*time.Minute {
		return nil, invalidAuthority()
	}
	state := &securityKeyFactorUpdateState{stepup: stepup.state, disablePrimary: c.Primary, config: SecurityKeyFactorUpdateConfig{
		Sessions: c.Sessions, MaximumAge: c.MaximumAge, PrimaryMaximumAge: c.PrimaryMaximumAge, RemovalRecoveryPath: c.RecoveryPath, RemovalRecovery: c.Recovery}}
	mutation, err := newSecurityKeyFactorMutation(state, securityKeyDisableOperation(), "mfa-security-key-disable-config-v1")
	if err != nil {
		return nil, err
	}
	return &SecurityKeyDisableService{mutation: mutation}, nil
}

// disableIntent binds the request's own input: the target and its kind, the
// presented proof, the origin and network, the session credential's digest
// and this configuration.
func (s *securityKeyFactorUpdateState) disableIntent(r mfa.DisableRequest) (identity.RequestIntent, error) {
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
	data := func(name string, value []byte) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: slices.Clone(value)}}
	}
	return identity.NewRequestIntent([]identity.FeatureField{
		{Name: "mfa.security-key.disable-target", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(r.Target)}},
		text("mfa.security-key.target", string(r.FactorID)),
		data("mfa.security-key.proof", proofDigest[:]),
		text("mfa.security-key.origin", r.Origin),
		text("mfa.security-key.network", r.Network),
		data("mfa.security-key.session", session[:]),
		data("mfa.security-key.configuration", s.identity[:]),
	})
}

// Disable disables MFA over the caller's confirmed security key. The session
// is authenticated before the original command is observed. A fresh
// committed result lists the remaining unexpired pending security-key
// enrollments (none after AllFactors); a retry, recovery, unknown outcome or
// error lists none and never repeats the disable. A proof for another key,
// session or purpose, a stale generation, another live factor method and a
// key that is not the sole active factor are refused before anything is
// written.
func (s *SecurityKeyDisableService) Disable(ctx context.Context, r mfa.DisableRequest) (out mfa.DisableResult, err error) {
	if ctx == nil || s == nil || s.mutation == nil || s.mutation.state == nil || r.Validate() != nil {
		return out, invalidAuthority()
	}
	state := s.mutation.state
	step := state.stepup.config
	op := securityKeyDisableOperation()
	if nilEnrollmentPrimary(state.disablePrimary) || r.FactorProof.Method != "security-key" || r.TenantID != step.Protocol.TenantID || !slices.Contains(step.Protocol.RelyingParty.Origins, r.Origin) {
		return out, identity.ForbiddenError{}
	}
	ctx, stop := context.WithTimeout(ctx, step.MaximumDuration)
	defer stop()
	defer func() {
		if cause := identity.UncommittedCause(ctx, out.Outcome); cause != nil {
			err = cause
		}
		if err != nil {
			out.Factors = nil
		}
	}()
	user := identity.UserID(r.Caller.Request.Subject.ID)
	disable := r
	request := mfa.FactorUpdateRequest{TenantID: r.TenantID, CommandID: r.CommandID, FactorID: r.FactorID, Action: mfa.Remove, FactorProof: r.FactorProof,
		Session: r.Session, CSRFToken: r.CSRFToken, Caller: r.Caller, Origin: r.Origin, Network: r.Network, IdempotencyKey: r.IdempotencyKey}
	p := &securityKeyFactorUpdatePhase{state: state, request: request, user: user, disable: &disable}
	defer p.destroy()
	if p.coordinator, p.contributors, err = state.coordinator(p); err != nil {
		return out, err
	}
	if err = authorizeMFAActionPolicy(ctx, step.Coordinator.AdmissionPolicy, r.Caller, authorization.Action(op.OperationID)); err != nil {
		return out, err
	}
	intent, err := state.disableIntent(r)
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
	if string(r.FactorProof.ID) == string(id) {
		return out, identity.ProofDeniedError{}
	}
	if p.primary, err = state.disablePrimary.PrepareSecurityKeyDisable(ctx, r, id); err != nil {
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
	if out.Outcome != identity.CommitOutcomeCommitted || !p.applied || p.remaining == nil {
		return out, identity.UnknownCommitError{CommandID: id}
	}
	out.Factors = p.remaining
	return out, nil
}

// RecoverDisable resolves a disable's historical outcome under current
// result-access policy without credentials, proof reuse or fresh factor
// state.
func (s *SecurityKeyDisableService) RecoverDisable(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (out mfa.DisableResult, err error) {
	if ctx == nil || s == nil || s.mutation == nil || s.mutation.state == nil || q.OperationID != securityKeyDisableOperation().OperationID {
		return out, invalidAuthority()
	}
	state := s.mutation.state
	ctx, stop := context.WithTimeout(ctx, state.stepup.config.MaximumDuration)
	defer stop()
	if q.RecordID == "" {
		q.RecordID = string(q.UserID)
	}
	c, _, err := state.coordinator(&securityKeyFactorUpdatePhase{state: state, disable: &mfa.DisableRequest{}})
	if err != nil {
		return out, err
	}
	result, err := c.RecoverFeatureCommand(ctx, q, caller)
	out.CommandID, out.Outcome = q.CommandID, result.Outcome
	return out, err
}
