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

// TrustedDeviceRevokePrimarySource supplies the actual native cookie and
// synchronizer owner. Restore accepts only MFA-envelope-authenticated original
// snapshot bytes. Neither method verifies a factor or renews original freshness;
// current authority remains protected Work owned by the selected primary.
type TrustedDeviceRevokePrimarySource interface {
	PrepareTrustedDeviceRevoke(context.Context, mfa.TrustedDeviceRevokeRequest) (TOTPActivePrimary, session.GetResult, error)
	RestoreTrustedDeviceRevoke(context.Context, mfa.TrustedDeviceRevokeRequest, []byte) (TOTPActivePrimary, error)
}

// TrustedDeviceRevokeConfig selects native primary custody and one exclusive
// freshness bound for both the original primary authentication and factor
// verification. MaximumAge is positive and at most five minutes. Enrollment
// supplies the bounded primary pool, risk, counters, envelope and coordinator;
// step-up supplies the explicitly selected original TOTP signing trust.
type TrustedDeviceRevokeConfig struct {
	Primary    TrustedDeviceRevokePrimarySource
	MaximumAge time.Duration
}

// TrustedDeviceRevokeService revokes exactly one owned trusted device or all
// devices of the authenticated subject. Original proof use, device tombstones,
// independent revocation-set advancement, audit and lifecycle share native
// Work. It owns no transaction, journal, goroutine or session-revocation effect.
type TrustedDeviceRevokeService struct {
	state func() *trustedDeviceRevokeState
}

type trustedDeviceRevokeState struct {
	shared    *totpEnrollmentState
	stepup    *activeStepUpState
	config    TrustedDeviceRevokeConfig
	source    *FactorVerificationSource
	validator *auth.AuthorityAuthenticator
	identity  [32]byte
}

// NewTrustedDeviceRevokeService freezes explicit native composition without IO.
// Install the trusted-device issue, revocation-storage and proof-use histories
// before use. Enrollment and step-up must share the exact same native owner;
// the selected original signing-trust ring must fit authentication's key bound.
func NewTrustedDeviceRevokeService(enrollment *TOTPEnrollmentService, stepup *TOTPActiveStepUpService, cfg TrustedDeviceRevokeConfig) (*TrustedDeviceRevokeService, error) {
	if enrollment == nil || enrollment.state == nil || stepup == nil || stepup.state == nil || nilEnrollmentPrimary(cfg.Primary) || cfg.MaximumAge <= 0 || cfg.MaximumAge > 5*time.Minute {
		return nil, invalidAuthority()
	}
	s := &trustedDeviceRevokeState{shared: enrollment.state(), stepup: stepup.state(), config: cfg}
	if s.shared == nil || s.stepup == nil || s.stepup.shared != s.shared || !s.stepup.config.TrustedDeviceRevoke || len(s.stepup.config.VerificationKeys) > 32 {
		return nil, invalidAuthority()
	}
	var err error
	s.source, err = NewFactorVerificationSource(s.shared.pool, s.shared.config.MaximumDuration)
	if err != nil {
		return nil, err
	}
	keys := make([]auth.AuthorityKey, 0, len(s.stepup.config.VerificationKeys))
	for id, key := range s.stepup.config.VerificationKeys {
		keys = append(keys, auth.AuthorityKey{ID: id, PublicKey: key})
	}
	s.validator, err = auth.NewAuthorityAuthenticator(auth.AuthorityConfig{Issuer: s.stepup.config.Issuer, Environment: s.stepup.config.Environment, Audience: s.stepup.config.Audience, Algorithm: "EdDSA", Profile: "shared-issuer-v1", AccessKeys: keys, EvidenceKeys: keys, Source: factorReauthenticationOnlySource{s.source}, Clock: s.shared.config.Coordinator.QueryPolicy.Clock, ReadTimeout: s.shared.config.MaximumDuration, ClockUncertainty: time.Millisecond, MaximumDelegationDepth: 1})
	if err != nil {
		return nil, invalidAuthority()
	}
	profile, err := s.shared.config.Counters.CommandCounters.Policy.Admit("identity.mfa.trusted-device-revoke")
	if err != nil || profile.Profile.Class != risk.CredentialMutation {
		return nil, invalidAuthority()
	}
	frame, err := json.Marshal(struct {
		Shared, StepUp [32]byte
		Age            time.Duration
	}{s.shared.identity, s.stepup.identity, cfg.MaximumAge})
	if err != nil {
		return nil, invalidAuthority()
	}
	s.identity = sha256.Sum256(frame)
	clear(frame)
	return &TrustedDeviceRevokeService{state: func() *trustedDeviceRevokeState { return s }}, nil
}

func trustedDeviceRevokeOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.trusted-device-revoke", SchemaID: "mfa-trusted-device-revoke", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

func (s *trustedDeviceRevokeState) intent(r mfa.TrustedDeviceRevokeRequest) ([32]byte, error) {
	wire, err := json.Marshal(struct {
		Tenant, User, Command, Device, Origin, Network string
		Proof                                          auth.Proof
	}{string(r.TenantID), string(r.Caller.Request.Subject.ID), string(r.CommandID), string(r.DeviceID), r.Origin, r.Network, r.FactorProof})
	if err != nil {
		return [32]byte{}, invalidAuthority()
	}
	defer clear(wire)
	key := s.shared.config.intentKey()
	defer clear(key[:])
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write([]byte("mfa-trusted-device-revoke-input-v1\x00"))
	_, _ = mac.Write(wire)
	_, _ = mac.Write([]byte(r.Session.Token()))
	_, _ = mac.Write(s.identity[:])
	var digest [32]byte
	copy(digest[:], mac.Sum(nil))
	return digest, nil
}

// TrustedDeviceRevoke authenticates original signed TOTP and actual current
// cookie/CSRF custody, then consumes the proof and invalidates the exact device
// selection atomically. Retries preserve original target and preparation;
// ambiguity discloses no count and never implies rollback. Inputs are borrowed
// immutably for this bounded call; concurrent calls have independent phases.
func (s *TrustedDeviceRevokeService) TrustedDeviceRevoke(ctx context.Context, r mfa.TrustedDeviceRevokeRequest) (out mfa.TrustedDeviceRevokeResult, err error) {
	if ctx == nil || s == nil || s.state == nil || r.Validate() != nil {
		return out, invalidAuthority()
	}
	out.CommandID = r.CommandID
	state := s.state()
	if !slices.Contains(state.stepup.config.AllowedOrigins, r.Origin) || r.FactorProof.Method != "totp" {
		return out, identity.ForbiddenError{}
	}
	ctx, stop := context.WithTimeout(ctx, state.shared.config.MaximumDuration)
	defer stop()
	p := &trustedDeviceRevokePhase{state: state, request: r}
	defer p.destroy()
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
		if cause := identity.UncommittedCause(ctx, out.Outcome); cause != nil {
			err = cause
		}
	}()
	p.coordinator, p.registry, err = state.shared.coordinator(p)
	if err != nil {
		return out, err
	}
	if err = authorizeNativeMFAAction(ctx, state.shared, r.Caller, "identity.mfa.trusted-device-revoke"); err != nil {
		return out, err
	}
	if err = p.load(ctx); err != nil {
		return out, err
	}
	if err = p.buildCommand(); err != nil {
		return out, err
	}
	receipt, runErr := p.coordinator.ExecutePreparedFeature(ctx, p.command, p.plan)
	if receipt.Feature == nil {
		return out, runErr
	}
	out, err = state.result(ctx, receipt)
	if err != nil {
		return out, err
	}
	return out, runErr
}

// RecoverTrustedDeviceRevoke authorizes current access to the exact original
// command before reading immutable tombstones. It accepts no session, factor
// proof or device override and cannot recreate an executable request. Terminal
// receipts do not invoke recovery participants or reveal credentials.
func (s *TrustedDeviceRevokeService) RecoverTrustedDeviceRevoke(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (out mfa.TrustedDeviceRevokeResult, err error) {
	if ctx == nil || s == nil || s.state == nil || q.OperationID != trustedDeviceRevokeOperation().OperationID || q.ActorKind != authorization.SubjectUser || string(q.ActorID) != string(q.UserID) {
		return out, invalidAuthority()
	}
	state := s.state()
	ctx, stop := context.WithTimeout(ctx, state.shared.config.MaximumDuration)
	defer stop()
	if q.RecordID == "" {
		q.RecordID = string(q.UserID)
	}
	p := &trustedDeviceRevokePhase{state: state}
	c, _, err := state.shared.coordinator(p)
	if err != nil {
		return out, err
	}
	receipt, recoverErr := c.RecoverFeatureCommand(ctx, q, caller)
	if receipt.Feature == nil {
		return out, recoverErr
	}
	out, err = state.result(ctx, receipt)
	if err != nil {
		return out, err
	}
	return out, recoverErr
}

// The receipt has already passed the coordinator's current disclosure policy
// or exact original execution. This bounded primary reader is not a second
// recovery workflow and never treats device absence as command noncommit.
func (s *trustedDeviceRevokeState) result(ctx context.Context, receipt identity.CommandResult) (mfa.TrustedDeviceRevokeResult, error) {
	query := func(ctx context.Context, sql string, args ...any) (trustedDeviceRevokeRows, error) {
		return s.shared.pool.Raw().Query(ctx, sql, args...)
	}
	return readTrustedDeviceRevokeResult(ctx, query, receipt)
}

// Format redacts native primary and runtime ownership.
func (TrustedDeviceRevokeConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.TrustedDeviceRevokeConfig(redacted)"))
}
func (TrustedDeviceRevokeService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.TrustedDeviceRevokeService(redacted)"))
}

// MarshalJSON and MarshalText prevent implicit native custody export.
func (TrustedDeviceRevokeConfig) MarshalJSON() ([]byte, error)  { return nil, invalidAuthority() }
func (TrustedDeviceRevokeConfig) MarshalText() ([]byte, error)  { return nil, invalidAuthority() }
func (TrustedDeviceRevokeService) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }
func (TrustedDeviceRevokeService) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

var _ mfa.TrustedDeviceRevocationService = (*TrustedDeviceRevokeService)(nil)
var _ kernel.FeatureExecutionContributor = (*trustedDeviceRevokePhase)(nil)
