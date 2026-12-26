package passwordpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// KeyedAdminPasswordSetConfig freezes original-key correlation only. Construct
// through NewKeyedAdminPasswordSetConfig; retain original namespace/profile and
// decryption keys while mappings or uncertain original commands remain supported.
type KeyedAdminPasswordSetConfig struct {
	keys            KeyedFirstPasswordConfig
	configurationID string
}

// NewKeyedAdminPasswordSetConfig requires an explicit stable configuration ID
// for all host callback semantics and an independent nonzero input-commitment
// key. It performs no IO, authentication, password work or issuance.
func NewKeyedAdminPasswordSetConfig(keys kernel.RequestKeyConfig, intentKey [32]byte, envelopeKey, configurationID string) (KeyedAdminPasswordSetConfig, error) {
	if !reauthenticationText(configurationID, 128) {
		return KeyedAdminPasswordSetConfig{}, password.ErrPasswordWork
	}
	c, err := NewKeyedFirstPasswordConfig(keys, intentKey, envelopeKey)
	if err != nil {
		return KeyedAdminPasswordSetConfig{}, err
	}
	return KeyedAdminPasswordSetConfig{keys: c, configurationID: configurationID}, nil
}

// KeyedAdminPasswordSetService uses the existing immutable request mapping and
// native command journal. It owns no transaction, retry engine, store or
// goroutine. Each call admits the current original administrator before quota;
// exact terminal/in-flight retries recover the original receipt without password
// comparison, hashing, HIBP, counter charging or session effects.
type KeyedAdminPasswordSetService struct {
	native  *AdminPasswordSetService
	crypto  *envelope.Service
	config  func() KeyedAdminPasswordSetConfig
	profile [32]byte
}

var _ password.KeyedAdminPasswordSetService = (*KeyedAdminPasswordSetService)(nil)

func NewKeyedAdminPasswordSetService(native *AdminPasswordSetService, c KeyedAdminPasswordSetConfig, keys *keyring.Provider) (*KeyedAdminPasswordSetService, error) {
	if native == nil || native.repository == nil || native.actors == nil || c.keys.intentKey == nil || keys == nil || c.keys.RequestKeys.Policy.PolicyVersion != native.c.Coordinator.AdmissionPolicy.PolicyVersion {
		return nil, password.ErrPasswordWork
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		return nil, err
	}
	p := native.c.Session.Profile
	frame, err := json.Marshal(struct {
		Configuration, Namespace, Policy, Origin, Schema, Global, Authorization, Audience, Algorithm string
		Admission, Query, Request                                                                    uint64
		Minimum, Maximum, MaximumSessions                                                            uint32
	}{c.configurationID, c.keys.RequestKeys.Namespace, native.c.PolicyID, native.c.Origin, native.c.Session.Repository.Schema, p.GlobalAuthorityID, p.PolicyNamespace, p.Audience, string(native.c.Repository.HashPolicy.Algorithm()), native.c.Coordinator.AdmissionPolicy.PolicyVersion, native.c.Coordinator.QueryPolicy.PolicyVersion, c.keys.RequestKeys.Policy.PolicyVersion, native.c.Screening.MinimumBytes, native.c.Screening.MaximumBytes, native.c.MaximumSessions})
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	defer clear(frame)
	s := &KeyedAdminPasswordSetService{native: native, crypto: crypto, config: func() KeyedAdminPasswordSetConfig { return c }, profile: sha256.Sum256(frame)}
	if _, _, err := s.coordinator(nil); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *KeyedAdminPasswordSetService) ready() bool {
	return s != nil && s.native != nil && s.native.repository != nil && s.config != nil && s.crypto != nil
}

func (s *KeyedAdminPasswordSetService) coordinator(request func() password.KeyedAdminPasswordSetRequest) (*kernel.Coordinator, *keyedAdminPasswordSetPhase, error) {
	p := &keyedAdminPasswordSetPhase{adminPasswordSetPhase: &adminPasswordSetPhase{service: s.native}, owner: s, request: request}
	_, registry, err := s.native.coordinator(p)
	if err != nil {
		return nil, nil, err
	}
	c, err := kernel.NewCoordinatorWithRequestKeys(s.native.pool, registry, s.native.c.Coordinator, s.config().keys.RequestKeys)
	return c, p, err
}

func (s *KeyedAdminPasswordSetService) Set(ctx context.Context, r password.KeyedAdminPasswordSetRequest) (password.AdminPasswordSetResult, error) {
	return s.set(ctx, r, nil)
}

// SetWithAdmission admits exactly one HTTP quota callback after genuine current
// administrator/target authorization and before request-key/provider work. Nil
// admission denies; Set is the separate direct-native entry without HTTP quota.
func (s *KeyedAdminPasswordSetService) SetWithAdmission(ctx context.Context, r password.KeyedAdminPasswordSetRequest, admit func(context.Context, identity.UserID) error) (password.AdminPasswordSetResult, error) {
	if admit == nil {
		return password.AdminPasswordSetResult{}, password.ErrPasswordWork
	}
	return s.set(ctx, r, admit)
}

func (s *KeyedAdminPasswordSetService) set(ctx context.Context, r password.KeyedAdminPasswordSetRequest, admit func(context.Context, identity.UserID) error) (out password.AdminPasswordSetResult, err error) {
	if ctx == nil || !s.ready() {
		return out, password.ErrPasswordWork
	}
	ctx, stop := context.WithTimeout(ctx, s.native.c.Repository.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			err = identity.UnavailableError{}
		}
		if cause := identity.UncommittedCause(ctx, out.Outcome); cause != nil {
			err = cause
		}
		if err != nil {
			out.CredentialVersion = 0
			out.SessionRevocation = session.RevocationResult{}
		}
	}()
	if err := s.validateInput(r); err != nil {
		return out, err
	}
	actor, err := s.currentActor(ctx, r)
	if err != nil {
		return out, err
	}
	if admit != nil {
		if err := admit(ctx, actor.UserID); err != nil {
			return out, err
		}
	}
	intent, err := s.requestIntent(ctx, r, actor)
	if err != nil {
		return out, err
	}
	c, p, err := s.coordinator(func() password.KeyedAdminPasswordSetRequest { return r })
	if err != nil {
		return out, err
	}
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(actor.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: identity.AdminPasswordSetOperation().OperationID}
	caller := r.Caller.Clone()
	caller.PolicyRevision = authorization.Revision(s.config().keys.RequestKeys.Policy.PolicyVersion)
	caller.Request.Action = authorization.Action(scope.RouteID)
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(scope.RouteID)}
	k, wire, err := c.ResolvePreparedRequestKey(ctx, scope, r.IdempotencyKey, intent, caller, adminPasswordSetRegistration(), p)
	defer clear(wire)
	if err != nil {
		var unavailable identity.UnavailableError
		if p.rejected != nil && identity.CallerCause(ctx) == nil && errors.As(err, &unavailable) {
			return out, p.rejected
		}
		var conflict identity.ConflictError
		var unknown identity.UnknownCommitError
		if errors.As(err, &conflict) {
			out.Outcome = identity.CommitOutcomeConflict
		}
		if errors.As(err, &unknown) {
			out.CommandID = unknown.CommandID
			out.Outcome = identity.CommitOutcomeUnknown
		}
		return out, err
	}
	input, err := p.openInput(ctx, k, wire)
	if err != nil {
		return out, err
	}
	if input.Binding.TenantID != r.TenantID || input.Binding.UserID != identity.UserID(r.TargetSubjectID) || input.Binding.ActorID != identity.ActorID(actor.UserID) || input.SessionID != actor.SessionID || input.SessionVersion != actor.Version {
		return out, identity.ForbiddenError{}
	}
	q := keyedFirstPasswordQuery(input.Binding)
	observed, observeErr := c.ObserveCommandAdmission(ctx, q, s.recoveryCaller(q, r.Caller))
	if observed.Validate() != nil {
		if observeErr != nil {
			return out, observeErr
		}
		return out, identity.UnavailableError{}
	}
	if !observed.Absent {
		return s.recover(ctx, c, p, q, r.Caller)
	}
	if observeErr != nil {
		return out, observeErr
	}
	nativeRequest := AdminPasswordSetRequest{TenantID: r.TenantID, UserID: identity.UserID(r.TargetSubjectID), CommandID: input.Binding.CommandID, Session: r.Session, CSRFToken: r.CSRFToken, Password: r.NewPassword, ExpectedUserVersion: input.UserVersion, ExpectedCredentialVersion: input.CredentialVersion, ExpectedAuthorityVersion: input.AuthorityVersion, ForcedChange: r.ForceChange, Reason: r.Reason, Caller: r.Caller, Origin: r.Origin, Network: r.Network}
	native, err := s.native.Set(ctx, nativeRequest)
	var conflict identity.ConflictError
	if native.Outcome == identity.CommitOutcomeConflict || errors.As(err, &conflict) {
		return s.recover(ctx, c, p, q, r.Caller)
	}
	if native.CommandID == "" {
		native.CommandID = input.Binding.CommandID
		if native.Outcome == identity.CommitOutcomeInvalid {
			native.Outcome = identity.CommitOutcomeUnknown
		}
	}
	return projectAdminPasswordSet(native, err)
}

func (s *KeyedAdminPasswordSetService) currentActor(ctx context.Context, r password.KeyedAdminPasswordSetRequest) (session.SessionSpec, error) {
	spec, _, err := s.currentActorUntil(ctx, r)
	return spec, err
}

// currentActorUntil also returns the actor's original validity ceiling: its
// primary proof's 15-minute freshness, narrowed by the actor's session and
// factor bounds where present.
func (s *KeyedAdminPasswordSetService) currentActorUntil(ctx context.Context, r password.KeyedAdminPasswordSetRequest) (session.SessionSpec, time.Time, error) {
	token, err := session.ParseToken(r.Session.Token())
	if err != nil {
		return session.SessionSpec{}, time.Time{}, identity.ForbiddenError{}
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return session.SessionSpec{}, time.Time{}, err
	}
	actor, err := s.native.actors.Prepare(ctx, session.GetRequest{TenantID: r.TenantID, Credential: credential}, r.CSRFToken, identity.UserID(r.TargetSubjectID))
	if err != nil {
		return session.SessionSpec{}, time.Time{}, err
	}
	original, err := actor.Original()
	if err != nil {
		return session.SessionSpec{}, time.Time{}, err
	}
	spec, err := original.Session.Bindings()
	if err != nil {
		return session.SessionSpec{}, time.Time{}, err
	}
	b := identity.CommandBinding{TenantID: r.TenantID, UserID: identity.UserID(r.TargetSubjectID), ActorID: identity.ActorID(spec.UserID), ActorKind: authorization.SubjectUser, OperationID: identity.AdminPasswordSetOperation().OperationID}
	if err := s.native.authorize(ctx, r.Caller, b); err != nil {
		return session.SessionSpec{}, time.Time{}, err
	}
	// The administrator's primary proof is fresh for 15 minutes; the actor's
	// ceiling narrows that when its session or factor bound is meaningful
	// (an absent bound reads as a time before the proof and is ignored).
	until := spec.Authentication.Proof.IssuedAt.Add(15 * time.Minute)
	if bound := actor.ValidUntil(); bound.After(spec.Authentication.Proof.IssuedAt) && bound.Before(until) {
		until = bound
	}
	return spec, until, nil
}

func (s *KeyedAdminPasswordSetService) validateInput(r password.KeyedAdminPasswordSetRequest) error {
	if _, err := identity.ParseSubjectID(string(r.TargetSubjectID)); err != nil {
		return password.ErrPasswordWork
	}
	if r.ForceChange || r.Origin != s.native.c.Origin || len(r.Reason) == 0 || len(r.Reason) > 1024 || !utf8.ValidString(r.Reason) || !reauthenticationText(string(r.TenantID), 128) {
		return password.ErrPasswordWork
	}
	if profile, err := r.SessionDisposition.Profile(); err != nil || profile != "revoke-all" {
		return password.ErrPasswordWork
	}
	length := r.NewPassword.Len()
	if length < int(s.native.c.Screening.MinimumBytes) || length > int(s.native.c.Screening.MaximumBytes) {
		return password.ErrPasswordWork
	}
	address, err := netip.ParseAddr(r.Network)
	if err != nil || address.Zone() != "" || address.String() != r.Network {
		return password.ErrPasswordWork
	}
	if _, err := r.IdempotencyKey.Digest(s.config().keys.intentKey()); err != nil {
		return password.ErrPasswordWork
	}
	return nil
}

func (s *KeyedAdminPasswordSetService) requestIntent(ctx context.Context, r password.KeyedAdminPasswordSetRequest, actor session.SessionSpec) (identity.RequestIntent, error) {
	key := s.config().keys.intentKey()
	digest := func(label string, raw []byte) []byte {
		mac := hmac.New(sha256.New, key[:])
		_, _ = mac.Write([]byte("identity-admin-password-set-input-v1\x00" + label + "\x00"))
		_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(len(raw))))
		_, _ = mac.Write(raw)
		return mac.Sum(nil)
	}
	csrfKey, err := session.NewCSRFKey(1, digest("csrf-key", nil))
	if err != nil {
		return identity.RequestIntent{}, err
	}
	csrf, err := r.CSRFToken.Digest(csrfKey, session.CSRFBinding{TenantID: r.TenantID, SessionID: actor.SessionID, SessionVersion: actor.Version})
	if err != nil {
		return identity.RequestIntent{}, err
	}
	csrfBinding, err := csrf.Bindings()
	if err != nil {
		return identity.RequestIntent{}, err
	}
	var candidate []byte
	if err := r.NewPassword.Use(func(raw []byte) error {
		if identity.CallerCause(ctx) != nil {
			return identity.CallerCause(ctx)
		}
		candidate = digest("password", raw)
		return nil
	}); err != nil {
		return identity.RequestIntent{}, err
	}
	defer clear(candidate)
	return identity.NewRequestIntent([]identity.FeatureField{
		{Name: "profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: s.profile[:]}},
		{Name: "target", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.TargetSubjectID)}},
		{Name: "reason", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest("reason", []byte(r.Reason))}},
		{Name: "disposition", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "revoke-all"}},
		{Name: "force-change", Value: identity.FeatureValue{Kind: identity.FeatureBool}},
		{Name: "cookie", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest("cookie", []byte(r.Session.Token()))}},
		{Name: "csrf", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: csrfBinding.Digest[:]}},
		{Name: "password", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: candidate}},
		{Name: "origin", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest("origin", []byte(r.Origin))}},
		{Name: "network", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest("network", []byte(r.Network))}},
	})
}

func (s *KeyedAdminPasswordSetService) recoveryCaller(q identity.RecoveryQuery, caller authorization.DecisionContext) authorization.DecisionContext {
	caller = caller.Clone()
	caller.PolicyRevision = authorization.Revision(s.native.c.Coordinator.QueryPolicy.PolicyVersion)
	caller.Request.Action = authorization.Action(q.OperationID)
	caller.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(q.UserID)}
	return caller
}

func (s *KeyedAdminPasswordSetService) Recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (password.AdminPasswordSetResult, error) {
	if ctx == nil || !s.ready() || q.OperationID != identity.AdminPasswordSetOperation().OperationID || q.ActorKind != authorization.SubjectUser || q.ActorID != identity.ActorID(caller.Request.Subject.ID) || q.TenantID != identity.TenantID(caller.Request.Tenant) {
		return password.AdminPasswordSetResult{}, password.ErrPasswordWork
	}
	ctx, stop := context.WithTimeout(ctx, s.native.c.Repository.MaximumDuration)
	defer stop()
	c, p, err := s.coordinator(nil)
	if err != nil {
		return password.AdminPasswordSetResult{}, err
	}
	return s.recover(ctx, c, p, q, caller)
}

func (s *KeyedAdminPasswordSetService) recover(ctx context.Context, c *kernel.Coordinator, p *keyedAdminPasswordSetPhase, q identity.RecoveryQuery, caller authorization.DecisionContext) (password.AdminPasswordSetResult, error) {
	receipt, err := c.RecoverPreparedFeatureCommand(ctx, q, s.recoveryCaller(q, caller), adminPasswordSetRegistration(), p)
	if receipt.Binding.CommandID == "" {
		if err == nil {
			err = identity.UnavailableError{}
		}
		return password.AdminPasswordSetResult{}, err
	}
	if err != nil || receipt.Outcome != identity.CommitOutcomeCommitted {
		return projectAdminPasswordSet(AdminPasswordSetResult{CommandID: q.CommandID, Outcome: receipt.Outcome}, err)
	}
	native, err := s.native.Recover(ctx, q, caller)
	return projectAdminPasswordSet(native, err)
}

func projectAdminPasswordSet(native AdminPasswordSetResult, err error) (password.AdminPasswordSetResult, error) {
	out := password.AdminPasswordSetResult{CommandID: native.CommandID, Outcome: native.Outcome}
	if native.CommandID == "" || err != nil {
		return out, err
	}
	spec := session.RevocationResultSpec{CommandID: native.CommandID, Outcome: native.Outcome}
	switch native.Outcome {
	case identity.CommitOutcomeCommitted:
		if native.CredentialVersion == 0 || native.AuthorityVersion == 0 || !native.SessionsRevoked {
			return out, identity.UnavailableError{}
		}
		spec.Status, spec.AuthorityVersion = identity.RevocationCompleted, native.AuthorityVersion
		out.CredentialVersion = native.CredentialVersion
	case identity.CommitOutcomeUnknown:
		spec.Status = identity.RevocationUnknown
	case identity.CommitOutcomeInvalid, identity.CommitOutcomeNotCommitted, identity.CommitOutcomeConflict, identity.CommitOutcomeInProgress:
		// Uncommitted outcomes carry no revocation status.
	}
	out.SessionRevocation, err = session.NewRevocationResult(spec)
	return out, err
}

func (KeyedAdminPasswordSetConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("passwordpostgres.KeyedAdminPasswordSet(redacted)"))
}
func (*KeyedAdminPasswordSetService) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("passwordpostgres.KeyedAdminPasswordSet(redacted)"))
}
func (KeyedAdminPasswordSetConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (KeyedAdminPasswordSetConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
