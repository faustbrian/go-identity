package passwordpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	primitive "github.com/faustbrian/go-password/v2"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// KeyedFirstPasswordConfig adds immutable native request-key correlation.
// Construct it with NewKeyedFirstPasswordConfig. Retain its namespace, dedicated
// intent key, selected policy configuration and original decryption keys while
// mappings exist. ActiveEnvelopeKeyID selects new correlation encryption only.
type KeyedFirstPasswordConfig struct {
	RequestKeys         kernel.RequestKeyConfig
	ActiveEnvelopeKeyID string
	intentKey           func() [32]byte
}

// NewKeyedFirstPasswordConfig freezes a nonzero independent intent key without
// IO. RequestKeys must be kernel-constructed; service construction validates it.
// The intent key must differ from request lookup, command and envelope keys.
func NewKeyedFirstPasswordConfig(keys kernel.RequestKeyConfig, intentKey [32]byte, activeEnvelopeKeyID string) (KeyedFirstPasswordConfig, error) {
	if intentKey == ([32]byte{}) || !reauthenticationText(keys.Namespace, 128) || keys.Policy.PolicyVersion == 0 || keys.Policy.Authorization == nil || keys.Policy.Clock == nil || !reauthenticationText(activeEnvelopeKeyID, 256) {
		return KeyedFirstPasswordConfig{}, password.ErrPasswordWork
	}
	return KeyedFirstPasswordConfig{RequestKeys: keys, ActiveEnvelopeKeyID: activeEnvelopeKeyID, intentKey: func() [32]byte { return intentKey }}, nil
}

// KeyedFirstPasswordRequest selects one original native Email OTP first-password
// submission. It accepts no caller command ID. IdempotencyKey is stable across
// exact retries; changing password, code, Send origin, authenticated source,
// network or selected profile conflicts before providers. Flow is the original
// authenticated bearer-only session, not a browser cookie. Caller and Network
// require trusted provenance. Secrets are borrowed through Set; destroy Password
// afterward. No password, code, bearer or raw key enters retained correlation.
type KeyedFirstPasswordRequest struct {
	TenantID       identity.TenantID
	UserID         identity.UserID
	SendCommandID  identity.CommandID
	Flow           otp.SendFlow
	Code           auth.OneTimeCode
	Password       primitive.Secret
	Caller         authorization.DecisionContext
	Network        string
	IdempotencyKey identity.IdempotencyKey
}

// KeyedFirstPasswordResult is original durability metadata, not current password
// or session authority. CredentialVersion is one only for a known committed
// receipt. It deliberately contains no legacy OTP CheckRecovery or credentials.
type KeyedFirstPasswordResult struct {
	CommandID         identity.CommandID
	Outcome           identity.CommitOutcome
	CredentialVersion uint64
}

// KeyedFirstPasswordService borrows the native owner, primary pool and local
// keyring. It uses existing immutable request mappings and the native command
// journal; it owns no transaction, retry engine, registry state or goroutine.
// Calls are concurrent-safe with independent caller secrets. Install the kernel
// request-key/preparation histories as well as native first-password histories.
type KeyedFirstPasswordService struct {
	native  *FirstPasswordService
	crypto  *envelope.Service
	config  func() KeyedFirstPasswordConfig
	profile [32]byte
}

// NewKeyedFirstPasswordService enables additive keyed composition without IO.
// Native explicit-command Set/Recover remain unchanged. Missing custody never
// falls back to another command, origin, password source or recovery owner.
func NewKeyedFirstPasswordService(native *FirstPasswordService, c KeyedFirstPasswordConfig, keys *keyring.Provider) (*KeyedFirstPasswordService, error) {
	if native == nil || native.read == nil || native.read() == nil || c.intentKey == nil || c.intentKey() == ([32]byte{}) || keys == nil || !reauthenticationText(c.ActiveEnvelopeKeyID, 256) {
		return nil, password.ErrPasswordWork
	}
	n := native.read()
	if n.c.Issuer == nil || n.c.Coordinator.AdmissionPolicy == nil || n.c.Coordinator.QueryPolicy == nil || n.c.Screening.Primitive == nil {
		return nil, password.ErrPasswordWork
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	profile, err := keyedFirstPasswordProfile(n, c)
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	s := &KeyedFirstPasswordService{native: native, crypto: crypto, config: func() KeyedFirstPasswordConfig { return c }, profile: profile}
	if _, _, err = s.coordinator(nil); err != nil {
		return nil, password.ErrPasswordWork
	}
	return s, nil
}

func keyedFirstPasswordProfile(n *firstPasswordService, c KeyedFirstPasswordConfig) ([32]byte, error) {
	hibp, err := n.c.Screening.Policy.HIBPConfiguration()
	if err != nil {
		return [32]byte{}, err
	}
	admission, err := n.c.Screening.Policy.Admit("identity.password.set")
	if err != nil {
		return [32]byte{}, err
	}
	primitiveProfile := func(p primitive.Policy) any {
		return struct {
			Algorithm  string
			Argon2id   any
			BcryptCost int
			Limits     any
		}{string(p.Algorithm()), p.Argon2idParameters(), p.BcryptCost(), p.Limits()}
	}
	frame, err := json.Marshal(struct {
		Profile, Namespace, Credential, Policy string
		Admission, Query, Request              uint64
		Attempt                                uint32
		Primitive, Repository                  any
		HIBP                                   risk.HIBPPolicy
		Screening                              risk.Admission
		Minimum, Maximum                       uint32
		Timeout, ScreeningTimeout              time.Duration
		Dummy                                  [32]byte
	}{Profile: "identity-first-password-keyed-v1", Namespace: c.RequestKeys.Namespace, Credential: string(n.c.CredentialID), Policy: n.c.PolicyID,
		Admission: n.c.Coordinator.AdmissionPolicy.PolicyVersion, Query: n.c.Coordinator.QueryPolicy.PolicyVersion, Request: c.RequestKeys.Policy.PolicyVersion, Attempt: n.c.AttemptKeyVersion,
		Primitive: primitiveProfile(n.c.Screening.Primitive.Policy()), Repository: primitiveProfile(n.c.Repository.HashPolicy), HIBP: hibp, Screening: admission,
		Minimum: n.c.Screening.MinimumBytes, Maximum: n.c.Screening.MaximumBytes, Timeout: n.c.Repository.MaximumDuration, ScreeningTimeout: n.c.Screening.Timeout, Dummy: sha256.Sum256([]byte(n.c.Screening.DummyHash.String()))})
	defer clear(frame)
	if err != nil {
		return [32]byte{}, password.ErrPasswordWork
	}
	return sha256.Sum256(frame), nil
}

func (s *KeyedFirstPasswordService) coordinator(request func() KeyedFirstPasswordRequest) (*kernel.Coordinator, *keyedFirstPasswordPhase, error) {
	n := s.native.read()
	p := &keyedFirstPasswordPhase{firstPasswordPhase: &firstPasswordPhase{service: n}, service: s, request: request}
	otpOwner, err := n.c.Issuer.NewConfirmationRecoveryContributor()
	if err != nil {
		return nil, nil, err
	}
	_, registry, err := n.coordinator(p, otpOwner)
	if err != nil {
		return nil, nil, err
	}
	c, err := kernel.NewCoordinatorWithRequestKeys(n.pool, registry, n.c.Coordinator, s.config().RequestKeys)
	return c, p, err
}

// Set resolves exact native keyed intent before deciding whether work is new.
// Only an authorized actual missing native claim permits original Set, including
// unfinished pre-admission hashing. Existing claims and exact in-flight losers
// reconcile their selected original through the sole native recovery owner,
// without password work, code comparison, another attempt or counter charge.
// Mapped-but-unknown never proves rollback. Known wrong-code/rollback receipts
// remain terminal; a changed submission requires a new key and native authority.
// Native HIBP, current source/factor/action checks, OTP consumption, material,
// audit and unchanged-session behavior retain their original owners/deadlines.
func (s *KeyedFirstPasswordService) Set(ctx context.Context, r KeyedFirstPasswordRequest) (out KeyedFirstPasswordResult, err error) {
	if ctx == nil || s == nil || s.native == nil || s.native.read == nil || s.config == nil || s.crypto == nil {
		return out, password.ErrPasswordWork
	}
	n := s.native.read()
	if n == nil {
		return out, password.ErrPasswordWork
	}
	ctx, stop := context.WithTimeout(ctx, n.c.Repository.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			out.CredentialVersion = 0
			err = identity.UnavailableError{}
		}
		if cause := identity.UncommittedCause(ctx, out.Outcome); cause != nil {
			out.CredentialVersion = 0
			err = cause
		}
	}()
	intent, err := s.requestIntent(ctx, r)
	if err != nil {
		return out, err
	}
	c, p, err := s.coordinator(func() KeyedFirstPasswordRequest { return r })
	if err != nil {
		return out, err
	}
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(r.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: "identity.password.set"}
	caller := r.Caller.Clone()
	caller.PolicyRevision = authorization.Revision(s.config().RequestKeys.Policy.PolicyVersion)
	caller.Request.Action = authorization.Action(scope.RouteID)
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(scope.RouteID)}
	k, wire, err := c.ResolvePreparedRequestKey(ctx, scope, r.IdempotencyKey, intent, caller, kernel.FirstPasswordRegistration(), p)
	defer clear(wire)
	if err != nil {
		var unknown identity.UnknownCommitError
		var conflict identity.ConflictError
		if errors.As(err, &unknown) {
			out.CommandID, out.Outcome = unknown.CommandID, identity.CommitOutcomeUnknown
		}
		if errors.As(err, &conflict) {
			out.Outcome = identity.CommitOutcomeConflict
		}
		return out, err
	}
	input, err := p.openInput(ctx, k, wire)
	if err != nil {
		return out, err
	}
	if input.Binding.TenantID != r.TenantID || input.Binding.UserID != r.UserID || input.SendCommandID != r.SendCommandID {
		return out, password.ErrPasswordWork
	}
	q := keyedFirstPasswordQuery(input.Binding)
	observed, observeErr := c.ObserveCommandAdmission(ctx, q, n.planCaller(q, r.Caller, false))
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
	out = KeyedFirstPasswordResult{CommandID: k.Admission.CommandID, Outcome: identity.CommitOutcomeUnknown}
	legacy, err := s.native.Set(ctx, FirstPasswordRequest{TenantID: r.TenantID, UserID: r.UserID, CommandID: k.Admission.CommandID, SendCommandID: r.SendCommandID, Flow: r.Flow, Code: r.Code, Password: r.Password, Caller: r.Caller, Network: r.Network})
	var conflict identity.ConflictError
	if legacy.Outcome == identity.CommitOutcomeConflict || errors.As(err, &conflict) {
		return s.recover(ctx, c, p, q, r.Caller)
	}
	if legacy.CommandID != "" {
		out.CommandID = legacy.CommandID
	}
	if legacy.Outcome != identity.CommitOutcomeInvalid {
		out.Outcome = legacy.Outcome
	}
	out.CredentialVersion = legacy.CredentialVersion
	return out, err
}

func (s *KeyedFirstPasswordService) requestIntent(ctx context.Context, r KeyedFirstPasswordRequest) (identity.RequestIntent, error) {
	if ctx == nil {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return identity.RequestIntent{}, err
	}
	n := s.native.read()
	if !firstPasswordSelf(r.TenantID, r.UserID, r.Caller) || !reauthenticationText(r.Network, 128) || r.Password.Len() < int(n.c.Screening.MinimumBytes) || r.Password.Len() > int(n.c.Screening.MaximumBytes) {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	if _, err := identity.ParseCommandID(string(r.SendCommandID)); err != nil {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	key := s.config().intentKey()
	if _, err := r.IdempotencyKey.Digest(key); err != nil {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	kind, flow, bearer, err := r.Flow.Bindings()
	if err != nil || kind != otp.FlowAuthorizationAuthenticatedSession {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	digest := func(purpose string, raw []byte) []byte {
		mac := hmac.New(sha256.New, key[:])
		_, _ = mac.Write([]byte("identity-first-password-intent-v1\x00" + purpose + "\x00"))
		_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(len(raw))))
		_, _ = mac.Write(raw)
		return mac.Sum(nil)
	}
	codeKey := digest("code-key", nil)
	code, err := r.Code.CommandDigest([32]byte(codeKey), "identity.first-password.intent.code")
	clear(codeKey)
	if err != nil {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	var candidate []byte
	if err := r.Password.Use(func(raw []byte) error {
		if identity.CallerCause(ctx) != nil || len(raw) < int(n.c.Screening.MinimumBytes) || len(raw) > int(n.c.Screening.MaximumBytes) {
			return password.ErrPasswordWork
		}
		candidate = digest("password", raw)
		return nil
	}); err != nil {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	return identity.NewRequestIntent([]identity.FeatureField{
		{Name: "profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: s.profile[:]}},
		{Name: "tenant", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.TenantID)}},
		{Name: "subject", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.UserID)}},
		{Name: "send", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.SendCommandID)}},
		{Name: "flow", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: flow}},
		{Name: "bearer", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest("bearer", []byte(bearer.Token()))}},
		{Name: "code", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: code[:]}},
		{Name: "password", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: candidate}},
		{Name: "network", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest("network", []byte(r.Network))}},
	})
}

func keyedFirstPasswordQuery(b identity.CommandBinding) identity.RecoveryQuery {
	return identity.RecoveryQuery{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, ActorKind: b.ActorKind, OperationID: b.OperationID, RecordID: b.RecordID, LinkMode: b.LinkMode}
}

// Recover returns only original metadata under current exact query policy and
// authenticated immutable mapping custody. No key, password, code or source
// bearer is accepted, and missing evidence never proves rollback or permits Set.
func (s *KeyedFirstPasswordService) Recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (KeyedFirstPasswordResult, error) {
	if ctx == nil || s == nil || s.native == nil || s.native.read == nil || s.config == nil || s.crypto == nil {
		return KeyedFirstPasswordResult{}, password.ErrPasswordWork
	}
	n := s.native.read()
	if n == nil || !firstPasswordSelf(q.TenantID, q.UserID, caller) || q.OperationID != "identity.password.set" || q.ActorKind != authorization.SubjectUser || q.ActorID != identity.ActorID(q.UserID) || q.RecordID != string(n.c.CredentialID) {
		return KeyedFirstPasswordResult{}, password.ErrPasswordWork
	}
	c, p, err := s.coordinator(nil)
	if err != nil {
		return KeyedFirstPasswordResult{}, err
	}
	return s.recover(ctx, c, p, q, caller)
}

func (s *KeyedFirstPasswordService) recover(ctx context.Context, c *kernel.Coordinator, p *keyedFirstPasswordPhase, q identity.RecoveryQuery, caller authorization.DecisionContext) (KeyedFirstPasswordResult, error) {
	receipt, err := c.RecoverPreparedFeatureCommand(ctx, q, s.native.read().planCaller(q, caller, true), kernel.FirstPasswordRegistration(), p)
	if receipt.Binding.CommandID == "" {
		return KeyedFirstPasswordResult{}, err
	}
	result, err := firstPasswordReceipt(q.CommandID, receipt, err)
	return KeyedFirstPasswordResult{CommandID: result.CommandID, Outcome: result.Outcome, CredentialVersion: result.CredentialVersion}, err
}

func (KeyedFirstPasswordConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.KeyedFirstPasswordConfig(redacted)"))
}
func (KeyedFirstPasswordConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (KeyedFirstPasswordConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (KeyedFirstPasswordRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.KeyedFirstPasswordRequest(redacted)"))
}
func (KeyedFirstPasswordRequest) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (KeyedFirstPasswordRequest) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (KeyedFirstPasswordService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.KeyedFirstPasswordService(redacted)"))
}
func (KeyedFirstPasswordService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (KeyedFirstPasswordService) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
