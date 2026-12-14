package passwordpostgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// KeyedOAuthFirstPasswordConfig retains only native request-key correlation
// configuration. Construct it through NewKeyedOAuthFirstPasswordConfig and keep
// the dedicated intent key, profile/namespace and original decryption keys while
// mappings exist. ActiveEnvelopeKeyID selects new correlation encryption only.
type KeyedOAuthFirstPasswordConfig struct{ keys KeyedFirstPasswordConfig }

// NewKeyedOAuthFirstPasswordConfig freezes a nonzero independent intent key
// without IO. RequestKeys must be kernel-constructed. The key must differ from
// request lookup, command, session lookup, CSRF, signing and envelope keys.
func NewKeyedOAuthFirstPasswordConfig(keys kernel.RequestKeyConfig, intentKey [32]byte, activeEnvelopeKeyID string) (KeyedOAuthFirstPasswordConfig, error) {
	c, err := NewKeyedFirstPasswordConfig(keys, intentKey, activeEnvelopeKeyID)
	if err != nil {
		return KeyedOAuthFirstPasswordConfig{}, err
	}
	return KeyedOAuthFirstPasswordConfig{keys: c}, nil
}

// KeyedOAuthFirstPasswordRequest selects one original logical submission without
// a caller command ID. Exact retries keep IdempotencyKey and all original inputs;
// changed proof instants, cookie, CSRF, password, origin, network or profile
// conflict before native execution. Secrets are borrowed only during Set. No raw
// key, candidate, proof or cookie enters retained correlation. Destroy Password
// afterward. Caller, Origin and Network require trusted transport provenance.
type KeyedOAuthFirstPasswordRequest struct {
	TenantID        identity.TenantID
	UserID          identity.UserID
	Session         bearer.BearerCredential
	CSRFToken       session.CSRFToken
	Proof           auth.ReauthenticationProof
	Password        primitive.Secret
	Caller          authorization.DecisionContext
	Origin, Network string
	IdempotencyKey  identity.IdempotencyKey
}

func (r KeyedOAuthFirstPasswordRequest) native(id identity.CommandID) OAuthFirstPasswordRequest {
	return OAuthFirstPasswordRequest{TenantID: r.TenantID, UserID: r.UserID, CommandID: id, Session: r.Session, CSRFToken: r.CSRFToken, Proof: r.Proof, Password: r.Password, Caller: r.Caller, Origin: r.Origin, Network: r.Network}
}

// KeyedOAuthFirstPasswordService adds immutable request-key correlation to the
// native OAuth owner. It borrows the pool and local keyring, owns no transaction,
// journal, retry engine, provider exchange or session effect, and supports
// concurrent independent submissions. Install kernel request-key/preparation
// histories as well as native first-password/consumption histories.
type KeyedOAuthFirstPasswordService struct {
	native  *OAuthFirstPasswordService
	crypto  *envelope.Service
	config  func() KeyedOAuthFirstPasswordConfig
	profile [32]byte
}

// NewKeyedOAuthFirstPasswordService enables the closed additive profile without
// IO. Native explicit-command Set/Recover remain unchanged. Missing correlation
// cannot fall back to another proof, command, password source or recovery owner.
func NewKeyedOAuthFirstPasswordService(native *OAuthFirstPasswordService, c KeyedOAuthFirstPasswordConfig, keys *keyring.Provider) (*KeyedOAuthFirstPasswordService, error) {
	if native == nil || native.read == nil || native.read() == nil || c.keys.intentKey == nil || c.keys.intentKey() == ([32]byte{}) || keys == nil || !reauthenticationText(c.keys.ActiveEnvelopeKeyID, 256) {
		return nil, password.ErrPasswordWork
	}
	n := native.read()
	if n.c.Proofs == nil || n.c.Coordinator.AdmissionPolicy == nil || n.c.Coordinator.QueryPolicy == nil || n.c.Screening.Primitive == nil {
		return nil, password.ErrPasswordWork
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	profile, err := keyedOAuthFirstPasswordProfile(n, c)
	if err != nil {
		return nil, err
	}
	s := &KeyedOAuthFirstPasswordService{native: native, crypto: crypto, config: func() KeyedOAuthFirstPasswordConfig { return c }, profile: profile}
	if _, _, err := s.coordinator(nil); err != nil {
		return nil, err
	}
	return s, nil
}

func keyedOAuthFirstPasswordProfile(n *oauthFirstPasswordService, c KeyedOAuthFirstPasswordConfig) ([32]byte, error) {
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
	p := n.c.Session.Profile
	frame, err := json.Marshal(struct {
		Profile, Namespace, Credential, Policy, Origin string
		Admission, Query, Request                      uint64
		Primitive, Repository                          any
		HIBP                                           risk.HIBPPolicy
		Screening                                      risk.Admission
		Minimum, Maximum                               uint32
		Timeout, ScreeningTimeout, MaximumAge          time.Duration
		SessionProfile                                 []string
		SessionTimeout, ClockUncertainty               time.Duration
		Dummy                                          [32]byte
	}{Profile: "identity-oauth-first-password-keyed-v1", Namespace: c.keys.RequestKeys.Namespace, Credential: string(n.c.CredentialID), Policy: n.c.PolicyID, Origin: n.c.Origin,
		Admission: n.c.Coordinator.AdmissionPolicy.PolicyVersion, Query: n.c.Coordinator.QueryPolicy.PolicyVersion, Request: c.keys.RequestKeys.Policy.PolicyVersion,
		Primitive: primitiveProfile(n.c.Screening.Primitive.Policy()), Repository: primitiveProfile(n.c.Repository.HashPolicy), HIBP: hibp, Screening: admission,
		Minimum: n.c.Screening.MinimumBytes, Maximum: n.c.Screening.MaximumBytes, Timeout: n.c.Repository.MaximumDuration, ScreeningTimeout: n.c.Screening.Timeout, MaximumAge: n.c.MaximumAge,
		SessionProfile: []string{n.c.Session.Repository.Schema, p.GlobalAuthorityID, p.PolicyNamespace, p.Audience, p.AuthenticationMethod, p.CredentialOwner}, SessionTimeout: n.c.Session.Validation.MaximumDuration, ClockUncertainty: n.c.Session.Validation.ClockUncertainty, Dummy: sha256.Sum256([]byte(n.c.Screening.DummyHash.String()))})
	defer clear(frame)
	if err != nil {
		return [32]byte{}, password.ErrPasswordWork
	}
	return sha256.Sum256(frame), nil
}

type keyedOAuthFirstPasswordInput struct {
	Schema  uint8
	Binding identity.CommandBinding
	ProofID auth.ProofID
}

type keyedOAuthFirstPasswordPhase struct {
	*oauthFirstPasswordPhase
	service *KeyedOAuthFirstPasswordService
	request func() KeyedOAuthFirstPasswordRequest
}

var _ kernel.OAuthFirstPasswordContributor = (*keyedOAuthFirstPasswordPhase)(nil)
var _ kernel.RequestKeyRecoveryContributor = (*keyedOAuthFirstPasswordPhase)(nil)

func (s *KeyedOAuthFirstPasswordService) coordinator(request func() KeyedOAuthFirstPasswordRequest) (*kernel.Coordinator, *keyedOAuthFirstPasswordPhase, error) {
	n := s.native.read()
	p := &keyedOAuthFirstPasswordPhase{oauthFirstPasswordPhase: &oauthFirstPasswordPhase{service: n}, service: s, request: request}
	_, registry, err := n.coordinator(p)
	if err != nil {
		return nil, nil, err
	}
	c, err := kernel.NewCoordinatorWithRequestKeys(n.pool, registry, n.c.Coordinator, s.config().keys.RequestKeys)
	return c, p, err
}

func (p *keyedOAuthFirstPasswordPhase) inputAAD(k kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	if p == nil || p.service == nil || p.service.config == nil || k.Namespace != p.service.config().keys.RequestKeys.Namespace || k.Feature != kernel.OAuthFirstPasswordRegistration() || k.Scope.Method != "POST" || k.Scope.RouteID != "identity.password.set" || k.Scope.ActorKind != authorization.SubjectUser || k.PolicyVersion != p.service.config().keys.RequestKeys.Policy.PolicyVersion || k.IntentDigest == ([32]byte{}) || k.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, password.ErrPasswordWork
	}
	if _, err := identity.ParseCommandID(string(k.Admission.CommandID)); err != nil {
		return envelope.Context{}, password.ErrPasswordWork
	}
	frame, err := json.Marshal(struct {
		Namespace             string
		Scope                 kernel.RequestKeyScope
		Admission             kernel.RequestKeyAdmission
		Feature               kernel.FeatureRegistration
		PolicyVersion         uint64
		IntentDigest, Profile [32]byte
	}{k.Namespace, k.Scope, k.Admission, k.Feature, k.PolicyVersion, k.IntentDigest, p.service.profile})
	defer clear(frame)
	if err != nil {
		return envelope.Context{}, password.ErrPasswordWork
	}
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "identity-oauth-first-password-correlation-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

// Missing-key preparation authenticates only the original committed source.
// It performs no HIBP, hashing, proof consumption, counter charge or generation;
// discarded contender ciphertext carries correlation alone.
func (p *keyedOAuthFirstPasswordPhase) PrepareRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, _ identity.RequestIntent) ([]byte, error) {
	if ctx == nil || p == nil || p.service == nil || p.request == nil {
		return nil, password.ErrPasswordWork
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r := p.request()
	n := p.service.native.read()
	if !firstPasswordSelf(r.TenantID, r.UserID, r.Caller) || k.Scope.TenantID != r.TenantID || k.Scope.ActorID != identity.ActorID(r.UserID) {
		return nil, identity.ForbiddenError{}
	}
	binding := n.binding(k.Admission.CommandID, r.TenantID, r.UserID)
	if _, _, err := n.prepareOriginal(ctx, r.native(k.Admission.CommandID), binding); err != nil {
		return nil, err
	}
	return p.sealInput(ctx, k, keyedOAuthFirstPasswordInput{Schema: 1, Binding: binding, ProofID: r.Proof.Proof.ID})
}

func (p *keyedOAuthFirstPasswordPhase) sealInput(ctx context.Context, k kernel.RequestKeyPreparationBinding, input keyedOAuthFirstPasswordInput) ([]byte, error) {
	aad, err := p.inputAAD(k)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(input)
	defer clear(plain)
	if err != nil || len(plain) > maximumKeyedPasswordCustody {
		return nil, password.ErrPasswordWork
	}
	sealed, err := p.service.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.service.config().keys.ActiveEnvelopeKeyID, Context: aad})
	if err != nil || ctx.Err() != nil {
		return nil, readerFailure(ctx)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) > maximumKeyedPasswordCustody {
		return nil, password.ErrPasswordWork
	}
	return wire, nil
}

func (p *keyedOAuthFirstPasswordPhase) openInput(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) (keyedOAuthFirstPasswordInput, error) {
	bad := func() (keyedOAuthFirstPasswordInput, error) {
		return keyedOAuthFirstPasswordInput{}, password.ErrPasswordWork
	}
	if ctx == nil || p == nil || p.service == nil || p.service.crypto == nil || len(wire) == 0 || len(wire) > maximumKeyedPasswordCustody {
		return bad()
	}
	if err := ctx.Err(); err != nil {
		return keyedOAuthFirstPasswordInput{}, err
	}
	aad, err := p.inputAAD(k)
	if err != nil {
		return bad()
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return bad()
	}
	plain, err := p.service.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil || ctx.Err() != nil {
		return keyedOAuthFirstPasswordInput{}, readerFailure(ctx)
	}
	var input keyedOAuthFirstPasswordInput
	if len(plain) > maximumKeyedPasswordCustody || decodeKeyedPasswordJSON(plain, &input) != nil || input.Schema != 1 {
		return bad()
	}
	b := input.Binding
	n := p.service.native.read()
	if b.ValidateFor(k.Feature.Operation) != nil || b.CommandID != k.Admission.CommandID || b.TenantID != k.Scope.TenantID || b.ActorID != k.Scope.ActorID || b.ActorKind != k.Scope.ActorKind || b.UserID != identity.UserID(b.ActorID) || b.RecordID != string(n.c.CredentialID) || b.PolicyID != n.c.PolicyID || b.CorrelationID != string(b.CommandID) {
		return bad()
	}
	if _, err := identity.ParseCommandID(string(input.ProofID)); err != nil {
		return bad()
	}
	return input, nil
}

// RestoreRequestKey decodes original correlation for the existing sole kernel
// recovery owner. It accepts no request secrets or fresh proof, invokes no source
// or provider and performs no renewal, generation, counter charge or replay.
func (p *keyedOAuthFirstPasswordPhase) RestoreRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	input, err := p.openInput(ctx, k, wire)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	return input.Binding, nil
}

func (s *KeyedOAuthFirstPasswordService) ready() bool {
	return s != nil && s.native != nil && s.native.read != nil && s.native.read() != nil && s.config != nil && s.crypto != nil
}

// Set resolves exact keyed intent before deciding whether work is new. Existing
// claims and in-flight losers recover the original receipt without password work,
// proof consumption, counter charge or issuer re-exchange. Only a genuinely absent
// command may enter native Set. Mapped-but-unknown never proves rollback. Known
// terminal failure stays terminal; changed submissions need a new key and proof.
func (s *KeyedOAuthFirstPasswordService) Set(ctx context.Context, r KeyedOAuthFirstPasswordRequest) (out OAuthFirstPasswordResult, err error) {
	if ctx == nil || !s.ready() {
		return out, password.ErrPasswordWork
	}
	n := s.native.read()
	ctx, stop := context.WithTimeout(ctx, n.c.Repository.MaximumDuration)
	defer stop()
	defer func() {
		if recover() != nil {
			out.CredentialVersion = 0
			err = identity.UnavailableError{}
			if out.CommandID != "" {
				out.Outcome = identity.CommitOutcomeUnknown
				err = identity.UnknownCommitError{CommandID: out.CommandID}
			}
		}
		if ctx.Err() != nil {
			out.CredentialVersion = 0
			err = ctx.Err()
		}
	}()
	intent, err := s.requestIntent(ctx, r)
	if err != nil {
		return out, err
	}
	c, p, err := s.coordinator(func() KeyedOAuthFirstPasswordRequest { return r })
	if err != nil {
		return out, err
	}
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(r.UserID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: "identity.password.set"}
	caller := r.Caller.Clone()
	caller.PolicyRevision = authorization.Revision(s.config().keys.RequestKeys.Policy.PolicyVersion)
	caller.Request.Action = authorization.Action(scope.RouteID)
	caller.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(scope.RouteID)}
	k, wire, err := c.ResolvePreparedRequestKey(ctx, scope, r.IdempotencyKey, intent, caller, kernel.OAuthFirstPasswordRegistration(), p)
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
	if input.Binding.TenantID != r.TenantID || input.Binding.UserID != r.UserID || input.ProofID != r.Proof.Proof.ID {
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
	out = OAuthFirstPasswordResult{CommandID: k.Admission.CommandID, Outcome: identity.CommitOutcomeUnknown}
	result, err := s.native.Set(ctx, r.native(k.Admission.CommandID))
	var conflict identity.ConflictError
	if result.Outcome == identity.CommitOutcomeConflict || errors.As(err, &conflict) {
		return s.recover(ctx, c, p, q, r.Caller)
	}
	if result.CommandID != "" {
		out.CommandID = result.CommandID
	}
	if result.Outcome != identity.CommitOutcomeInvalid {
		out.Outcome = result.Outcome
	}
	out.CredentialVersion = result.CredentialVersion
	return out, err
}

func (s *KeyedOAuthFirstPasswordService) requestIntent(ctx context.Context, r KeyedOAuthFirstPasswordRequest) (identity.RequestIntent, error) {
	if ctx == nil || !s.ready() {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	if err := ctx.Err(); err != nil {
		return identity.RequestIntent{}, err
	}
	n := s.native.read()
	if !firstPasswordSelf(r.TenantID, r.UserID, r.Caller) || r.Origin != n.c.Origin || !reauthenticationText(r.Network, 128) || r.Password.Len() < int(n.c.Screening.MinimumBytes) || r.Password.Len() > int(n.c.Screening.MaximumBytes) || oauthFirstPasswordProof(r.Proof, r.TenantID, r.UserID, n.c.Session.Profile.Audience, n.c.MaximumAge, r.Proof.Proof.IssuedAt) != nil {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	key := s.config().keys.intentKey()
	if _, err := r.IdempotencyKey.Digest(key); err != nil {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	if _, err := session.ParseToken(r.Session.Token()); err != nil {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	digest := func(purpose string, raw []byte) []byte {
		mac := hmac.New(sha256.New, key[:])
		_, _ = mac.Write([]byte("identity-oauth-first-password-intent-v1\x00" + purpose + "\x00"))
		_, _ = mac.Write(binary.BigEndian.AppendUint64(nil, uint64(len(raw))))
		_, _ = mac.Write(raw)
		return mac.Sum(nil)
	}
	csrfKey, err := session.NewCSRFKey(1, digest("csrf-key", nil))
	if err != nil {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	csrf, err := r.CSRFToken.Digest(csrfKey, session.CSRFBinding{TenantID: r.TenantID, SessionID: r.Proof.SessionID, SessionVersion: r.Proof.SessionVersion})
	if err != nil {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	csrfBinding, err := csrf.Bindings()
	if err != nil {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	proof, err := json.Marshal(r.Proof)
	defer clear(proof)
	if err != nil {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	var candidate []byte
	if err := r.Password.Use(func(raw []byte) error {
		if ctx.Err() != nil || len(raw) < int(n.c.Screening.MinimumBytes) || len(raw) > int(n.c.Screening.MaximumBytes) {
			return password.ErrPasswordWork
		}
		candidate = digest("password", raw)
		return nil
	}); err != nil {
		return identity.RequestIntent{}, password.ErrPasswordWork
	}
	defer clear(candidate)
	return identity.NewRequestIntent([]identity.FeatureField{
		{Name: "profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: s.profile[:]}},
		{Name: "tenant", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.TenantID)}},
		{Name: "subject", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.UserID)}},
		{Name: "proof", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest("proof", proof)}},
		{Name: "cookie", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest("cookie", []byte(r.Session.Token()))}},
		{Name: "csrf", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: csrfBinding.Digest[:]}},
		{Name: "password", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: candidate}},
		{Name: "origin", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest("origin", []byte(r.Origin))}},
		{Name: "network", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest("network", []byte(r.Network))}},
	})
}

// Recover discloses only original durability metadata through authenticated
// immutable correlation and current query policy. No key, password, cookie, CSRF
// or proof is accepted; absence never authorizes a fresh Set or source exchange.
func (s *KeyedOAuthFirstPasswordService) Recover(ctx context.Context, q identity.RecoveryQuery, caller authorization.DecisionContext) (OAuthFirstPasswordResult, error) {
	if ctx == nil || !s.ready() {
		return OAuthFirstPasswordResult{}, password.ErrPasswordWork
	}
	n := s.native.read()
	if !firstPasswordSelf(q.TenantID, q.UserID, caller) || q.OperationID != "identity.password.set" || q.ActorKind != authorization.SubjectUser || q.ActorID != identity.ActorID(q.UserID) || q.RecordID != string(n.c.CredentialID) {
		return OAuthFirstPasswordResult{}, password.ErrPasswordWork
	}
	c, p, err := s.coordinator(nil)
	if err != nil {
		return OAuthFirstPasswordResult{}, err
	}
	return s.recover(ctx, c, p, q, caller)
}

func (s *KeyedOAuthFirstPasswordService) recover(ctx context.Context, c *kernel.Coordinator, p *keyedOAuthFirstPasswordPhase, q identity.RecoveryQuery, caller authorization.DecisionContext) (OAuthFirstPasswordResult, error) {
	receipt, err := c.RecoverPreparedFeatureCommand(ctx, q, s.native.read().planCaller(q, caller, true), kernel.OAuthFirstPasswordRegistration(), p)
	if receipt.Binding.CommandID == "" {
		return OAuthFirstPasswordResult{}, err
	}
	return oauthFirstPasswordReceipt(q.CommandID, receipt, err)
}

func (KeyedOAuthFirstPasswordConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.KeyedOAuthFirstPasswordConfig(redacted)"))
}
func (KeyedOAuthFirstPasswordConfig) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (KeyedOAuthFirstPasswordConfig) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (KeyedOAuthFirstPasswordRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.KeyedOAuthFirstPasswordRequest(redacted)"))
}
func (KeyedOAuthFirstPasswordRequest) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (KeyedOAuthFirstPasswordRequest) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (KeyedOAuthFirstPasswordService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.KeyedOAuthFirstPasswordService(redacted)"))
}
func (KeyedOAuthFirstPasswordService) MarshalJSON() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
func (KeyedOAuthFirstPasswordService) MarshalText() ([]byte, error) {
	return nil, password.ErrSensitiveSerialization
}
