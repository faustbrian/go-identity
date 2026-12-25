package passwordpostgres

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"io"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// The fixed possession projection fits below 2 KiB even at scalar maxima.
// The remaining 2 KiB accommodates the existing envelope and bounded key ID;
// neither bound depends on the original account fields or input size.
const maximumSignupInputRecoveryProof = 4096

type signupInputRecoveryProof struct {
	Schema                     uint8
	OriginIndex, CallbackIndex uint8
	Nonce                      [32]byte
	Remember                   session.RememberPolicySpec
	IssuedAt, ExpiresAt        time.Time
	Cookie                     session.TokenDigest
}

func (r *Repository) signupInputRecoveryProofAAD(k kernel.RequestKeyPreparationBinding, profile [32]byte) (envelope.Context, error) {
	aad, err := r.signupInputAAD(k, profile)
	if err != nil {
		return envelope.Context{}, err
	}
	values := aad.Values()
	values["profile"] = "identity-password-signup-input-recovery-proof-v1"
	return envelope.NewContext(values)
}

// sealSignupInputRecoveryProof projects only already-authenticated original
// custody. The separate envelope purpose cannot restore prepared execution
// input, and keeps no account data or request/password commitments. The caller
// owns authorization and atomic replacement in the same request-key mapping.
func (s *SignupService) sealSignupInputRecoveryProof(ctx context.Context, k kernel.RequestKeyPreparationBinding, fullInputCiphertext []byte) ([]byte, error) {
	if ctx == nil || s == nil || s.repository == nil || s.crypto == nil || s.config == nil {
		return nil, password.ErrPasswordWork
	}
	if identity.CallerCause(ctx) != nil {
		return nil, identity.CallerCause(ctx)
	}
	c := s.config()
	aad, err := s.repository.signupInputRecoveryProofAAD(k, s.profile)
	if err != nil {
		return nil, err
	}
	b, _, flow, _, err := s.repository.recoverSignupInput(ctx, s.crypto, k, s.profile, fullInputCiphertext)
	if err != nil {
		return nil, err
	}
	spec, err := flow.Bindings()
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	remember, err := spec.Binding.Intent.Remember.Bindings()
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	origin := slices.Index(c.Origins, spec.Binding.Intent.Origin)
	callback := slices.Index(c.CallbackURLs, spec.Binding.Intent.CallbackURL)
	if origin < 0 || origin >= 32 || callback < 0 || callback >= 32 {
		return nil, password.ErrPasswordWork
	}
	proof := signupInputRecoveryProof{Schema: 1, OriginIndex: uint8(origin), CallbackIndex: uint8(callback), Nonce: spec.Binding.Intent.Nonce, Remember: remember, IssuedAt: spec.Binding.IssuedAt.UTC(), ExpiresAt: spec.Binding.ExpiresAt.UTC(), Cookie: spec.Cookie}
	reconstructed, err := s.signupRecoveryProofBinding(k, c, proof, signupQuery(b))
	if err != nil || reconstructed != spec.Binding {
		return nil, password.ErrPasswordWork
	}
	plain, err := json.Marshal(proof)
	defer clear(plain)
	if err != nil || len(plain) > maximumSignupInputRecoveryProof/2 {
		return nil, password.ErrPasswordWork
	}
	sealed, err := s.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: c.ActiveEnvelopeKeyID, Context: aad})
	if identity.CallerCause(ctx) != nil {
		return nil, identity.CallerCause(ctx)
	}
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) > maximumSignupInputRecoveryProof {
		return nil, password.ErrPasswordWork
	}
	return wire, nil
}

// verifySignupInputRecoveryProof checks only historical original-cookie
// possession. It neither reads a live flow nor checks its current expiry: the
// original timeline is part of PreAuthDigest, not renewed authority. Current
// kernel disclosure/reconciliation authorization remains independently required.
func (s *SignupService) verifySignupInputRecoveryProof(ctx context.Context, k kernel.RequestKeyPreparationBinding, opaqueProof []byte, request password.SignupRecoveryRequest) error {
	if ctx == nil || s == nil || s.repository == nil || s.crypto == nil || s.config == nil {
		return password.ErrPasswordWork
	}
	if identity.CallerCause(ctx) != nil {
		return identity.CallerCause(ctx)
	}
	denied := identity.ForbiddenError{}
	if request.Validate() != nil || len(opaqueProof) == 0 || len(opaqueProof) > maximumSignupInputRecoveryProof {
		return denied
	}
	aad, err := s.repository.signupInputRecoveryProofAAD(k, s.profile)
	if err != nil {
		return denied
	}
	sealed, err := envelope.ParseEnvelope(opaqueProof)
	if err != nil {
		return denied
	}
	plain, err := s.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if identity.CallerCause(ctx) != nil {
		return identity.CallerCause(ctx)
	}
	if err != nil || len(plain) == 0 || len(plain) > maximumSignupInputRecoveryProof/2 {
		return denied
	}
	var proof signupInputRecoveryProof
	d := json.NewDecoder(bytes.NewReader(plain))
	d.DisallowUnknownFields()
	if d.Decode(&proof) != nil || d.Decode(new(any)) != io.EOF {
		return denied
	}
	canonical, err := json.Marshal(proof)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, plain) {
		return denied
	}
	c := s.config()
	q, _, _ := request.Recovery.Bindings()
	binding, err := s.signupRecoveryProofBinding(k, c, proof, q)
	if err != nil || request.Origin != binding.Intent.Origin {
		return denied
	}
	token, err := session.ParseToken(request.Cookie.Token())
	if err != nil {
		return denied
	}
	possessed := false
	for _, key := range c.FlowKeys {
		digest, err := token.PreAuthDigest(key, binding)
		if err == nil && digest.KeyVersion == proof.Cookie.KeyVersion && hmac.Equal(digest.Sum[:], proof.Cookie.Sum[:]) {
			possessed = true
		}
	}
	if identity.CallerCause(ctx) != nil {
		return identity.CallerCause(ctx)
	}
	if !possessed {
		return denied
	}
	return nil
}

func (s *SignupService) signupRecoveryProofBinding(k kernel.RequestKeyPreparationBinding, c SignupConfig, proof signupInputRecoveryProof, q identity.RecoveryQuery) (session.PreAuthBinding, error) {
	bad := func() (session.PreAuthBinding, error) { return session.PreAuthBinding{}, password.ErrPasswordWork }
	if proof.Schema != 1 || proof.Cookie.KeyVersion == 0 || proof.Cookie.Sum == ([32]byte{}) || proof.Nonce == ([32]byte{}) {
		return bad()
	}
	if !signinURLs(c.Origins, true) || !signinURLs(c.CallbackURLs, false) || int(proof.OriginIndex) >= len(c.Origins) || int(proof.CallbackIndex) >= len(c.CallbackURLs) {
		return bad()
	}
	if len(c.FlowKeys) == 0 || len(c.FlowKeys) > 16 || k.Namespace != c.RequestKeys.Namespace || k.PolicyVersion != c.RequestKeys.Policy.PolicyVersion || k.Feature.Operation != s.operation() {
		return bad()
	}
	expected := identity.RecoveryQuery{CommandID: k.Admission.CommandID, TenantID: k.Scope.TenantID, AnonymousFlowID: q.AnonymousFlowID, ActorID: k.Scope.ActorID, ActorKind: k.Scope.ActorKind, OperationID: k.Feature.Operation.OperationID}
	flowID := identity.PreAuthTransactionID(q.AnonymousFlowID)
	if q != expected {
		return bad()
	}
	if _, err := password.NewSignupRecovery(q, flowID); err != nil {
		return bad()
	}
	remember, err := session.NewRememberPolicy(proof.Remember)
	if err != nil || proof.IssuedAt.Location() != time.UTC || proof.ExpiresAt.Location() != time.UTC {
		return bad()
	}
	return session.PreAuthBinding{ID: flowID, Intent: session.PreAuthIntent{TenantID: k.Scope.TenantID, Action: k.Feature.Operation.OperationID, Origin: c.Origins[proof.OriginIndex], CallbackURL: c.CallbackURLs[proof.CallbackIndex], Nonce: proof.Nonce, Remember: remember, PolicyID: c.PolicyID, PolicyVersion: k.PolicyVersion}, IssuedAt: proof.IssuedAt, ExpiresAt: proof.ExpiresAt}, nil
}
