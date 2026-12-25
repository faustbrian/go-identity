package passwordpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// Only exact original correlation enters the existing authenticated mapping.
// Original request secrets and generated material are never encoded here.
type keyedFirstPasswordInput struct {
	Schema        uint8
	Binding       identity.CommandBinding
	SendCommandID identity.CommandID
}

type keyedFirstPasswordPhase struct {
	*firstPasswordPhase
	service *KeyedFirstPasswordService
	request func() KeyedFirstPasswordRequest
}

var _ kernel.FirstPasswordContributor = (*keyedFirstPasswordPhase)(nil)
var _ kernel.RequestKeyRecoveryContributor = (*keyedFirstPasswordPhase)(nil)

func (p *keyedFirstPasswordPhase) inputAAD(k kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	if p == nil || p.service == nil || p.service.config == nil || k.Namespace != p.service.config().RequestKeys.Namespace || k.Feature != kernel.FirstPasswordRegistration() || k.Scope.Method != "POST" || k.Scope.RouteID != "identity.password.set" || k.Scope.ActorKind != authorization.SubjectUser || k.PolicyVersion != p.service.config().RequestKeys.Policy.PolicyVersion || k.IntentDigest == ([32]byte{}) || k.Admission.FingerprintKeyVersion == 0 {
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
	return envelope.NewContext(map[string]string{"profile": "identity-first-password-correlation-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

// This preparation authenticates only the genuine already-committed original
// step-up/source. Native Set alone screens passwords, compares/consumes OTP,
// charges counters and writes material. Missing-key contenders may prepare
// discarded ciphertext, never counted effects or generation.
func (p *keyedFirstPasswordPhase) PrepareRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, _ identity.RequestIntent) ([]byte, error) {
	if ctx == nil || p == nil || p.service == nil || p.request == nil {
		return nil, password.ErrPasswordWork
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	r := p.request()
	n := p.service.native.read()
	// Only a foreign caller or an explicit policy Deny is a definite denial;
	// the kernel passes ProofDeniedError through for this owner. Every helper
	// error, including its ForbiddenError, stays redacted as unavailable.
	if !firstPasswordSelf(r.TenantID, r.UserID, r.Caller) || k.Scope.TenantID != r.TenantID || k.Scope.ActorID != identity.ActorID(r.UserID) {
		return nil, identity.ProofDeniedError{}
	}
	confirmation, err := n.c.Issuer.ResolveConfirmation(ctx, otppg.FirstPasswordConfirmationRequest{TenantID: r.TenantID, UserID: r.UserID, Caller: r.Caller, Flow: r.Flow, SendCommandID: r.SendCommandID})
	if err != nil {
		return nil, err
	}
	if _, err := confirmation.OriginalAuthority(); err != nil {
		return nil, err
	}
	op := kernel.FirstPasswordRegistration().Operation
	binding := identity.CommandBinding{CommandID: k.Admission.CommandID, TenantID: r.TenantID, UserID: r.UserID, ActorID: identity.ActorID(r.UserID), ActorKind: authorization.SubjectUser, RecordID: string(n.c.CredentialID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: n.c.PolicyID, PolicyVersion: n.c.Coordinator.AdmissionPolicy.PolicyVersion, CorrelationID: string(k.Admission.CommandID)}
	if err := keyedFirstPasswordAuthorizationDenial(n.authorize(ctx, r.Caller, binding)); err != nil {
		return nil, err
	}
	return p.sealInput(ctx, k, keyedFirstPasswordInput{Schema: 1, Binding: binding, SendCommandID: r.SendCommandID})
}

func (p *keyedFirstPasswordPhase) sealInput(ctx context.Context, k kernel.RequestKeyPreparationBinding, input keyedFirstPasswordInput) ([]byte, error) {
	aad, err := p.inputAAD(k)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(input)
	defer clear(plain)
	if err != nil || len(plain) > maximumKeyedPasswordCustody {
		return nil, password.ErrPasswordWork
	}
	sealed, err := p.service.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.service.config().ActiveEnvelopeKeyID, Context: aad})
	if err != nil || identity.CallerCause(ctx) != nil {
		return nil, readerFailure(ctx)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) > maximumKeyedPasswordCustody {
		return nil, password.ErrPasswordWork
	}
	return wire, nil
}

func (p *keyedFirstPasswordPhase) openInput(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) (keyedFirstPasswordInput, error) {
	bad := func() (keyedFirstPasswordInput, error) { return keyedFirstPasswordInput{}, password.ErrPasswordWork }
	if ctx == nil || p == nil || p.service == nil || p.service.crypto == nil || len(wire) == 0 || len(wire) > maximumKeyedPasswordCustody {
		return bad()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return keyedFirstPasswordInput{}, err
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
	if err != nil || identity.CallerCause(ctx) != nil {
		return keyedFirstPasswordInput{}, readerFailure(ctx)
	}
	var input keyedFirstPasswordInput
	if len(plain) > maximumKeyedPasswordCustody || decodeKeyedPasswordJSON(plain, &input) != nil || input.Schema != 1 {
		return bad()
	}
	b := input.Binding
	n := p.service.native.read()
	if b.ValidateFor(k.Feature.Operation) != nil || b.CommandID != k.Admission.CommandID || b.TenantID != k.Scope.TenantID || b.ActorID != k.Scope.ActorID || b.ActorKind != k.Scope.ActorKind || b.UserID != identity.UserID(b.ActorID) || b.RecordID != string(n.c.CredentialID) || b.PolicyID != n.c.PolicyID || b.CorrelationID != string(b.CommandID) || b.CommandID == input.SendCommandID {
		return bad()
	}
	if _, err := identity.ParseCommandID(string(input.SendCommandID)); err != nil {
		return bad()
	}
	return input, nil
}

// RestoreRequestKey decodes original correlation for the existing sole kernel
// recovery owner. It accepts no request secrets and performs no native reads,
// provider calls, refresh, code work, generation or counters.
func (p *keyedFirstPasswordPhase) RestoreRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	input, err := p.openInput(ctx, k, wire)
	if err != nil {
		return identity.CommandBinding{}, err
	}
	return input.Binding, nil
}

// keyedFirstPasswordAuthorizationDenial maps authorize's bare ForbiddenError,
// returned only for a foreign caller or an explicit policy Deny, to the
// definite proof denial. Its outage, revision and cancellation errors pass
// unchanged and the kernel keeps them redacted.
func keyedFirstPasswordAuthorizationDenial(err error) error {
	//glippy:ignore error-type-assertion -- authorize returns this bare value only for a foreign caller or an explicit Deny.
	if _, denied := err.(identity.ForbiddenError); denied {
		return identity.ProofDeniedError{}
	}
	return err
}
