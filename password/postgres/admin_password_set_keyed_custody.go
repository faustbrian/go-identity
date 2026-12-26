package passwordpostgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

const maximumAdminPasswordCorrelation = 8192

type keyedAdminPasswordSetInput struct {
	Schema                                           uint8
	Binding                                          identity.CommandBinding
	UserVersion, CredentialVersion, AuthorityVersion uint64
	SessionID                                        string
	SessionVersion                                   uint64
	// ValidUntil (schema 2) is the administrator's original validity
	// ceiling at preparation: its primary proof's 15-minute freshness,
	// narrowed by its session and factor bounds where present. It is the
	// preparation deadline RestoreRequestKeyExpiry restores; schema-1
	// inputs carry none.
	ValidUntil time.Time `json:",omitempty"`
}

type keyedAdminPasswordSetPhase struct {
	*adminPasswordSetPhase
	owner   *KeyedAdminPasswordSetService
	request func() password.KeyedAdminPasswordSetRequest
	// rejected is a target-state refusal recorded during preparation. The
	// kernel redacts it to UnavailableError, and Set restores it, because a
	// target without a usable password credential cannot succeed on retry.
	rejected error
}

var _ kernel.AdminPasswordSetContributor = (*keyedAdminPasswordSetPhase)(nil)
var _ kernel.RequestKeyRecoveryContributor = (*keyedAdminPasswordSetPhase)(nil)

func adminPasswordSetRegistration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: (&adminPasswordSetPhase{}).Descriptor(), Operation: identity.AdminPasswordSetOperation()}
}

func (p *keyedAdminPasswordSetPhase) inputAAD(k kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	if p == nil || p.owner == nil || k.Namespace != p.owner.config().keys.RequestKeys.Namespace || k.Feature != adminPasswordSetRegistration() || k.Scope.Method != "POST" || k.Scope.RouteID != identity.AdminPasswordSetOperation().OperationID || k.Scope.ActorKind != authorization.SubjectUser || k.PolicyVersion != p.owner.config().keys.RequestKeys.Policy.PolicyVersion || k.IntentDigest == ([32]byte{}) || k.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, password.ErrPasswordWork
	}
	if _, err := identity.ParseCommandID(string(k.Admission.CommandID)); err != nil {
		return envelope.Context{}, password.ErrPasswordWork
	}
	frame, err := json.Marshal(struct {
		Namespace       string
		Scope           kernel.RequestKeyScope
		Admission       kernel.RequestKeyAdmission
		Feature         kernel.FeatureRegistration
		PolicyVersion   uint64
		Intent, Profile [32]byte
	}{k.Namespace, k.Scope, k.Admission, k.Feature, k.PolicyVersion, k.IntentDigest, p.owner.profile})
	if err != nil {
		return envelope.Context{}, password.ErrPasswordWork
	}
	defer clear(frame)
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "identity-admin-password-correlation-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

// Request-key preparation freezes exact original target predecessors and the
// actual actor session. It performs no password comparison, hashing, HIBP,
// counter charge, credential mutation or session effect. Correlation is not
// execution authority; native Set still fences every owner in its original Work.
func (p *keyedAdminPasswordSetPhase) PrepareRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, _ identity.RequestIntent) ([]byte, error) {
	if ctx == nil || p == nil || p.owner == nil || p.request == nil {
		return nil, password.ErrPasswordWork
	}
	aad, err := p.inputAAD(k)
	if err != nil {
		return nil, err
	}
	r := p.request()
	actor, until, err := p.owner.currentActorUntil(ctx, r)
	if err != nil {
		return nil, err
	}
	if until.IsZero() {
		return nil, password.ErrPasswordWork
	}
	if k.Scope.TenantID != r.TenantID || k.Scope.ActorID != identity.ActorID(actor.UserID) {
		return nil, identity.ForbiddenError{}
	}
	n := p.owner.native
	material, err := n.repository.ReadPasswordCredential(ctx, password.CredentialKey{TenantID: r.TenantID, SubjectID: identity.UserID(r.TargetSubjectID)})
	if errors.Is(err, password.ErrCredentialAbsent) {
		p.rejected = identity.ForbiddenError{}
		return nil, p.rejected
	}
	if err != nil {
		return nil, err
	}
	a := material.Authority()
	if a.User.Version == ^uint64(0) || a.Credential.Version == ^uint64(0) || a.AuthorityVersion == ^uint64(0) {
		return nil, identity.ForbiddenError{}
	}
	if identity.CheckCredentialAuthority(a, a.Credential, a.AuthorityVersion, n.c.Verifier.Now()) != nil {
		p.rejected = identity.ForbiddenError{}
		return nil, p.rejected
	}
	op := identity.AdminPasswordSetOperation()
	b := identity.CommandBinding{CommandID: k.Admission.CommandID, TenantID: r.TenantID, UserID: identity.UserID(r.TargetSubjectID), ActorID: identity.ActorID(actor.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: n.c.PolicyID, PolicyVersion: n.c.Coordinator.AdmissionPolicy.PolicyVersion, RecordID: string(a.Credential.ID), CorrelationID: string(k.Admission.CommandID)}
	input := keyedAdminPasswordSetInput{Schema: 2, ValidUntil: until.UTC(), Binding: b, UserVersion: a.User.Version, CredentialVersion: a.Credential.Version, AuthorityVersion: a.AuthorityVersion, SessionID: actor.SessionID, SessionVersion: actor.Version}
	plain, err := json.Marshal(input)
	if err != nil || len(plain) > maximumAdminPasswordCorrelation {
		return nil, password.ErrPasswordWork
	}
	defer clear(plain)
	sealed, err := p.owner.crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: p.owner.config().keys.ActiveEnvelopeKeyID, Context: aad})
	if err != nil {
		return nil, readerFailure(ctx)
	}
	wire, err := sealed.MarshalBinary()
	if err != nil || len(wire) > maximumAdminPasswordCorrelation || identity.CallerCause(ctx) != nil {
		return nil, readerFailure(ctx)
	}
	return wire, nil
}

func (p *keyedAdminPasswordSetPhase) openInput(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) (keyedAdminPasswordSetInput, error) {
	bad := func() (keyedAdminPasswordSetInput, error) {
		return keyedAdminPasswordSetInput{}, password.ErrPasswordWork
	}
	if ctx == nil || p == nil || p.owner == nil || len(wire) == 0 || len(wire) > maximumAdminPasswordCorrelation {
		return bad()
	}
	aad, err := p.inputAAD(k)
	if err != nil {
		return bad()
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return bad()
	}
	plain, err := p.owner.crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if identity.CallerCause(ctx) != nil {
		return keyedAdminPasswordSetInput{}, identity.CallerCause(ctx)
	}
	if err != nil || len(plain) > maximumAdminPasswordCorrelation {
		return bad()
	}
	var input keyedAdminPasswordSetInput
	if decodeKeyedPasswordJSON(plain, &input) != nil || input.Schema != 1 && input.Schema != 2 || (input.Schema == 2) == input.ValidUntil.IsZero() {
		return bad()
	}
	b := input.Binding
	if b.ValidateFor(identity.AdminPasswordSetOperation()) != nil || b.CommandID != k.Admission.CommandID || b.TenantID != k.Scope.TenantID || b.ActorID != k.Scope.ActorID || b.ActorKind != k.Scope.ActorKind || b.UserID == identity.UserID(b.ActorID) || b.PolicyID != p.owner.native.c.PolicyID || b.PolicyVersion != p.owner.native.c.Coordinator.AdmissionPolicy.PolicyVersion || b.CorrelationID != string(b.CommandID) || !reauthenticationText(input.SessionID, 128) || input.SessionVersion == 0 {
		return bad()
	}
	for _, v := range []uint64{input.UserVersion, input.CredentialVersion, input.AuthorityVersion} {
		if v == 0 || v == ^uint64(0) {
			return bad()
		}
	}
	return input, nil
}

// RestoreRequestKey authenticates only retained original correlation. It accepts
// no current password/cookie/proof, creates no attempt and refreshes no authority.
func (p *keyedAdminPasswordSetPhase) RestoreRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, error) {
	input, err := p.openInput(ctx, k, wire)
	return input.Binding, err
}

// RestoreRequestKeyExpiry restores the exact original binding and the sealed
// preparation deadline. A schema-1 input sealed before the deadline existed
// has none and cannot expire.
func (p *keyedAdminPasswordSetPhase) RestoreRequestKeyExpiry(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) (identity.CommandBinding, time.Time, error) {
	input, err := p.openInput(ctx, k, wire)
	if err != nil {
		return identity.CommandBinding{}, time.Time{}, err
	}
	if input.Schema != 2 {
		return identity.CommandBinding{}, time.Time{}, identity.ForbiddenError{}
	}
	return input.Binding, input.ValidUntil, nil
}
