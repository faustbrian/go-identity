package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/oauth/onetap"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

type oneTapStartPhase struct {
	service       *OneTapStartService
	registry      *kernel.ContributorRegistry
	request       onetap.BrowserStartRequestSpec
	input         *oneTapStartInput
	sessionIssuer *session.PreAuthIssuer
	generated     session.PreparedPreAuthIssuance
	generation    uint64
	applied       bool
	delivery      *identity.CommandResult
	// link is the authenticated original session of a signed-in link start;
	// nil selects the anonymous sign-in start.
	link *oneTapLinkStart
}

type oneTapStartInput struct {
	Binding                      rpStoredBinding
	Profile, Intent              [32]byte
	ObservedAt, ValidUntil       time.Time
	GlobalVersion, TenantVersion uint64
	// Session freezes the signed-in link start's original session. It is
	// omitted for the anonymous start, whose input bytes stay unchanged.
	Session []identity.FeatureField `json:",omitempty"`
	// FactorVersion is the link user's original known-empty MFA generation.
	FactorVersion uint64 `json:",omitempty"`
}

func (*oneTapStartPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.onetap-initiation", Version: 1}
}

func (p *oneTapStartPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.operation()}
}

// operation is the start this service selects: a link-enabled service starts
// only signed-in link flows, every other service only anonymous sign-in flows.
func (p *oneTapStartPhase) operation() identity.FeatureOperation {
	if p.service != nil && p.service.link != nil {
		return kernel.OneTapLinkStartOperation()
	}
	return kernel.OneTapStartOperation()
}

func (p *oneTapStartPhase) registration() kernel.FeatureRegistration {
	return kernel.FeatureRegistration{Contributor: p.Descriptor(), Operation: p.operation()}
}

func (p *oneTapStartPhase) intent() (identity.RequestIntent, error) {
	s := p.service
	options, err := p.request.Options.Projection()
	if err != nil {
		return identity.RequestIntent{}, err
	}
	remember, err := p.request.Remember.Bindings()
	if err != nil {
		return identity.RequestIntent{}, err
	}
	frame, err := json.Marshal(struct {
		Origin, Network, Device string
		Remember                session.RememberPolicySpec
		Options                 onetap.BrowserStartProjection
	}{p.request.Origin, p.request.Network, p.request.Device, remember, options})
	if err != nil {
		return identity.RequestIntent{}, identity.UnavailableError{}
	}
	defer clear(frame)
	key := s.config().IntentKey
	mac := hmac.New(sha256.New, key[:])
	if p.link != nil {
		// The same key from another session of the same user is a different
		// intent, so it conflicts instead of replaying that session's start.
		linkFrame, err := p.link.intentFrame()
		if err != nil {
			return identity.RequestIntent{}, err
		}
		defer clear(linkFrame)
		_, _ = mac.Write([]byte("identity-oauth-onetap-link-start-intent-v1\x00"))
		_, _ = mac.Write(linkFrame)
	} else {
		_, _ = mac.Write([]byte("identity-oauth-onetap-start-intent-v1\x00"))
	}
	_, _ = mac.Write(s.profile[:])
	_, _ = mac.Write(frame)
	return identity.NewRequestIntent([]identity.FeatureField{{Name: "onetap.start.input", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: mac.Sum(nil)}}})
}

func oneTapIntentDigest(intent identity.RequestIntent) ([32]byte, error) {
	fields, ok := intent.Fields()
	if !ok || len(fields) != 1 || fields[0].Name != "onetap.start.input" || len(fields[0].Value.Bytes) != sha256.Size || fields[0].Value.Kind != identity.FeatureBytes {
		return [32]byte{}, identity.ForbiddenError{}
	}
	return [32]byte(fields[0].Value.Bytes), nil
}

func (p *oneTapStartPhase) inputAAD(key kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	c := p.service.config()
	scope, err := p.requestScope()
	if err != nil || key.Feature != p.registration() || key.Scope != scope || key.Namespace != p.service.requestKey.Namespace || key.PolicyVersion != c.Issuance.PolicyVersion || key.IntentDigest == ([32]byte{}) || key.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, identity.ForbiddenError{}
	}
	domain := "identity-oauth-onetap-start-input-v1"
	if p.link != nil {
		domain = "identity-oauth-onetap-link-start-input-v1"
	}
	return oneTapEnvelopeContext(domain, struct {
		Key     rpStoredKey
		Profile [32]byte
	}{rpStoredKey(key), p.service.profile})
}

func (p *oneTapStartPhase) PrepareRequestKey(ctx context.Context, key kernel.RequestKeyPreparationBinding, intent identity.RequestIntent) ([]byte, error) {
	aad, err := p.inputAAD(key)
	if err != nil {
		return nil, err
	}
	intentDigest, err := oneTapIntentDigest(intent)
	if err != nil {
		return nil, err
	}
	c := p.service.config()
	observed := c.Issuance.Clock.Now().UTC().Truncate(time.Microsecond)
	query := kernel.DirectoryAuthorityQuery{GlobalAuthorityID: c.GlobalAuthorityID, TenantID: c.TenantID}
	authority, err := p.service.directory.GetDirectoryAuthority(ctx, query)
	if err != nil {
		return nil, err
	}
	if !authority.Enabled {
		return nil, identity.ForbiddenError{}
	}
	// This opaque handle selects the future row, not browser credentials.
	// Nonce, cookie and callback proof are generated only in the admitted phase.
	flow, err := identity.NewPreAuthTransactionID()
	if err != nil {
		return nil, err
	}
	op := p.operation()
	b := identity.CommandBinding{CommandID: key.Admission.CommandID, TenantID: c.TenantID,
		AnonymousFlowID: string(flow), RecordID: string(flow), CorrelationID: string(key.Admission.CommandID),
		ActorID: c.Issuance.ActorID, ActorKind: authorization.SubjectServiceAccount,
		OperationID: op.OperationID, PolicyID: c.Issuance.PolicyID, PolicyVersion: c.Issuance.PolicyVersion, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion}
	input := oneTapStartInput{Binding: rpStoredBinding(b), Profile: p.service.profile, Intent: intentDigest,
		ObservedAt: observed, ValidUntil: observed.Add(20 * time.Second), GlobalVersion: authority.GlobalVersion, TenantVersion: authority.TenantVersion}
	if p.link != nil {
		// Like the RP link start, a user with enrolled MFA cannot add a
		// single-factor provider login; the generation is fenced again in Work.
		factors, err := mfapg.ReadOneTapLinkFactors(ctx, p.service.pool, c.TenantID, p.link.user, min(c.MaximumDuration, 5*time.Second))
		var refused identity.ForbiddenError
		if errors.As(err, &refused) {
			// Enrolled or absent MFA authority is a definite refusal of this
			// user, not an outage; the kernel passes only this bare denial.
			return nil, identity.ProofDeniedError{}
		}
		if err != nil {
			return nil, err
		}
		if err := p.link.bindInput(&input, observed, factors.Version()); err != nil {
			return nil, err
		}
		b = identity.CommandBinding(input.Binding)
	}
	if b.ValidateFor(op) != nil {
		return nil, identity.ForbiddenError{}
	}
	return p.service.sealOneTap(ctx, aad, input, p.inputLimit())
}

func (p *oneTapStartPhase) restoreInput(ctx context.Context, key kernel.RequestKeyPreparationBinding, wire []byte) error {
	aad, err := p.inputAAD(key)
	if err != nil {
		return err
	}
	var input oneTapStartInput
	if err := p.service.openOneTap(ctx, aad, wire, p.inputLimit(), &input); err != nil {
		return err
	}
	b, c := identity.CommandBinding(input.Binding), p.service.config()
	if b.ValidateFor(p.operation()) != nil || b.CommandID != key.Admission.CommandID || b.TenantID != c.TenantID ||
		b.PolicyID != c.Issuance.PolicyID || b.PolicyVersion != c.Issuance.PolicyVersion || b.CorrelationID != string(b.CommandID) || input.Profile != p.service.profile ||
		!rpUTCTime(input.ObservedAt) || input.GlobalVersion == 0 || input.TenantVersion == 0 {
		return identity.ForbiddenError{}
	}
	if p.link != nil {
		if err := p.link.restoredInput(input); err != nil {
			return err
		}
	} else if b.RecordID != b.AnonymousFlowID || b.ActorID != c.Issuance.ActorID || b.ActorKind != authorization.SubjectServiceAccount ||
		!input.ValidUntil.Equal(input.ObservedAt.Add(20*time.Second)) || len(input.Session) != 0 || input.FactorVersion != 0 {
		return identity.ForbiddenError{}
	}
	if _, err := identity.ParsePreAuthTransactionID(b.RecordID); err != nil {
		return identity.ForbiddenError{}
	}
	intent, err := p.intent()
	if err != nil {
		return err
	}
	digest, err := oneTapIntentDigest(intent)
	if err != nil || !hmac.Equal(digest[:], input.Intent[:]) {
		return identity.ConflictError{}
	}
	p.input = &input
	return nil
}

func (p *oneTapStartPhase) command(record *session.PreAuthTransaction) (identity.Command, error) {
	if p.input == nil {
		return identity.Command{}, identity.ForbiddenError{}
	}
	frame, err := json.Marshal(p.input)
	if err != nil {
		return identity.Command{}, identity.UnavailableError{}
	}
	defer clear(frame)
	digest := sha256.Sum256(frame)
	fields := []identity.FeatureField{{Name: "onetap.start.input", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}}}
	if record != nil {
		commitment, err := p.service.preAuthCommitment(*record)
		if err != nil {
			return identity.Command{}, err
		}
		fields = append(fields, commitment)
	}
	spec := identity.FeatureCommandSpec{Binding: identity.CommandBinding(p.input.Binding), Operation: p.operation(), Fields: fields}
	if p.link != nil {
		// The kernel admits a link start only with the original session bearer.
		return identity.NewFeatureSessionCommand(spec, p.link.bearer)
	}
	return identity.NewFeatureCommand(spec)
}

func oneTapEnvelopeContext(domain string, value any) (envelope.Context, error) {
	frame, err := json.Marshal(value)
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	defer clear(frame)
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": domain, "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (s *OneTapStartService) sealOneTap(ctx context.Context, aad envelope.Context, value any, limit int) ([]byte, error) {
	plain, err := json.Marshal(value)
	defer clear(plain)
	if err != nil || len(plain) == 0 || len(plain) > limit-1024 {
		return nil, identity.UnavailableError{}
	}
	sealed, err := s.envelopes.Encrypt(ctx, envelope.EncryptRequest{Plaintext: plain, KeyReference: s.config().CurrentEnvelopeKey, Context: aad})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return sealed.MarshalBinary()
}

// openOneTap is the live browser path: every unseal failure, including a
// moved or substituted ciphertext, is a denial.
func (s *OneTapStartService) openOneTap(ctx context.Context, aad envelope.Context, wire []byte, limit int, value any) error {
	if err := s.openOneTapClassified(ctx, aad, wire, limit, value); err != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

// openOneTapClassified keeps a key-provider, cipher or context failure
// transient for operator retirement, which must hold rather than refuse it.
func (s *OneTapStartService) openOneTapClassified(ctx context.Context, aad envelope.Context, wire []byte, limit int, value any) error {
	if len(wire) == 0 || len(wire) > limit {
		return identity.ForbiddenError{}
	}
	sealed, err := envelope.ParseEnvelope(wire)
	if err != nil {
		return identity.ForbiddenError{}
	}
	plain, err := s.envelopes.Decrypt(ctx, envelope.DecryptRequest{Envelope: sealed, Context: aad})
	defer clear(plain)
	if err != nil {
		return oneTapEnvelopeFailure(err)
	}
	if len(plain) > limit || decodeRPOutput(plain, value) != nil {
		return identity.ForbiddenError{}
	}
	return nil
}

// oneTapEnvelopeFailure keeps a definite authentication failure Forbidden but
// reports a key-provider, cipher or context failure as transient, so callers
// can retry instead of treating an outage as a permanent denial. A key the
// provider no longer holds is indistinguishable from an outage and is transient.
func oneTapEnvelopeFailure(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return identity.CancelledError{}
	case errors.Is(err, context.DeadlineExceeded):
		return identity.DeadlineExceededError{}
	case errors.Is(err, envelope.ErrAuthentication), errors.Is(err, envelope.ErrInvalidEnvelope),
		errors.Is(err, envelope.ErrInvalidRequest), errors.Is(err, envelope.ErrInvalidContext):
		return identity.ForbiddenError{}
	default:
		return identity.UnavailableError{}
	}
}

// inputLimit bounds sealed start input. A link start also freezes its
// original session's fields, which exceed the anonymous start's bound.
func (p *oneTapStartPhase) inputLimit() int {
	if p.link != nil {
		return 64 << 10
	}
	return 8192
}
