package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// EmailPasswordResetIssuerConfig selects existing OTP digest/send-family and
// encrypted delivery owners for exactly the selected email-code reset request.
// Store must contain the original pre-auth cookie keys. The native reset owner
// separately fences the actual verified recipient, password and known-empty MFA
// authority and stages the genuine hidden capability in the same original Work.
// Construction copies configuration without IO, entropy, signing or code work.
type EmailPasswordResetIssuerConfig struct {
	Store           ContributorConfig
	Delivery        *deliverypg.Contributor
	Policy          otp.AttemptPolicy
	TemplateID      string
	TemplateVersion uint32
	ProviderVersion uint64
	LocaleChain     []string
	Templates       []delivery.Template
}

// EmailPasswordResetIssuer supplies code issuance only. It owns no pool,
// transaction, journal, sender, runtime or background lifetime. Native original
// preparation owns current admission; code persistence and delivery enlist in
// its same Work. Copies borrow immutable private configuration; zero denies.
type EmailPasswordResetIssuer struct {
	read func() *emailPasswordResetIssuer
}
type emailPasswordResetIssuer struct {
	store         *Contributor
	configuration [32]byte
}

func (s *EmailPasswordResetIssuer) state() *emailPasswordResetIssuer {
	if s == nil || s.read == nil {
		return nil
	}
	return s.read()
}

// NewEmailPasswordResetIssuer freezes only consuming password-reset/email code
// policy. Install the existing OTP/send-family/issuance/delivery histories and
// DecoyChallengeMigrationSource, and Initialize before use. This creates no
// recovery or password authority.
func NewEmailPasswordResetIssuer(c EmailPasswordResetIssuerConfig) (*EmailPasswordResetIssuer, error) {
	profile, checks, err := c.Policy.Bindings()
	if err != nil || profile.Purpose != otp.PurposePasswordReset || checks.Enabled || c.Delivery == nil {
		return nil, ErrInvalidConfiguration
	}
	store, err := NewContributor(c.Store)
	if err != nil || store.preauth == nil {
		return nil, ErrInvalidConfiguration
	}
	store, err = newPreparedSendContributor(store, c.Delivery, preparedSendConfig{preparation: otp.SendPreparationConfig{Policy: c.Policy, TemplateID: c.TemplateID, TemplateVersion: c.TemplateVersion, LocaleChain: c.LocaleChain}, provider: c.ProviderVersion, templates: c.Templates, contributors: []kernel.ContributorDescriptor{{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}, c.Delivery.Descriptor()}})
	if err != nil {
		return nil, err
	}
	frame := append([]byte("identity-otp-email-password-reset-issuer-v1\x00"), store.send.configuration[:]...)
	frame = append(frame, store.codec.configuration[:]...)
	lockout := store.lockout.binding()
	frame = append(frame, lockout[:]...)
	for _, value := range []string{store.schema, store.global, store.namespace, store.preauth.config.Schema} {
		frame = appendAuthorityText(frame, value)
	}
	frame = binary.BigEndian.AppendUint64(frame, uint64(store.preauth.config.MaximumDuration))
	versions := make([]uint32, 0, len(c.Store.PreAuthCookieKeys))
	for version := range c.Store.PreAuthCookieKeys {
		versions = append(versions, version)
	}
	slices.Sort(versions)
	for _, version := range versions {
		frame = binary.BigEndian.AppendUint32(frame, version)
		frame = binary.BigEndian.AppendUint32(frame, uint32(len(c.Store.PreAuthCookieKeys[version])))
		frame = append(frame, c.Store.PreAuthCookieKeys[version]...)
	}
	p := &emailPasswordResetIssuer{store: store, configuration: sha256.Sum256(frame)}
	clear(frame)
	return &EmailPasswordResetIssuer{read: func() *emailPasswordResetIssuer { return p }}, nil
}

// Initialize binds the existing retained digest/lockout namespace with bounded
// startup IO and requires decoy storage (RequireDecoyStorage). It installs no
// schema, challenge, delivery or business record.
func (s *EmailPasswordResetIssuer) Initialize(ctx context.Context, pool *database.Pool) error {
	p := s.state()
	if p == nil {
		return ErrInvalidConfiguration
	}
	if err := initializeIssuanceKeys(ctx, pool, p.store, p.store.codec.maximumDuration, p.store.codec.codeVersions); err != nil {
		return err
	}
	// A suppressed reset writes a decoy challenge; without decoy storage it
	// would fail where a real reset succeeds, so startup fails closed instead.
	return RequireDecoyStorage(ctx, pool, p.store.schema)
}

// Configuration returns a private original-configuration commitment, not keys
// or current admission. Retain the same configuration for dependent recovery.
func (s *EmailPasswordResetIssuer) Configuration() ([32]byte, error) {
	if p := s.state(); p != nil {
		return p.configuration, nil
	}
	return [32]byte{}, ErrInvalidConfiguration
}

// EmailPasswordResetSendInput retains code-free original native issuance input.
// CaptureInput is its only producer. It grants no proof or current authority.
type EmailPasswordResetSendInput struct {
	read func() emailPasswordResetSendInput
}
type emailPasswordResetSendInput struct {
	binding identity.CommandBinding
	record  sendRequestRecord
}

func (i EmailPasswordResetSendInput) state() emailPasswordResetSendInput {
	if i.read == nil {
		return emailPasswordResetSendInput{}
	}
	return i.read()
}

// CaptureInput retains the actual original sessionless browser and independently
// selected verified mailbox/password target. at is the original database instant;
// until is capped by the original flow and configured OTP TTL, never renewed.
// The native owner must authenticate the real cookie and current password/factor
// owners before acknowledged generation and again at commit. No code, random
// digest, signature, SQL or delivery is generated here.
func (s *EmailPasswordResetIssuer) CaptureInput(ctx context.Context, binding identity.CommandBinding, original session.PreAuthTransaction, recipient kernel.RecipientRecord, directory kernel.DirectoryAuthorityAdmission, credential identity.CredentialID, at, until time.Time) (EmailPasswordResetSendInput, error) {
	p := s.state()
	if ctx == nil || p == nil || p.store == nil || p.store.send == nil || !nativeTime(at) || !nativeTime(until) || !until.After(at) || !initiationText(string(credential), 128) {
		return EmailPasswordResetSendInput{}, ErrInvalidCommand
	}
	if err := ctx.Err(); err != nil {
		return EmailPasswordResetSendInput{}, err
	}
	f, err := original.Bindings()
	if err != nil || original.Check(at, f.Binding, f.Cookie) != nil {
		return EmailPasswordResetSendInput{}, ErrInvalidCommand
	}
	profile, _, _ := p.store.send.policy.Bindings()
	for _, ceiling := range []time.Time{at.Add(profile.TTL), f.Binding.ExpiresAt} {
		if ceiling.Before(until) {
			until = ceiling.UTC().Truncate(time.Microsecond)
		}
	}
	flow, err := otp.NewBoundPreAuthAuthorization(original)
	if err != nil {
		return EmailPasswordResetSendInput{}, ErrInvalidCommand
	}
	destination, err := otp.NewDestinationInput(recipient.Query.CanonicalValue)
	if err != nil {
		return EmailPasswordResetSendInput{}, ErrInvalidCommand
	}
	continuation, err := otp.NewContinuation(otp.DigestScopeSpec{TenantID: string(binding.TenantID), SubjectID: string(recipient.User.ID), Purpose: otp.PurposePasswordReset, Channel: otp.ChannelEmail, Destination: destination, ChallengeID: string(binding.CommandID), TargetID: string(credential), PolicyVersion: binding.PolicyVersion, Generation: 1}, flow, session.RememberPolicy{})
	if err != nil {
		return EmailPasswordResetSendInput{}, ErrInvalidCommand
	}
	copy := recipient
	r := sendRequestRecord{continuation: continuation, policy: p.store.send.policy, authority: AttemptAuthority{Directory: directory}, recipient: &copy, issuedAt: at, expiresAt: until}
	if r.validate(binding) != nil {
		return EmailPasswordResetSendInput{}, ErrInvalidCommand
	}
	i := emailPasswordResetSendInput{binding: binding, record: r}
	return EmailPasswordResetSendInput{read: func() emailPasswordResetSendInput { return i }}, nil
}

// Timeline returns original timestamps and the OTP-owned complete browser
// commitment for the native hidden capability. These are structural metadata,
// not a time lease, code comparison, signature or permission. Zero denies.
func (i EmailPasswordResetSendInput) Timeline() (time.Time, time.Time, [32]byte, error) {
	s := i.state()
	if s.record.validate(s.binding) != nil {
		return time.Time{}, time.Time{}, [32]byte{}, ErrInvalidCommand
	}
	b, _ := s.record.continuation.Bindings()
	return s.record.issuedAt, s.record.expiresAt, b.Scope.AuthorizationBinding, nil
}

func (s *EmailPasswordResetIssuer) original(ctx context.Context, root identity.Command, input EmailPasswordResetSendInput, generation uint64) (emailPasswordResetSendInput, envelope.Context, error) {
	p, i := s.state(), input.state()
	spec, ok := root.Feature()
	if ctx == nil || p == nil || generation == 0 || !ok || spec.Operation != identity.OTPPasswordResetRequestOperation() || spec.Binding != i.binding || i.record.validate(spec.Binding) != nil {
		return emailPasswordResetSendInput{}, envelope.Context{}, ErrInvalidCommand
	}
	if _, err := p.store.authenticateSendFlow(ctx, root, i.record.continuation, i.record.authority); err != nil {
		return emailPasswordResetSendInput{}, envelope.Context{}, err
	}
	wire, err := encodeSendRequestRecord(i.record, i.binding)
	if err != nil {
		return emailPasswordResetSendInput{}, envelope.Context{}, err
	}
	defer clear(wire)
	frame, err := json.Marshal(struct {
		Spec          identity.FeatureCommandSpec
		Input         []byte
		Configuration [32]byte
		Generation    uint64
	}{spec, wire, p.configuration, generation})
	defer clear(frame)
	if err != nil {
		return emailPasswordResetSendInput{}, envelope.Context{}, ErrInvalidCommand
	}
	digest := sha256.Sum256(frame)
	aad, err := envelope.NewContext(map[string]string{"profile": "identity-otp-email-reset-request-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:]), "generation": strconv.FormatUint(generation, 10)})
	return i, aad, err
}

// Prepare generates code/digest and encrypted delivery only after the parent
// coordinator acknowledges original generation. Retain the result in that
// existing output checkpoint; retries must Restore, never call Prepare again.
func (s *EmailPasswordResetIssuer) Prepare(ctx context.Context, root identity.Command, input EmailPasswordResetSendInput, generation uint64) ([]byte, error) {
	i, aad, err := s.original(ctx, root, input, generation)
	if err != nil {
		return nil, err
	}
	state := s.state()
	if state == nil {
		return nil, ErrInvalidCommand
	}
	return state.store.generatePreparedSend(ctx, root, i.record, generation, aad)
}

// PreparedEmailPasswordResetSend is authenticated original native code/delivery
// custody. Restore is its only producer; it contains no usable reset proof or
// plaintext code, and owns no transaction or background resource.
type PreparedEmailPasswordResetSend struct {
	read func() *preparedEmailPasswordResetSend
}
type preparedEmailPasswordResetSend struct {
	phase     *issuanceContributor
	generated identity.Command
	root      identity.Command
	input     emailPasswordResetSendInput
	custody   issuanceCustody
}

func (p PreparedEmailPasswordResetSend) state() *preparedEmailPasswordResetSend {
	if p.read == nil {
		return nil
	}
	return p.read()
}

// Restore authenticates original checkpoint and actual submitted browser cookie,
// preserving every challenge/recipient/policy/deadline. It never regenerates,
// renders, signs, compares a code or redelivers any message or credential.
func (s *EmailPasswordResetIssuer) Restore(ctx context.Context, root identity.Command, input EmailPasswordResetSendInput, generation uint64, wire []byte) (PreparedEmailPasswordResetSend, error) {
	i, aad, err := s.original(ctx, root, input, generation)
	if err != nil {
		return PreparedEmailPasswordResetSend{}, err
	}
	bearer, ok := root.PreAuthCookie()
	if !ok {
		return PreparedEmailPasswordResetSend{}, ErrInvalidCommand
	}
	p := s.state()
	if p == nil {
		return PreparedEmailPasswordResetSend{}, ErrInvalidCommand
	}
	phase, generated, err := restoreSendOutputContext(ctx, p.store, p.store.send.delivery, i.binding, generation, bearer, wire, aad)
	if err != nil {
		return PreparedEmailPasswordResetSend{}, err
	}
	custody, _, err := p.store.authenticateIssuance(ctx, generated)
	if err != nil {
		return PreparedEmailPasswordResetSend{}, err
	}
	actual, err := custody.challenge.Bindings()
	if err != nil {
		return PreparedEmailPasswordResetSend{}, err
	}
	expected, err := encodeSendRequestRecord(i.record, i.binding)
	defer clear(expected)
	if err != nil {
		return PreparedEmailPasswordResetSend{}, err
	}
	got, err := encodeSendRequestRecord(sendRequestRecord{continuation: actual.Continuation, policy: actual.Policy, authority: custody.authority, recipient: custody.recipient, issuedAt: actual.IssuedAt, expiresAt: actual.ExpiresAt}, i.binding)
	defer clear(got)
	if err != nil || !bytes.Equal(expected, got) {
		return PreparedEmailPasswordResetSend{}, ErrInvalidCommand
	}
	prepared := &preparedEmailPasswordResetSend{phase: phase, generated: generated, root: root, input: i, custody: custody}
	return PreparedEmailPasswordResetSend{read: func() *preparedEmailPasswordResetSend { return prepared }}, nil
}

// Plan projects original encrypted delivery for the parent's sole Work.
func (p PreparedEmailPasswordResetSend) Plan() (kernel.DeliveryPlan, error) {
	if s := p.state(); s != nil {
		return s.phase.prepared.Plan()
	}
	return kernel.DeliveryPlan{}, ErrInvalidCommand
}

// Persist applies existing OTP/send-family exclusions and encrypted delivery in
// the registered native reset request Work. The native owner remains responsible
// for current recipient/password/factor, browser, hidden capability and audit
// conjunction. No private transaction, code comparison or provider call runs.
func (p PreparedEmailPasswordResetSend) Persist(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, root identity.Command) error {
	s := p.state()
	if ctx == nil || s == nil || owner == nil || owner.Descriptor() != passwordResetOwner {
		return ErrInvalidCommand
	}
	if err := w.RequireFeatureCommand(ctx, owner, root); err != nil {
		return err
	}
	_, err := s.phase.applyIssuance(ctx, w, s.generated, owner)
	return denySendLimited(ctx, w, owner, root, err)
}

// passwordResetOwner is the native password owner that runs reset requests.
var passwordResetOwner = kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}

// ChargeSuppressed charges the send family of a reset request that found no
// recipient, in the owner's Work, exactly as a real reset send is charged:
// the family is keyed on the address alone, so an absent and a registered
// address are throttled identically. A refusal by the resend interval or the
// hourly limit is journaled as FeatureFailureOTPSendLimited through owner
// and root; nothing is issued or delivered. original is the reset's own
// bound browser and canonical its canonical address. recheck runs after
// every lock wait, as for an issuance.
func (s *EmailPasswordResetIssuer) ChargeSuppressed(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, root identity.Command, original session.PreAuthTransaction, canonical string, recheck func() error) error {
	p := s.state()
	if ctx == nil || p == nil || p.store == nil || p.store.send == nil || owner == nil || owner.Descriptor() != passwordResetOwner || recheck == nil {
		return ErrInvalidCommand
	}
	if err := w.RequireFeatureCommand(ctx, owner, root); err != nil {
		return err
	}
	spec, ok := root.Feature()
	f, err := original.Bindings()
	if !ok || err != nil || spec.Operation != identity.OTPPasswordResetRequestOperation() || spec.Binding.AnonymousFlowID != string(f.Binding.ID) {
		return ErrInvalidCommand
	}
	flow, err := otp.NewBoundPreAuthAuthorization(original)
	if err != nil {
		return ErrInvalidCommand
	}
	destination, err := otp.NewDestinationInput(canonical)
	if err != nil {
		return ErrInvalidCommand
	}
	b := spec.Binding
	continuation, err := otp.NewContinuation(otp.DigestScopeSpec{TenantID: string(b.TenantID), SubjectID: suppressedPasswordResetSubject, Purpose: otp.PurposePasswordReset, Channel: otp.ChannelEmail, Destination: destination, ChallengeID: string(b.CommandID), TargetID: suppressedPasswordResetSubject, PolicyVersion: b.PolicyVersion, Generation: 1}, flow, session.RememberPolicy{})
	if err != nil {
		return ErrInvalidCommand
	}
	// The decoy is the challenge a real reset send writes: the reset
	// command's own binding, capped by the flow like a real challenge.
	return denySendLimited(ctx, w, owner, root, p.store.issueDecoyChallenge(ctx, w, continuation, p.store.send.policy, f.Binding.ExpiresAt, b, recheck))
}

// RecoverSuppressedChallenge votes on a suppressed reset request b from the
// decoy challenge ChargeSuppressed writes under b's command: a retained
// challenge blocks a negative vote, as it does for a real issuance.
func (s *EmailPasswordResetIssuer) RecoverSuppressedChallenge(ctx context.Context, w kernel.RecoveryWork, b identity.CommandBinding) (kernel.RecoveryStatus, error) {
	p := s.state()
	if ctx == nil || p == nil || p.store == nil {
		return kernel.RecoveryUnknown, ErrInvalidCommand
	}
	return p.store.recoverRetainedChallenge(ctx, w, b)
}

// suppressedPasswordResetSubject stands in for the user and credential a
// suppressed reset has none of. An email reset family is keyed on the
// address alone (sendFamilySubject), so it charges the registered
// address's family exactly; only its lockout rows carry this subject.
const suppressedPasswordResetSubject = "identity.otp.password-reset.suppressed"

// SendRetryAfter reads, without locking, how long the reset send family of
// canonical must still wait at database time; at least one second, and one
// second when the family no longer exists. The reset owner calls it on a
// journaled send-limited refusal and on every same-key replay of it.
func (s *EmailPasswordResetIssuer) SendRetryAfter(ctx context.Context, db SendFamilyReader, tenant identity.TenantID, canonical string) (time.Duration, error) {
	p := s.state()
	if ctx == nil || p == nil || p.store == nil || p.store.send == nil || db == nil {
		return 0, ErrInvalidCommand
	}
	destination, err := otp.NewDestinationInput(canonical)
	if err != nil {
		return 0, ErrInvalidCommand
	}
	profile, _, err := p.store.send.policy.Bindings()
	if err != nil {
		return 0, ErrInvalidCommand
	}
	digest, err := p.store.lockout.sendFamilyDigest(string(tenant), otp.PurposePasswordReset, "", otp.ChannelEmail, destination.Value())
	if err != nil {
		return 0, err
	}
	return p.store.familyRetryAfter(ctx, db, string(tenant), digest, profile)
}

func (EmailPasswordResetIssuerConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.EmailPasswordResetIssuerConfig(redacted)"))
}
func (EmailPasswordResetIssuerConfig) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (EmailPasswordResetIssuerConfig) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (*EmailPasswordResetIssuer) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.EmailPasswordResetIssuer(redacted)"))
}
func (*EmailPasswordResetIssuer) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (*EmailPasswordResetIssuer) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (EmailPasswordResetSendInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.EmailPasswordResetSendInput(redacted)"))
}
func (EmailPasswordResetSendInput) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (EmailPasswordResetSendInput) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (PreparedEmailPasswordResetSend) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.PreparedEmailPasswordResetSend(redacted)"))
}
func (PreparedEmailPasswordResetSend) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (PreparedEmailPasswordResetSend) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
