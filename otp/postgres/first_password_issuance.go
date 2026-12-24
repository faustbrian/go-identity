package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"reflect"
	"slices"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

// FirstPasswordSessionConfig explicitly selects single-factor email OTP source
// sessions. Original lifetime and remember freshness are additional upper bounds
// to FreshnessLimit (positive, at most 24h). RetainedTokenKeys are copied. Source
// sessions are never changed, reserved, renewed or consumed by this issuer.
type FirstPasswordSessionConfig struct {
	Store             sessionpg.Config
	Profile           sessionpg.OTPAdmissionConfig
	RetainedTokenKeys map[uint32][]byte
	FreshnessLimit    time.Duration
}

// FirstPasswordIssuerConfig selects an email-only, consuming-only step-up sender.
// ActionPolicy must be the genuine independent action authorization service for
// identity.password.set, not the OTP send/risk decision. Its immutable revision
// must equal Send.PolicyVersion; Send.PolicyID is the installed selected action
// policy ID retained for the eventual Password consumer. Send.Session and
// Store.PreAuth must be absent.
// TargetID is an opaque future password-set target, authorized as a reserved
// attribute on the self-user resource and retained exactly, never a credential.
type FirstPasswordIssuerConfig struct {
	Send         SendConfig
	Source       FirstPasswordSessionConfig
	ActionPolicy kernel.CommandQueryPolicy
}

// FirstPasswordIssuer owns native source admission and one-use code issuance,
// not password creation or a reusable permission. Send returns only the usual
// enumeration-safe result. A future Password owner must independently authorize
// its real command and atomically consume the challenge with its mutation.
type FirstPasswordIssuer struct{ sender *SendService }

type firstPasswordProfile struct {
	source        *preAuthProfile
	profile       sessionpg.OTPAdmissionConfig
	freshness     time.Duration
	action        kernel.CommandQueryPolicy
	configuration [32]byte
}

func firstPasswordDependencyNil(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Func, reflect.Interface, reflect.Slice, reflect.Chan:
		return r.IsNil()
	}
	return false
}

func newFirstPasswordProfile(c FirstPasswordIssuerConfig) (*firstPasswordProfile, error) {
	p, checks, err := c.Send.Policy.Bindings()
	if err != nil || p.Purpose != otp.PurposeStepUp || checks.Enabled {
		return nil, ErrInvalidConfiguration
	}
	if c.Send.Session != nil || c.Send.Store.PreAuth != (sessionpg.Config{}) || len(c.Send.Store.PreAuthCookieKeys) != 0 {
		return nil, ErrInvalidConfiguration
	}
	if c.Source.Profile.Validate() != nil || c.Source.Profile.GlobalAuthorityID != c.Send.Store.GlobalAuthorityID || c.Source.Profile.PolicyNamespace != c.Send.Store.UserPolicyNamespace || c.Source.FreshnessLimit <= 0 || c.Source.FreshnessLimit > 24*time.Hour {
		return nil, ErrInvalidConfiguration
	}
	if c.ActionPolicy.PolicyVersion == 0 || c.ActionPolicy.PolicyVersion != c.Send.PolicyVersion || firstPasswordDependencyNil(c.ActionPolicy.Authorization) || firstPasswordDependencyNil(c.ActionPolicy.Clock) {
		return nil, ErrInvalidConfiguration
	}
	keys, err := newPreAuthProfile(c.Source.Store, c.Source.RetainedTokenKeys)
	if err != nil {
		return nil, err
	}
	frame := []byte("identity-otp-first-password-email-source-v1\x00")
	for _, value := range []string{c.Source.Store.Schema, c.Source.Profile.GlobalAuthorityID, c.Source.Profile.PolicyNamespace, c.Source.Profile.Audience} {
		frame = appendAuthorityText(frame, value)
	}
	for _, n := range []uint64{uint64(c.Source.Store.MaximumDuration), uint64(c.Source.FreshnessLimit), c.ActionPolicy.PolicyVersion} {
		frame = binary.BigEndian.AppendUint64(frame, n)
	}
	versions := make([]uint32, 0, len(c.Source.RetainedTokenKeys))
	for v := range c.Source.RetainedTokenKeys {
		versions = append(versions, v)
	}
	slices.Sort(versions)
	for _, v := range versions {
		frame = binary.BigEndian.AppendUint32(frame, v)
		frame = appendAuthorityText(frame, string(c.Source.RetainedTokenKeys[v]))
	}
	configuration := sha256.Sum256(frame)
	clear(frame)
	return &firstPasswordProfile{source: keys, profile: c.Source.Profile, freshness: c.Source.FreshnessLimit, action: c.ActionPolicy, configuration: configuration}, nil
}

// NewFirstPasswordIssuer performs pure bounded composition. It reuses the
// existing OTP send operation, request-key journal, risk and delivery owners;
// no Password operation/schema, new durable store or policy decision is created.
func NewFirstPasswordIssuer(pool *database.Pool, c FirstPasswordIssuerConfig, crypto *envelope.Service) (*FirstPasswordIssuer, error) {
	p, err := newFirstPasswordProfile(c)
	if err != nil {
		return nil, err
	}
	// This profile has no pre-auth transport; the closed native configuration
	// nevertheless binds its action instead of accepting a caller's old action.
	c.Send.PreAuthAction = "identity.password.set"
	s, err := newSendServiceWithFirstPassword(pool, c.Send, crypto, p, nil, nil)
	if err != nil {
		return nil, err
	}
	return &FirstPasswordIssuer{sender: s}, nil
}

func (s *FirstPasswordIssuer) Initialize(ctx context.Context) error {
	if s == nil || s.sender == nil {
		return ErrInvalidConfiguration
	}
	return s.sender.Initialize(ctx)
}

// Send requires a current self-user action decision on every invocation,
// including request-key replay. That decision is not returned or durably usable
// as approval. Locked native Work separately fences the exact original source,
// identifier, user-policy epochs, family and deadline before generation/effect.
func (s *FirstPasswordIssuer) Send(ctx context.Context, r otp.SendRequest) (otp.SendResult, error) {
	if ctx == nil || s == nil || s.sender == nil || s.sender.owner == nil || r.Validate() != nil {
		return otp.SendResult{}, ErrInvalidCommand
	}
	ctx, stop := context.WithTimeout(ctx, s.sender.timeout)
	defer stop()
	if err := s.sender.owner.store.firstPassword.authorize(ctx, r); err != nil {
		return otp.SendResult{}, err
	}
	return s.sender.send(ctx, r, nil)
}

func (p *firstPasswordProfile) authorize(ctx context.Context, r otp.SendRequest) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrUnavailable
		}
	}()
	kind, _, _, flowErr := r.Flow.Bindings()
	if ctx == nil || p == nil || flowErr != nil || kind != otp.FlowAuthorizationAuthenticatedSession || r.Purpose != otp.PurposeStepUp || r.Channel != otp.ChannelEmail || !initiationText(r.TargetID, 128) || r.UserID == "" || r.Caller.Request.Tenant != authorization.TenantID(r.TenantID) || r.Caller.Request.Subject.Kind != authorization.SubjectUser || r.Caller.Request.Subject.ID != authorization.SubjectID(r.UserID) {
		return ErrInvalidCommand
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	dc := r.Caller.Clone()
	now := p.action.Clock.Now()
	if now.IsZero() {
		return ErrUnavailable
	}
	dc.PolicyRevision = authorization.Revision(p.action.PolicyVersion)
	dc.Request.Action = "identity.password.set"
	dc.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(r.UserID), Attributes: authorization.Attributes{"identity.otp.first-password.target": authorization.StringValue(r.TargetID)}}
	dc.Request.Environment.Time = now.UTC()
	decision, err := p.action.Authorization.Decide(ctx, dc)
	if err != nil {
		return ErrUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if decision.Outcome != authorization.Allow || decision.Revision != authorization.Revision(p.action.PolicyVersion) {
		return identity.ForbiddenError{}
	}
	return nil
}

func firstPasswordAuthorization(c otp.Continuation) (session.Session, otp.OTPFirstPasswordBinding, bool) {
	b, err := c.Bindings()
	if err != nil {
		return session.Session{}, otp.OTPFirstPasswordBinding{}, false
	}
	return b.Authorization.OTPFirstPasswordSession()
}

func (p *Contributor) firstPasswordAuthority(original session.Session, b identity.CommandBinding, expected AttemptAuthority) (kernel.VerifiedIdentifierAdmission, error) {
	if p == nil || p.firstPassword == nil {
		return kernel.VerifiedIdentifierAdmission{}, ErrInvalidCommand
	}
	d, i, u, err := sessionpg.OriginalOTPSessionAdmission(p.firstPassword.profile, original, b)
	if err != nil || i.Kind != identity.IdentifierEmail || expected.Directory != d || expected.Credential != (identity.CredentialRef{}) || expected.UserAuthorization != u || expected.UserAuthorityVersion != i.User.UserAuthorityVersion || expected.IdentifierAuthorityVersion != i.User.IdentifierAuthorityVersion || expected.CredentialAuthorityVersion != i.User.CredentialAuthorityVersion {
		return kernel.VerifiedIdentifierAdmission{}, ErrInvalidCommand
	}
	return i, nil
}

func (p *Contributor) requireFirstPasswordIdentifier(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, flow nativeFlow, b identity.CommandBinding) error {
	if p == nil || p.firstPassword == nil {
		return ErrInvalidCommand
	}
	_, i, _, err := sessionpg.OriginalOTPSessionAdmission(p.firstPassword.profile, flow.session, b)
	if err != nil || i.Kind != identity.IdentifierEmail {
		return ErrInvalidCommand
	}
	return w.RequireVerifiedIdentifier(ctx, owner, i)
}

func (p *Contributor) firstPasswordTime(original session.Session, binding otp.OTPFirstPasswordBinding, now time.Time) error {
	if p == nil || p.firstPassword == nil || now.Before(binding.IssuedAt) || !now.Before(binding.ExpiresAt) {
		return ErrInvalidCommand
	}
	// The OTP session is stamped on database time, but a refresh restamps its
	// activity on the application clock, so it is judged across clocks.
	at, err := original.DeadlineInstant(now)
	if err != nil {
		return ErrInvalidCommand
	}
	lifetime, err := original.Lifetime(at)
	provenance, pe := original.OTPAuthentication().Bindings()
	if err != nil || pe != nil || !lifetime.Fresh || !at.Before(provenance.AuthenticatedAt.Add(p.firstPassword.freshness)) {
		return ErrInvalidCommand
	}
	return nil
}

func firstPasswordRecipient(original session.Session, r *kernel.RecipientRecord) bool {
	if r == nil || r.Validate() != nil || r.Suppressed {
		return false
	}
	s, err := original.Bindings()
	i, pe := original.OTPAuthentication().Bindings()
	a, ae := s.Authority.Bindings()
	if err != nil || pe != nil || ae != nil || i.IdentifierKind != identity.IdentifierEmail || r.Query.Kind != identity.IdentifierEmail || r.Query.Eligibility != kernel.RecipientVerified {
		return false
	}
	if r.Query.TenantID != s.TenantID || r.Query.UserID != s.UserID || r.User.ID != s.UserID || r.Identifier.ID != i.IdentifierID || r.Verification.IdentifierID != i.IdentifierID {
		return false
	}
	return r.Identifier.Version == i.IdentifierVersion && r.Verification.Version == i.VerificationVersion && r.Verification.State == identity.VerificationVerified && r.UserAuthorityVersion == a.User.Version && r.IdentifierAuthorityVersion == a.Identifier.Version && r.CredentialAuthorityVersion == a.Credential.Version
}

func (p *Contributor) prepareFirstPasswordInitiation(ctx context.Context, aad envelope.Context, b identity.CommandBinding, r sendInitiatingRequest) ([]byte, error) {
	if p.firstPassword == nil || p.initiation.sessions == nil || r.flowKind != otp.FlowAuthorizationAuthenticatedSession || r.purpose != otp.PurposeStepUp || r.channel != otp.ChannelEmail || r.userID == "" || b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(r.userID) || !initiationText(r.target, 128) {
		return nil, ErrInvalidCommand
	}
	stored, err := p.initiation.sessions.Get(ctx, b.TenantID, r.flowID)
	if err != nil {
		return nil, err
	}
	s, err := stored.Session.Bindings()
	if err != nil || s.UserID != b.UserID || stored.Revoked || stored.FamilyRevoked || stored.CurrentFamilyVersion != s.FamilyVersion {
		return nil, identity.ForbiddenError{}
	}
	d, identifier, u, err := sessionpg.OriginalOTPSessionAdmission(p.firstPassword.profile, stored.Session, b)
	if err != nil || identifier.Kind != identity.IdentifierEmail {
		return nil, identity.ForbiddenError{}
	}
	a := AttemptAuthority{Directory: d, UserAuthorization: u, UserAuthorityVersion: identifier.User.UserAuthorityVersion, IdentifierAuthorityVersion: identifier.User.IdentifierAuthorityVersion, CredentialAuthorityVersion: identifier.User.CredentialAuthorityVersion}
	recipient, err := p.initiation.kernel.ResolveRecipient(ctx, kernel.RecipientQuery{TenantID: b.TenantID, UserID: b.UserID, Kind: identity.IdentifierEmail, CanonicalValue: r.destination.Value(), Eligibility: kernel.RecipientVerified})
	if err != nil {
		return nil, err
	}
	if !firstPasswordRecipient(stored.Session, &recipient) {
		return nil, identity.ForbiddenError{}
	}
	var now time.Time
	if err := p.initiation.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return nil, custodyFailure(ctx)
	}
	now = now.UTC().Truncate(time.Microsecond)
	policy, _, _ := p.send.policy.Bindings()
	remember, _ := s.Remember.Bindings()
	provenance, _ := stored.Session.OTPAuthentication().Bindings()
	expires := now.Add(policy.TTL)
	for _, ceiling := range []time.Time{s.IssuedAt.Add(remember.AbsoluteTTL), s.LastActivityAt.Add(remember.IdleTTL), provenance.AuthenticatedAt.Add(remember.FreshFor), provenance.AuthenticatedAt.Add(p.firstPassword.freshness)} {
		if ceiling.Before(expires) {
			expires = ceiling
		}
	}
	expires = expires.UTC().Truncate(time.Microsecond)
	action := otp.OTPFirstPasswordBinding{ActorID: b.ActorID, ActorKind: b.ActorKind, TargetID: r.target, PolicyID: b.PolicyID, PolicyVersion: b.PolicyVersion, IssuedAt: now, ExpiresAt: expires}
	if p.firstPasswordTime(stored.Session, action, now) != nil {
		return nil, identity.ForbiddenError{}
	}
	flow, err := otp.NewOTPFirstPasswordAuthorization(stored.Session, action)
	if err != nil {
		return nil, ErrInvalidCommand
	}
	continuation, err := otp.NewContinuation(otp.DigestScopeSpec{TenantID: string(b.TenantID), SubjectID: string(b.UserID), Purpose: otp.PurposeStepUp, Channel: otp.ChannelEmail, Destination: r.destination, ChallengeID: b.RecordID, TargetID: r.target, PolicyVersion: b.PolicyVersion, Generation: 1}, flow, session.RememberPolicy{})
	if err != nil {
		return nil, ErrInvalidCommand
	}
	record := sendRequestRecord{continuation: continuation, policy: p.send.policy, authority: a, recipient: &recipient, issuedAt: now, expiresAt: expires}
	mac := hmac.New(sha256.New, p.initiation.config.identifierKey[:])
	frame := []byte("identity-otp-initiating-identifier-v1\x00")
	for _, value := range []string{string(b.TenantID), string(r.channel), r.destination.Value()} {
		frame = appendAuthorityText(frame, value)
	}
	_, _ = mac.Write(frame)
	clear(frame)
	risk := sendInitiationRisk{network: r.network, device: r.device, identifierDigest: hex.EncodeToString(mac.Sum(nil))}
	return p.sealSendInitiationRecord(ctx, aad, record, b, risk, false)
}

func (p *Contributor) authenticateFirstPasswordSend(command identity.Command, original session.Session, action otp.OTPFirstPasswordBinding, a AttemptAuthority) (nativeFlow, error) {
	spec, ok := command.Feature()
	if !ok || p == nil || p.firstPassword == nil || spec.Binding.PolicyID != action.PolicyID || spec.Binding.PolicyVersion != action.PolicyVersion || action.PolicyVersion != p.firstPassword.action.PolicyVersion {
		return nativeFlow{}, ErrInvalidCommand
	}
	if _, err := p.firstPasswordAuthority(original, spec.Binding, a); err != nil {
		return nativeFlow{}, err
	}
	bearer, present := command.SessionToken()
	if !present {
		return nativeFlow{}, ErrInvalidCommand
	}
	s, _ := original.Bindings()
	key, retained := p.firstPassword.source.keys[s.Lookup.KeyVersion]
	token, err := session.ParseToken(bearer.Token())
	if !retained || err != nil {
		return nativeFlow{}, ErrInvalidCommand
	}
	actual, err := token.Digest(key, string(s.TenantID))
	if err != nil || actual.KeyVersion != s.Lookup.KeyVersion || !hmac.Equal(actual.Sum[:], s.Lookup.Sum[:]) {
		return nativeFlow{}, ErrInvalidCommand
	}
	return nativeFlow{session: original, firstPassword: action}, nil
}

func (FirstPasswordSessionConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.FirstPasswordSessionConfig(redacted)"))
}
func (FirstPasswordSessionConfig) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (FirstPasswordSessionConfig) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (FirstPasswordIssuerConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.FirstPasswordIssuerConfig(redacted)"))
}
func (FirstPasswordIssuerConfig) MarshalJSON() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (FirstPasswordIssuerConfig) MarshalText() ([]byte, error) {
	return nil, otp.ErrSensitiveSerialization
}
func (*FirstPasswordIssuer) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("otp.postgres.FirstPasswordIssuer(redacted)"))
}
func (*FirstPasswordIssuer) MarshalJSON() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }
func (*FirstPasswordIssuer) MarshalText() ([]byte, error) { return nil, otp.ErrSensitiveSerialization }

// This private mapping is deliberately absent from the released generic codec
// methods, which retain their old closed authentication-method selection.
func (c *AttemptCodec) mapFirstPasswordIssuance(ctx context.Context, challenge otp.Challenge, spec identity.FeatureCommandSpec, bearer auth.BearerCredential, a AttemptAuthority, recipient ...kernel.RecipientRecord) (identity.Command, error) {
	return c.mapIssuanceProfile(ctx, challenge, spec, bearer, a, true, true, recipient...)
}
