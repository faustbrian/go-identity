package passwordpostgres

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	policy "github.com/faustbrian/go-authorization/v3/postgres"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

// passwordSecurityKeyContinuationConfig is the password-primary continuation
// custody the security-key assertion owner authenticates against: the same
// owners the password OTP login send uses.
type passwordSecurityKeyContinuationConfig struct {
	IssuerURL       string
	Primary         *SigninService
	Issuer          capabilitypg.IssuerConfig
	Session         sessionpg.Config
	Profile         sessionpg.IdentifierAdmissionConfig
	CookieKeys      map[uint32]session.DigestKey
	Admission       *kernel.CommandQueryPolicy
	MaximumDuration time.Duration
}

// passwordSecurityKeyContinuationSource authenticates a password-MFA
// continuation for security-key assertion: the continuation proof and its
// capability origin, the browser flow cookie, the original password primary
// and the current directory and policy authority, exactly as the password OTP
// login send does. It consumes, renews and creates nothing.
type passwordSecurityKeyContinuationSource struct {
	pool         *database.Pool
	config       passwordSecurityKeyContinuationConfig
	issuer       *capabilitypg.Issuer
	directory    *kernel.Repository
	continuation *mfapg.ContinuationReader
	policy       *policy.AuthorityStore
}

func invalidPasswordSecurityKey() error {
	return identity.InvalidInputError{Field: "password_security_key_continuation"}
}

func newPasswordSecurityKeyContinuationSource(pool *database.Pool, c passwordSecurityKeyContinuationConfig) (*passwordSecurityKeyContinuationSource, error) {
	if pool == nil || pool.Raw() == nil || c.Primary == nil || c.Admission == nil || c.IssuerURL == "" || len(c.CookieKeys) == 0 || len(c.CookieKeys) > 32 ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second || c.Profile.CredentialKind != identity.CredentialPassword || c.Profile.Audience != c.Issuer.Audience {
		return nil, invalidPasswordSecurityKey()
	}
	c.CookieKeys = maps.Clone(c.CookieKeys)
	s := &passwordSecurityKeyContinuationSource{pool: pool, config: c}
	var err error
	if s.issuer, err = capabilitypg.NewIssuer(c.Issuer); err != nil {
		return nil, invalidPasswordSecurityKey()
	}
	if s.directory, err = kernel.NewRepository(pool, kernel.Config{MaximumDuration: c.MaximumDuration}); err != nil {
		return nil, err
	}
	if s.continuation, err = mfapg.NewContinuationReader(pool, c.MaximumDuration); err != nil {
		return nil, err
	}
	if s.policy, err = policy.NewAuthorityStore(pool.Raw(), c.MaximumDuration); err != nil {
		return nil, err
	}
	return s, nil
}

// passwordSecurityKeyContinuationInput is the continuation custody an options
// or verify request presents.
type passwordSecurityKeyContinuationInput struct {
	TenantID         identity.TenantID
	ContinuationID   mfa.ContinuationID
	Proof            capability.Proof
	PreAuthID        identity.PreAuthTransactionID
	Cookie           bearerauth.BearerCredential
	Caller           authorization.DecisionContext
	Origin, Callback string
}

// AuthenticateSecurityKeyAssertion authenticates every part of the original
// continuation for one options request and returns its complete custody.
func (s *passwordSecurityKeyContinuationSource) AuthenticateSecurityKeyAssertion(ctx context.Context, r mfa.SecurityKeyAssertOptionsRequest) (mfapg.SecurityKeyAssertionContinuation, error) {
	if ctx == nil || s == nil || r.Validate() != nil {
		return nil, invalidPasswordSecurityKey()
	}
	return s.authenticate(ctx, passwordSecurityKeyContinuationInput{TenantID: r.TenantID, ContinuationID: r.ContinuationID, Proof: r.Proof, PreAuthID: r.PreAuthID, Cookie: r.Cookie, Caller: r.Caller, Origin: r.Origin, Callback: r.Callback})
}

// authenticate authenticates the continuation proof and its capability
// origin, the flow cookie, the original password primary and the current
// directory and policy authority.
func (s *passwordSecurityKeyContinuationSource) authenticate(ctx context.Context, r passwordSecurityKeyContinuationInput) (*passwordSecurityKeyContinuation, error) {
	grant, primaryID, replayVersion, err := s.issuer.ReadIssuanceOrigin(ctx, s.pool, r.Proof, "identity.mfa.complete")
	if err != nil {
		return nil, err
	}
	payload := grant.Payload()
	if payload.Issuer != s.config.IssuerURL || payload.Tenant != string(r.TenantID) || payload.ID != string(r.ContinuationID) {
		return nil, identity.ForbiddenError{}
	}
	continuation, err := s.continuation.Read(ctx, grant, s.config.IssuerURL)
	if err != nil {
		return nil, err
	}
	c, err := continuation.Bindings()
	if err != nil || c.SourcePreAuthID != r.PreAuthID || c.Origin != r.Origin || c.Audience != s.config.Profile.Audience || c.PolicyVersion != s.config.Admission.PolicyVersion || !slices.Contains(c.AllowedMethods, "security-key") {
		return nil, identity.ForbiddenError{}
	}
	flow, err := sessionpg.ReadPreAuth(ctx, s.pool.Raw(), s.config.Session, r.TenantID, r.PreAuthID)
	if err != nil {
		return nil, err
	}
	f, err := flow.Bindings()
	if err != nil || f.Binding.Intent.Origin != r.Origin || f.Binding.Intent.CallbackURL != r.Callback {
		return nil, identity.ForbiddenError{}
	}
	token, err := session.ParseToken(r.Cookie.Token())
	if err != nil {
		return nil, identity.ForbiddenError{}
	}
	key, ok := s.config.CookieKeys[f.Cookie.KeyVersion]
	if !ok {
		return nil, identity.ForbiddenError{}
	}
	digest, err := token.PreAuthDigest(key, f.Binding)
	if err != nil || flow.Check(time.Now().UTC(), f.Binding, digest) != nil {
		return nil, identity.ForbiddenError{}
	}
	primary, err := s.config.Primary.ReadMFAPasswordPrimary(ctx, r.Proof, continuation, flow, r.Caller)
	if err != nil {
		return nil, err
	}
	if primary.CommandID != primaryID {
		return nil, identity.ForbiddenError{}
	}
	vector, err := primary.Authority.Bindings()
	if err != nil {
		return nil, err
	}
	directory, err := s.directory.GetDirectoryAuthority(ctx, kernel.DirectoryAuthorityQuery{GlobalAuthorityID: s.config.Profile.GlobalAuthorityID, TenantID: r.TenantID})
	if err != nil {
		return nil, err
	}
	user := primary.Recipient.User.ID
	scope := policy.AuthorityScope{TenantID: authorization.TenantID(r.TenantID), SubjectID: authorization.SubjectID(user), PolicyNamespace: s.config.Profile.PolicyNamespace}
	epoch, err := s.policy.Get(ctx, scope)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	if !directory.Enabled || directory.GlobalVersion != vector.Global.Version || directory.TenantVersion != vector.Tenant.Version || epoch.Version != vector.Authorization.Version {
		return nil, identity.ForbiddenError{}
	}
	selected := r.Caller.Clone()
	selected.Request.Resource = authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}
	selected.Request.Environment.Time = time.Now().UTC()
	decision, err := s.config.Admission.Authorization.Decide(ctx, selected)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	if decision.Outcome != authorization.Allow || decision.Revision != selected.PolicyRevision {
		return nil, identity.ForbiddenError{}
	}
	credential := kernel.CredentialAdmission{Credential: identity.CredentialRef{ID: identity.CredentialID(primary.Authentication.CredentialID), TenantID: r.TenantID, UserID: user, Kind: identity.CredentialPassword, Owner: "identity/password", Version: primary.Authentication.CredentialVersion}, UserAuthorityVersion: vector.User.Version, IdentifierAuthorityVersion: vector.Identifier.Version, CredentialAuthorityVersion: vector.Credential.Version}
	return &passwordSecurityKeyContinuation{source: s, flow: flow, primaryID: primaryID, primary: primary, continuation: continuation, replayVersion: replayVersion, recipient: primary.Recipient, credential: credential, scope: scope, authorization: epoch.Version,
		directory: kernel.DirectoryAuthorityAdmission{Query: directory.Query, GlobalVersion: directory.GlobalVersion, TenantVersion: directory.TenantVersion},
		bindings:  mfapg.SecurityKeyAssertionContinuationBindings{Grant: grant, Issuer: s.config.IssuerURL, ContinuationID: r.ContinuationID, PreAuthID: r.PreAuthID, UserID: user, PrimaryCommandID: primaryID, PolicyVersion: c.PolicyVersion, ExpiresAt: c.ExpiresAt}}, nil
}

// passwordSecurityKeyContinuation is one authenticated continuation's custody.
type passwordSecurityKeyContinuation struct {
	source        *passwordSecurityKeyContinuationSource
	flow          session.PreAuthTransaction
	primaryID     identity.CommandID
	primary       MFAPasswordPrimary
	continuation  mfa.PartialAuthContinuation
	replayVersion uint32
	recipient     kernel.RecipientRecord
	credential    kernel.CredentialAdmission
	directory     kernel.DirectoryAuthorityAdmission
	scope         policy.AuthorityScope
	authorization uint64
	bindings      mfapg.SecurityKeyAssertionContinuationBindings
}

func (c *passwordSecurityKeyContinuation) Bindings() (mfapg.SecurityKeyAssertionContinuationBindings, error) {
	if c == nil {
		return mfapg.SecurityKeyAssertionContinuationBindings{}, invalidPasswordSecurityKey()
	}
	return c.bindings, nil
}

// Check fences the original consumed primary and browser flow, the directory
// authority, the primary recipient and credential and the policy authority
// in the options command's protected Work, and refuses an expired child.
func (c *passwordSecurityKeyContinuation) Check(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	if c == nil || c.source == nil || owner == nil {
		return invalidPasswordSecurityKey()
	}
	spec, ok := command.Feature()
	if !ok {
		return identity.ForbiddenError{}
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !now.Before(c.bindings.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	if err := sessionpg.RequireMFASecurityKeyConsumedPreAuth(ctx, w, spec.Binding, c.source.config.Session, c.flow, c.primaryID); err != nil {
		return err
	}
	if err := w.RequireActiveDirectoryAuthority(ctx, owner, c.directory); err != nil {
		return err
	}
	if err := w.RequireRecipient(ctx, owner, c.recipient); err != nil {
		return err
	}
	if _, err := w.RequireRecipientCredential(ctx, owner, c.recipient, c.credential); err != nil {
		return err
	}
	return policy.RequireAuthority(ctx, w, c.scope, c.authorization, c.source.config.MaximumDuration)
}

// Format redacts continuation and primary custody.
func (*passwordSecurityKeyContinuation) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("passwordpostgres.securityKeyContinuation(redacted)"))
}

var _ mfapg.SecurityKeyAssertionContinuationSource = (*passwordSecurityKeyContinuationSource)(nil)

// passwordSecurityKeyLane is one password-first primary whose MFA challenge
// offers security-key: the email/password, username/password or
// verified-phone password owner. Its source authenticates only continuations its own owner
// began, and its effect persists only its own primary's session.
type passwordSecurityKeyLane struct {
	action  string
	primary *SigninService
	source  *passwordSecurityKeyContinuationSource
	effect  *sessionpg.MFASecurityKeyCompletionEffect
}

// SecurityKeyContinuations selects the lane of a request by the original
// browser flow's action, read from storage; a flow no lane began is refused.
// Selection authenticates nothing: the lane's source repeats the flow,
// cookie, proof and primary checks.
type SecurityKeyContinuations struct {
	pool      *database.Pool
	session   sessionpg.Config
	profile   sessionpg.IdentifierAdmissionConfig
	admission *kernel.CommandQueryPolicy
	lanes     []passwordSecurityKeyLane
}

// SecurityKeyLaneEffect selects the session effect a lane's completion
// persists. The zero value is refused.
type SecurityKeyLaneEffect uint8

const (
	// SecurityKeyPasswordEffect persists an email or username password-primary
	// security-key session.
	SecurityKeyPasswordEffect SecurityKeyLaneEffect = iota + 1
	// SecurityKeyPhonePasswordEffect persists a verified-phone password-primary
	// security-key session.
	SecurityKeyPhonePasswordEffect
)

// SecurityKeyContinuationLane is one password-first owner whose MFA challenge
// offers security-key: Action is the browser flow action its owner begins,
// IssuerURL and Issuer the owner's continuation capability issuance, and
// Effect the session effect its completion persists.
type SecurityKeyContinuationLane struct {
	Action    string
	Primary   *SigninService
	IssuerURL string
	Issuer    capabilitypg.IssuerConfig
	Effect    SecurityKeyLaneEffect
	// LastLoginMethod, when set, records an advisory "security-key"
	// observation for each completed email/password session of the lane in
	// its completion transaction. The policy must allow "security-key"; only
	// SecurityKeyPasswordEffect selects it. Consent stays required.
	LastLoginMethod *session.LastLoginMethodPolicy
}

// SecurityKeyContinuationsConfig is the password flow custody every lane
// borrows: session storage, identifier profile, flow cookie keys and the
// admission policy, bounded by MaximumDuration.
type SecurityKeyContinuationsConfig struct {
	Session         sessionpg.Config
	Profile         sessionpg.IdentifierAdmissionConfig
	CookieKeys      map[uint32]session.DigestKey
	Admission       *kernel.CommandQueryPolicy
	MaximumDuration time.Duration
	Lanes           []SecurityKeyContinuationLane
}

// NewSecurityKeyContinuations builds one continuation source and session
// effect per lane without IO. It refuses an empty selection, a lane without
// an owner, an unknown effect, two lanes for one action, and a lane whose
// owner does not share this configuration's flow custody: its flow keys
// (which must be exactly CookieKeys), session storage, identifier profile and
// admission policy.
func NewSecurityKeyContinuations(pool *database.Pool, c SecurityKeyContinuationsConfig) (*SecurityKeyContinuations, error) {
	invalid := invalidPasswordSecurityKey()
	if pool == nil || len(c.Lanes) == 0 {
		return nil, invalid
	}
	out := &SecurityKeyContinuations{pool: pool, session: c.Session, profile: c.Profile, admission: c.Admission}
	for _, l := range c.Lanes {
		if l.Primary == nil || l.Action == "" || slices.ContainsFunc(out.lanes, func(existing passwordSecurityKeyLane) bool { return existing.action == l.Action }) {
			return nil, invalid
		}
		if !borrowsSecurityKeyFlowCustody(l.Primary.c, c) {
			return nil, invalid
		}
		source, err := newPasswordSecurityKeyContinuationSource(pool, passwordSecurityKeyContinuationConfig{IssuerURL: l.IssuerURL, Primary: l.Primary, Issuer: l.Issuer, Session: c.Session, Profile: c.Profile, CookieKeys: c.CookieKeys, Admission: c.Admission, MaximumDuration: c.MaximumDuration})
		if err != nil {
			return nil, invalid
		}
		var constructor func(sessionpg.Config, sessionpg.IdentifierAdmissionConfig) (*sessionpg.MFASecurityKeyCompletionEffect, error)
		switch l.Effect {
		case SecurityKeyPasswordEffect:
			constructor = sessionpg.NewMFAPasswordSecurityKeyCompletionEffect
		case SecurityKeyPhonePasswordEffect:
			constructor = sessionpg.NewMFAPhonePasswordSecurityKeyCompletionEffect
		default:
			return nil, invalid
		}
		if l.LastLoginMethod != nil {
			if l.Effect != SecurityKeyPasswordEffect {
				return nil, invalid
			}
			policy := *l.LastLoginMethod
			constructor = func(c sessionpg.Config, p sessionpg.IdentifierAdmissionConfig) (*sessionpg.MFASecurityKeyCompletionEffect, error) {
				return sessionpg.NewMFAPasswordSecurityKeyCompletionEffectWithLastLoginMethod(c, p, policy)
			}
		}
		effect, err := constructor(c.Session, c.Profile)
		if err != nil {
			return nil, invalid
		}
		out.lanes = append(out.lanes, passwordSecurityKeyLane{action: l.Action, primary: l.Primary, source: source, effect: effect})
	}
	return out, nil
}

// borrowsSecurityKeyFlowCustody reports whether a lane owner was composed with
// the shared flow custody: the same session storage, identifier profile and
// admission policy, and flow keys that are exactly the configured cookie keys.
func borrowsSecurityKeyFlowCustody(owner SigninConfig, c SecurityKeyContinuationsConfig) bool {
	if owner.Session != c.Session || owner.Profile != c.Profile || !sameSecurityKeyAdmission(owner.Coordinator.AdmissionPolicy, c.Admission) || len(owner.FlowKeys) != len(c.CookieKeys) {
		return false
	}
	probe, err := session.ParseToken(strings.Repeat("A", 43))
	if err != nil {
		return false
	}
	for _, key := range owner.FlowKeys {
		digest, err := probe.Digest(key, "password-security-key-flow-keys")
		if err != nil {
			return false
		}
		configured, ok := c.CookieKeys[digest.KeyVersion]
		if !ok {
			return false
		}
		other, err := probe.Digest(configured, "password-security-key-flow-keys")
		if err != nil || other != digest {
			return false
		}
	}
	return true
}

// selectLane reads the original browser flow and returns the lane its
// action began. An unknown flow or action is refused.
func (l *SecurityKeyContinuations) selectLane(ctx context.Context, tenant identity.TenantID, flowID identity.PreAuthTransactionID) (*passwordSecurityKeyLane, error) {
	if ctx == nil || l == nil {
		return nil, invalidPasswordSecurityKey()
	}
	flow, err := sessionpg.ReadPreAuth(ctx, l.pool.Raw(), l.session, tenant, flowID)
	if err != nil {
		return nil, err
	}
	f, err := flow.Bindings()
	if err != nil {
		return nil, identity.ForbiddenError{}
	}
	for i := range l.lanes {
		if l.lanes[i].action == f.Binding.Intent.Action {
			return &l.lanes[i], nil
		}
	}
	return nil, identity.ForbiddenError{}
}

// AuthenticateSecurityKeyAssertion selects the request's lane and
// authenticates the continuation with that lane's own source.
func (l *SecurityKeyContinuations) AuthenticateSecurityKeyAssertion(ctx context.Context, r mfa.SecurityKeyAssertOptionsRequest) (mfapg.SecurityKeyAssertionContinuation, error) {
	if ctx == nil || l == nil || r.Validate() != nil {
		return nil, invalidPasswordSecurityKey()
	}
	lane, err := l.selectLane(ctx, r.TenantID, r.PreAuthID)
	if err != nil {
		return nil, err
	}
	return lane.source.AuthenticateSecurityKeyAssertion(ctx, r)
}

// sameSecurityKeyAdmission reports whether two admission policies are the
// same policy. A sign-in owner keeps its own copy of the configured policy,
// so pointers differ; the version and the identity of each dependency must
// match. A dependency of an uncomparable type is never the same.
func sameSecurityKeyAdmission(a, b *kernel.CommandQueryPolicy) bool {
	return a != nil && b != nil && a.PolicyVersion == b.PolicyVersion && sameSecurityKeyDependency(a.Authorization, b.Authorization) && sameSecurityKeyDependency(a.Clock, b.Clock)
}

func sameSecurityKeyDependency(x, y any) bool {
	if x == nil || y == nil {
		return x == nil && y == nil
	}
	// Value comparability also covers a comparable type whose interface
	// field holds an uncomparable value, where == would panic.
	vx, vy := reflect.ValueOf(x), reflect.ValueOf(y)
	return vx.Type() == vy.Type() && vx.Comparable() && vy.Comparable() && x == y
}
