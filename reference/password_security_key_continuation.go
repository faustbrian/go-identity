package reference

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	policy "github.com/faustbrian/go-authorization/v3/postgres"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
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
	Primary         *passwordpg.SigninService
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
	return identity.InvalidInputError{Field: "reference_password_security_key"}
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
	primary       passwordpg.MFAPasswordPrimary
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
	_, _ = s.Write([]byte("reference.passwordSecurityKeyContinuation(redacted)"))
}

var _ mfapg.SecurityKeyAssertionContinuationSource = (*passwordSecurityKeyContinuationSource)(nil)

// passwordSecurityKeyLane is one password-first primary whose MFA challenge
// offers security-key: the email/password, username/password or
// verified-phone password owner. Its source authenticates only continuations its own owner
// began, and its effect persists only its own primary's session.
type passwordSecurityKeyLane struct {
	action  string
	primary *passwordpg.SigninService
	source  *passwordSecurityKeyContinuationSource
	effect  *sessionpg.MFASecurityKeyCompletionEffect
}

// passwordSecurityKeyLanes selects the lane of a request by the original
// browser flow's action, read from storage; a flow no lane began is refused.
// Selection authenticates nothing: the lane's source repeats the flow,
// cookie, proof and primary checks.
type passwordSecurityKeyLanes struct {
	pool    *database.Pool
	session sessionpg.Config
	lanes   []passwordSecurityKeyLane
}

// composePasswordSecurityKeyLanes builds one lane per password-first owner
// whose challenge offers "security-key": the password owner (email, or the
// verified phone when the graph's own password owner is the phone profile)
// and the separately selected username and verified-phone owners. It returns nil when no
// security-key assertion is selected and refuses a selection no lane offers.
func composePasswordSecurityKeyLanes(c StoreConfiguration, d ReferenceDependencies, password *passwordpg.SigninService, username *usernameState, phone *phoneSigninState) (*passwordSecurityKeyLanes, error) {
	if c.SecurityKeys == nil || c.SecurityKeys.Assertion == nil {
		return nil, nil
	}
	invalid := invalidPasswordSecurityKey()
	if d.PostgreSQL == nil || c.PasswordSignin == nil || c.PasswordSignin.PreAuth == nil || c.SecurityKeys.Completion == nil {
		return nil, invalid
	}
	p := c.PasswordSignin.Native
	if p.Coordinator.AdmissionPolicy == nil {
		return nil, invalid
	}
	keys, err := passwordSecurityKeyFlowKeys(p.FlowKeys)
	if err != nil {
		return nil, invalid
	}
	out := &passwordSecurityKeyLanes{pool: d.PostgreSQL, session: p.Session}
	add := func(action string, primary *passwordpg.SigninService, native passwordpg.SigninConfig, m passwordpg.MFAChallengeConfig, phoneOrigin bool) error {
		if !slices.Contains(m.AllowedMethods, "security-key") {
			return nil
		}
		if primary == nil || requireBorrowedPasswordFlow(p, native) != nil {
			return invalid
		}
		source, err := newPasswordSecurityKeyContinuationSource(d.PostgreSQL, passwordSecurityKeyContinuationConfig{IssuerURL: m.IssuerURL, Primary: primary, Issuer: m.Issuer, Session: p.Session, Profile: p.Profile, CookieKeys: keys, Admission: p.Coordinator.AdmissionPolicy, MaximumDuration: c.SecurityKeys.Completion.MaximumDuration})
		if err != nil {
			return invalid
		}
		constructor := sessionpg.NewMFAPasswordSecurityKeyCompletionEffect
		if phoneOrigin {
			constructor = sessionpg.NewMFAPhonePasswordSecurityKeyCompletionEffect
		}
		effect, err := constructor(p.Session, p.Profile)
		if err != nil {
			return invalid
		}
		out.lanes = append(out.lanes, passwordSecurityKeyLane{action: action, primary: primary, source: source, effect: effect})
		return nil
	}
	if c.PasswordSignin.MFA != nil {
		action, phoneOrigin := "identity.password.signin", p.Phone != nil
		if phoneOrigin {
			action = "identity.phone.password-signin"
		}
		if err := add(action, password, p, *c.PasswordSignin.MFA, phoneOrigin); err != nil {
			return nil, err
		}
	}
	if c.Username != nil && c.Username.TOTP != nil {
		if username == nil {
			return nil, invalid
		}
		if err := add("identity.username.signin", username.signin, username.signinNative, c.Username.TOTP.Challenge, false); err != nil {
			return nil, err
		}
	}
	if c.PhoneSignin != nil && c.PhoneSignin.TOTP != nil {
		if phone == nil || slices.ContainsFunc(out.lanes, func(l passwordSecurityKeyLane) bool { return l.action == "identity.phone.password-signin" }) {
			return nil, invalid
		}
		if err := add("identity.phone.password-signin", phone.owner, phone.native, c.PhoneSignin.TOTP.Challenge, true); err != nil {
			return nil, err
		}
	}
	if len(out.lanes) == 0 {
		return nil, invalid
	}
	return out, nil
}

// requireBorrowedPasswordFlow refuses a lane whose owner was not composed
// with the password owner's flow custody: every lane source borrows the
// password owner's flow keys, session storage, profile and admission policy.
func requireBorrowedPasswordFlow(password, lane passwordpg.SigninConfig) error {
	if !slices.Equal(password.FlowKeys, lane.FlowKeys) || password.Session != lane.Session || password.Profile != lane.Profile || password.Coordinator.AdmissionPolicy == nil || password.Coordinator.AdmissionPolicy != lane.Coordinator.AdmissionPolicy {
		return invalidPasswordSecurityKey()
	}
	return nil
}

// selectLane reads the original browser flow and returns the lane its
// action began. An unknown flow or action is refused.
func (l *passwordSecurityKeyLanes) selectLane(ctx context.Context, tenant identity.TenantID, flowID identity.PreAuthTransactionID) (*passwordSecurityKeyLane, error) {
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
func (l *passwordSecurityKeyLanes) AuthenticateSecurityKeyAssertion(ctx context.Context, r mfa.SecurityKeyAssertOptionsRequest) (mfapg.SecurityKeyAssertionContinuation, error) {
	if ctx == nil || l == nil || r.Validate() != nil {
		return nil, invalidPasswordSecurityKey()
	}
	lane, err := l.selectLane(ctx, r.TenantID, r.PreAuthID)
	if err != nil {
		return nil, err
	}
	return lane.source.AuthenticateSecurityKeyAssertion(ctx, r)
}
