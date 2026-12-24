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
