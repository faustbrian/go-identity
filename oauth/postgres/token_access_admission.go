package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
)

type accessStoredCredential kernel.CredentialAdmission

// Permanent prepared-key data commits the original vault but contains neither
// its recoverable ciphertext nor provider bytes. Historical admission deadlines
// cannot be renewed; a committed retry independently authenticates its caller.
type providerAccessTokenInput struct {
	Schema       uint8
	Binding      rpStoredBinding
	Account      identity.Account
	Credential   accessStoredCredential
	SocialLink   uint64
	GrantVersion uint64
	GrantDigest  [32]byte
	ScopeDigest  [32]byte
	Scopes       []string
	ExpiresAt    time.Time
	Session      []identity.FeatureField
	Started      time.Time
	ValidUntil   time.Time
}

func (providerAccessTokenInput) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.providerAccessTokenInput(redacted)"))
}

func (r ProviderAccessTokenRequest) validateScope(origin string) error {
	if r.Access.Validate() != nil || origin == "" || r.Origin != origin || r.Caller.Validate() != nil ||
		r.Caller.Request.Tenant != authorization.TenantID(r.TenantID) || r.Caller.Request.Subject.Kind != authorization.SubjectUser ||
		r.Caller.Request.Action != "identity.account.access-token" || r.Caller.Request.Resource.Type != "identity.account" || r.Caller.Request.Resource.ID != authorization.ResourceID(r.Access.Account) {
		return identity.InvalidInputError{Field: "oauth_token_access_request"}
	}
	return nil
}

func (s *LinkService) authenticateProviderAccessToken(ctx context.Context, r ProviderAccessTokenRequest) (session.GetResult, authorization.DecisionContext, time.Time, error) {
	deny := func(err error) (session.GetResult, authorization.DecisionContext, time.Time, error) {
		return session.GetResult{}, authorization.DecisionContext{}, time.Time{}, err
	}
	if ctx == nil || s == nil || s.config == nil || s.sessions == nil || s.pool == nil || r.validateScope(s.config().Origin) != nil {
		return deny(identity.InvalidInputError{Field: "oauth_token_access_request"})
	}
	if err := identity.CallerCause(ctx); err != nil {
		return deny(err)
	}
	c := s.config()
	if c.Coordinator.AdmissionPolicy == nil || c.Coordinator.AdmissionPolicy.Authorization == nil || c.Session.Validation.Clock == nil {
		return deny(identity.InvalidInputError{Field: "oauth_token_access_configuration"})
	}
	if r.Caller.PolicyRevision != authorization.Revision(c.Coordinator.AdmissionPolicy.PolicyVersion) {
		return deny(identity.ForbiddenError{})
	}
	token, err := session.ParseToken(r.Session.Token())
	if err != nil {
		return deny(identity.ForbiddenError{})
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return deny(identity.ForbiddenError{})
	}
	observed, err := s.sessions.Get(ctx, session.GetRequest{TenantID: r.TenantID, Credential: credential})
	if err != nil {
		if identity.CallerCause(ctx) != nil {
			return deny(identity.CallerCause(ctx))
		}
		if errors.Is(err, session.ErrUnavailable) {
			return deny(identity.UnavailableError{})
		}
		return deny(identity.ForbiddenError{})
	}
	now := c.Session.Validation.Clock.Now().UTC()
	b, err := observed.Session.Bindings()
	if err != nil || !observed.Authenticated || observed.ValidateAt(now) != nil || b.TenantID != r.TenantID ||
		b.UserID != identity.UserID(r.Caller.Request.Subject.ID) || !s.possesses(r.TenantID, r.Session, r.CSRFToken, observed.Session) {
		return deny(identity.ForbiddenError{})
	}
	lifetime, err := observed.Session.LifetimeAcross(now)
	if err != nil || !lifetime.Fresh {
		return deny(identity.ForbiddenError{})
	}
	currentBinding := identity.CommandBinding{TenantID: b.TenantID, UserID: b.UserID, ActorID: identity.ActorID(b.UserID), ActorKind: authorization.SubjectUser}
	if _, _, _, err := sessionpg.OriginalSessionAdmission(c.Session.Profile, observed.Session, currentBinding); err != nil {
		return deny(identity.ForbiddenError{})
	}
	// This selected self-user profile has no caller-supplied groups, role facts
	// or environment attributes. Derive every policy identity from real custody.
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(c.Coordinator.AdmissionPolicy.PolicyVersion), Request: authorization.Request{
		Tenant: authorization.TenantID(b.TenantID), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(b.UserID)},
		Action: "identity.account.access-token", Resource: authorization.Resource{Type: "identity.account", ID: authorization.ResourceID(r.Access.Account)}, Environment: authorization.Environment{Time: now},
	}}
	decision, err := c.Coordinator.AdmissionPolicy.Authorization.Decide(ctx, caller)
	if identity.CallerCause(ctx) != nil {
		return deny(identity.CallerCause(ctx))
	}
	if err != nil {
		return deny(identity.UnavailableError{})
	}
	if decision.Outcome != authorization.Allow || decision.Revision != caller.PolicyRevision {
		return deny(identity.ForbiddenError{})
	}
	return observed, caller, now, nil
}

func newProviderAccessTokenInput(binding identity.CommandBinding, account kernel.ProviderAccountAdmission, grant rpPreparedTokenSet, scopes []string, started, until time.Time) providerAccessTokenInput {
	return providerAccessTokenInput{Schema: 1, Binding: rpStoredBinding(binding), Account: account.Account, Credential: accessStoredCredential(account.Credential),
		SocialLink: account.SocialLinkVersion, GrantVersion: grant.Version, GrantDigest: providerRefreshGrantDigest(grant), ScopeDigest: providerAccessTokenScopeDigest(scopes),
		Scopes: slices.Clone(scopes), ExpiresAt: grant.AccessExpiresAt, Started: started, ValidUntil: until}
}

func (p providerAccessTokenInput) binding() identity.CommandBinding {
	return identity.CommandBinding(p.Binding)
}
func (p providerAccessTokenInput) account() kernel.ProviderAccountAdmission {
	return kernel.ProviderAccountAdmission{Account: p.Account, Credential: kernel.CredentialAdmission(p.Credential), SocialLinkVersion: p.SocialLink}
}
func (p providerAccessTokenInput) originalSession() (session.Session, error) {
	b := p.binding()
	return sessionpg.OriginalSessionFromFields(b.TenantID, b.UserID, p.Session)
}
func (p providerAccessTokenInput) validAt(now time.Time) bool {
	return rpUTCTime(p.Started) && rpUTCTime(p.ValidUntil) && rpUTCTime(now) && !now.Before(p.Started) && now.Before(p.ValidUntil) &&
		p.ValidUntil.Sub(p.Started) <= 20*time.Second && rpUTCTime(p.ExpiresAt) && now.Before(p.ExpiresAt)
}

// validAcross is validAt for a check that reads a clock other than the
// application clock that stamped Started, such as database time: it judges
// the input at identity.DeadlineInstant(now, Started).
func (p providerAccessTokenInput) validAcross(now time.Time) bool {
	at, err := identity.DeadlineInstant(now, p.Started)
	return err == nil && p.validAt(at)
}
func (p providerAccessTokenInput) matchesGrant(grant rpPreparedTokenSet) bool {
	b, owner := grant.Binding, p.binding()
	actual := slices.Clone(grant.GrantedScopes)
	slices.Sort(actual)
	return p.GrantVersion > 0 && p.GrantVersion == grant.Version && grant.SocialConnectionVersion == p.GrantVersion &&
		b.TenantID == owner.TenantID && b.UserID == owner.UserID && b.AccountID == p.Account.ID && b.ProviderID == p.Account.Provider && b.Issuer == p.Account.Issuer &&
		b.AccountVersion == p.Account.Version && b.SocialLinkVersion == p.SocialLink && p.GrantDigest != ([32]byte{}) && p.GrantDigest == providerRefreshGrantDigest(grant) &&
		p.ScopeDigest != ([32]byte{}) && p.ScopeDigest == providerAccessTokenScopeDigest(p.Scopes) && slices.Equal(p.Scopes, actual) && p.ExpiresAt.Equal(grant.AccessExpiresAt)
}

func (p providerAccessTokenInput) commandFields() ([]identity.FeatureField, error) {
	if p.GrantVersion == 0 || p.Account.Version == 0 || p.SocialLink == 0 || p.ScopeDigest == ([32]byte{}) || p.ScopeDigest != providerAccessTokenScopeDigest(p.Scopes) {
		return nil, identity.ForbiddenError{}
	}
	return []identity.FeatureField{
		{Name: "account-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.Account.Version}},
		{Name: "social-link-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.SocialLink}},
		{Name: "vault-generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.GrantVersion}},
		{Name: "refresh-policy", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "stored-only"}},
		{Name: "scope-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: p.ScopeDigest[:]}},
	}, nil
}

func (s *LinkService) providerAccessTokenInputAAD(k kernel.RequestKeyPreparationBinding) (envelope.Context, error) {
	if s == nil || k.Namespace != s.requestKey.Namespace || k.Feature != kernel.OAuthAccountAccessTokenRegistration() || k.Scope.RouteID != k.Feature.Operation.OperationID ||
		k.Scope.Method != "POST" || k.Scope.ActorKind != authorization.SubjectUser || k.PolicyVersion == 0 || k.IntentDigest == ([32]byte{}) || k.Admission.FingerprintKeyVersion == 0 {
		return envelope.Context{}, identity.InvalidInputError{Field: "oauth_token_access_input"}
	}
	frame, err := json.Marshal(struct {
		Key     rpStoredKey
		Profile [32]byte
	}{rpStoredKey(k), s.profile})
	if err != nil {
		return envelope.Context{}, identity.UnavailableError{}
	}
	defer clear(frame)
	digest := sha256.Sum256(frame)
	return envelope.NewContext(map[string]string{"profile": "identity-oauth-provider-access-input-v1", "binding": base64.RawURLEncoding.EncodeToString(digest[:])})
}

func (s *LinkService) openProviderAccessTokenInput(ctx context.Context, k kernel.RequestKeyPreparationBinding, wire []byte) (providerAccessTokenInput, error) {
	var p providerAccessTokenInput
	aad, err := s.providerAccessTokenInputAAD(k)
	if err != nil {
		return p, err
	}
	plain, err := s.openRP(ctx, aad, wire, rpMaximumTokenCiphertext)
	defer clear(plain)
	if err != nil || decodeRPOutput(plain, &p) != nil {
		return providerAccessTokenInput{}, identity.ForbiddenError{}
	}
	b := p.binding()
	credential := kernel.CredentialAdmission(p.Credential)
	if p.Schema != 1 || b.ValidateFor(k.Feature.Operation) != nil || b.CommandID != k.Admission.CommandID || b.TenantID != k.Scope.TenantID || b.ActorID != k.Scope.ActorID ||
		b.ActorKind != k.Scope.ActorKind || b.ActorID != identity.ActorID(b.UserID) || b.PolicyVersion != k.PolicyVersion || b.PolicyID != s.config().PolicyID || b.RecordID != string(p.Account.ID) ||
		p.Account.Validate(b.TenantID, b.UserID) != nil || credential.Credential.Validate(b.TenantID, b.UserID) != nil || credential.Credential.Kind != identity.CredentialProvider || credential.Credential.Owner != "identity/oauth" ||
		credential.UserAuthorityVersion == 0 || credential.IdentifierAuthorityVersion == 0 || credential.CredentialAuthorityVersion == 0 || p.GrantDigest == ([32]byte{}) || !p.validAt(p.Started) {
		return providerAccessTokenInput{}, identity.ForbiddenError{}
	}
	if _, err := p.commandFields(); err != nil {
		return providerAccessTokenInput{}, err
	}
	if _, err := p.originalSession(); err != nil {
		return providerAccessTokenInput{}, identity.ForbiddenError{}
	}
	return p, nil
}

func (p *providerAccessTokenPhase) PrepareRequestKey(ctx context.Context, k kernel.RequestKeyPreparationBinding, _ identity.RequestIntent) ([]byte, error) {
	link := p.service.link
	if k.Scope.TenantID != p.request.TenantID || k.Scope.ActorID != identity.ActorID(p.caller.Request.Subject.ID) || k.Feature != kernel.OAuthAccountAccessTokenRegistration() {
		return nil, identity.ForbiddenError{}
	}
	op := k.Feature.Operation
	b := identity.CommandBinding{CommandID: k.Admission.CommandID, TenantID: k.Scope.TenantID, UserID: identity.UserID(k.Scope.ActorID), ActorID: k.Scope.ActorID, ActorKind: k.Scope.ActorKind,
		RecordID: string(p.request.Access.Account), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: link.config().PolicyID, PolicyVersion: k.PolicyVersion, CorrelationID: string(k.Admission.CommandID)}
	account, err := link.directory.GetOwnedProviderAccount(ctx, b.TenantID, b.UserID, p.request.Access.Account)
	if err != nil {
		return nil, err
	}
	grant, err := link.providerRefreshGrant(ctx, b)
	defer clear(grant.Ciphertext)
	if errors.As(err, new(identity.ForbiddenError)) {
		// No stored grant (a token-mode link stores none) is a definite
		// denial, the refusal this route's preparation may pass.
		return nil, identity.ProofDeniedError{}
	}
	if err != nil {
		return nil, err
	}
	scopes := p.request.Access.CanonicalScopes()
	now := link.config().Session.Validation.Clock.Now().UTC()
	if now.Before(p.started) {
		// A clock that moved backwards is an integrity fault, an outage signal
		// the kernel redacts to unavailable, not a denial.
		return nil, identity.ForbiddenError{}
	}
	if !p.observed.Authenticated || p.observed.ValidateAt(now) != nil || now.Sub(p.started) >= 20*time.Second {
		// The admitted session expired or became invalid before preparation.
		return nil, identity.ProofDeniedError{}
	}
	if err := link.useStoredProviderAccess(ctx, grant, scopes, now, func(context.Context, []byte) error { return nil }); err != nil {
		return nil, err
	}
	until := p.started.Add(20 * time.Second)
	if p.observed.ValidUntil().Before(until) {
		until = p.observed.ValidUntil()
	}
	if grant.AccessExpiresAt.Before(until) {
		until = grant.AccessExpiresAt
	}
	input := newProviderAccessTokenInput(b, account, grant, scopes, p.started, until.UTC())
	if !input.matchesGrant(grant) || !input.validAt(now) {
		return nil, identity.ForbiddenError{}
	}
	input.Session, err = sessionpg.OriginalSessionFields(p.observed.Session)
	if err != nil {
		return nil, err
	}
	aad, err := link.providerAccessTokenInputAAD(k)
	if err != nil {
		return nil, err
	}
	plain, err := json.Marshal(input)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	defer clear(plain)
	return link.sealRP(ctx, aad, plain)
}
