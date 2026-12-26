package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"

	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// ProviderAccessTokenRequest combines portable selection with trusted native
// transport custody. The native owner authenticates Session and CSRFToken and
// reconstructs the policy subject; Caller is not an authentication assertion.
// This selects LinkService's existing single-factor password-session profile.
type ProviderAccessTokenRequest struct {
	Access    oauth.AccessTokenRequest
	TenantID  identity.TenantID
	Session   auth.BearerCredential
	CSRFToken session.CSRFToken
	Caller    authorization.DecisionContext
	Origin    string
}

func (ProviderAccessTokenRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.ProviderAccessTokenRequest(redacted)"))
}
func (ProviderAccessTokenRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_token_access_request"}
}
func (r ProviderAccessTokenRequest) MarshalText() ([]byte, error) { return r.MarshalJSON() }

// ProviderAccessTokenRateScope is the freshly authenticated native rate scope.
// It contains no transport-clearance flag, bearer, key or token metadata. The
// operation is fixed by ProviderAccessTokenRateAdmission, not caller-selected.
type ProviderAccessTokenRateScope struct {
	TenantID             identity.TenantID
	UserID               identity.UserID
	Account              identity.AccountID
	ProviderID           string
	ConfigurationVersion uint64
}

func (ProviderAccessTokenRateScope) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.ProviderAccessTokenRateScope(redacted)"))
}
func (ProviderAccessTokenRateScope) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_token_access_rate_scope"}
}
func (s ProviderAccessTokenRateScope) MarshalText() ([]byte, error) { return s.MarshalJSON() }

// ProviderAccessTokenRateAdmission borrows the deployment's strict rate owner.
// AdmitProviderAccessToken must synchronously enforce the selected native scope
// policy, honor cancellation, and return ForbiddenError for a known denial.
// Missing, unavailable or uncertain authority must return an error. It must not
// contact a provider or retain a callback/context. HTTP composition may adapt
// its trusted NetworkFacts and share this invocation's admission with its own
// provider/IP profile; a client boolean is never admission. No local default,
// independent rate algorithm or risk-policy reclassification is supplied here.
type ProviderAccessTokenRateAdmission interface {
	AdmitProviderAccessToken(context.Context, ProviderAccessTokenRateScope) error
}

// ProviderAccessTokenService opts into current stored access-only disclosure.
// All dependencies, including the required rate owner, are borrowed, bounded
// and concurrent-safe. No provider, session or token is issued or refreshed.
// Install LinkService's existing vault and prepared-request-key histories first.
// The initial selected vault profiles are ordinary strict OAuth2 and the
// existing Discord policy, with known positive expiry; OIDC remains unsupported.
type ProviderAccessTokenService struct {
	link *LinkService
	rate ProviderAccessTokenRateAdmission
}

// NewProviderAccessTokenService performs no IO or admission. Rate is required
// for direct callers as well as future HTTP composition. It grants no policy
// allowance merely by being configured; every invocation admits independently.
func NewProviderAccessTokenService(link *LinkService, rate ProviderAccessTokenRateAdmission) (*ProviderAccessTokenService, error) {
	invalid := identity.InvalidInputError{Field: "oauth_token_access_configuration"}
	if link == nil || link.config == nil || link.pool == nil || link.directory == nil || link.sessions == nil || link.envelopes == nil || nilProviderAccessTokenRate(rate) {
		return nil, invalid
	}
	c := link.config()
	if c.Coordinator.AdmissionPolicy == nil || c.Coordinator.QueryPolicy == nil || c.Coordinator.AdmissionPolicy.Authorization == nil || c.Session.Validation.Clock == nil || len(link.oauth2Profiles) == 0 {
		return nil, invalid
	}
	return &ProviderAccessTokenService{link: link, rate: rate}, nil
}

func nilProviderAccessTokenRate(rate ProviderAccessTokenRateAdmission) bool {
	if rate == nil {
		return true
	}
	v := reflect.ValueOf(rate)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Func, reflect.Chan, reflect.Slice, reflect.Interface:
		return v.IsNil()
	default:
		return false
	}
}

func (*ProviderAccessTokenService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauthpostgres.ProviderAccessTokenService(redacted)"))
}
func (*ProviderAccessTokenService) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_token_access_service"}
}
func (*ProviderAccessTokenService) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_token_access_service"}
}

func (s *ProviderAccessTokenService) admitRate(ctx context.Context, account kernel.ProviderAccountAdmission) error {
	if ctx == nil || s == nil || s.link == nil || nilProviderAccessTokenRate(s.rate) {
		return identity.UnavailableError{}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	a := account.Account
	profile, selected := s.link.profiles[a.Provider]
	if !selected || profile.ID != a.Provider || profile.Issuer != a.Issuer || profile.Version == 0 || a.Validate(a.TenantID, a.UserID) != nil {
		return identity.ForbiddenError{}
	}
	err := s.rate.AdmitProviderAccessToken(ctx, ProviderAccessTokenRateScope{TenantID: a.TenantID, UserID: a.UserID, Account: a.ID, ProviderID: a.Provider, ConfigurationVersion: profile.Version})
	if cause := identity.CallerCause(ctx); cause != nil {
		return cause
	}
	if err == nil {
		return nil
	}
	if _, denied := errors.AsType[identity.ForbiddenError](err); denied {
		return identity.ForbiddenError{}
	}
	return identity.UnavailableError{}
}

func (s *ProviderAccessTokenService) coordinator(p *providerAccessTokenPhase) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{s.link.directory, auditing, p})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinatorWithRequestKeys(s.link.pool, registry, s.link.config().Coordinator, s.link.requestKey)
	return coordinator, registry, err
}

func (s *ProviderAccessTokenService) intent(r ProviderAccessTokenRequest) (identity.RequestIntent, error) {
	digest := providerAccessTokenScopeDigest(r.Access.CanonicalScopes())
	if digest == ([32]byte{}) {
		return identity.RequestIntent{}, identity.ForbiddenError{}
	}
	return identity.NewRequestIntent([]identity.FeatureField{
		{Name: "access.account", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(r.Access.Account)}},
		{Name: "access.profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: s.link.profile[:]}},
		{Name: "access.scope-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		{Name: "access.refresh-policy", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "stored-only"}},
	})
}

// AccessToken authenticates fresh native cookie/CSRF possession and current
// self-user policy before reading request history. Every call, including retry,
// admits the required native rate policy before reading/opening the vault.
// A committed retry reopens only its original unchanged eligible generation;
// there is no provider contact, successor selection or retained plaintext.
func (s *ProviderAccessTokenService) AccessToken(ctx context.Context, r ProviderAccessTokenRequest) (out oauth.AccessTokenResult, err error) {
	if ctx == nil || s == nil || s.link == nil || s.link.config == nil || nilProviderAccessTokenRate(s.rate) {
		return out, identity.InvalidInputError{Field: "oauth_token_access_request"}
	}
	ctx, cancel := context.WithTimeout(ctx, s.link.config().MaximumDuration)
	defer cancel()
	defer func() {
		if recover() != nil {
			out.Destroy()
			out, err = oauth.AccessTokenResult{}, identity.UnavailableError{}
		}
		if err != nil {
			out.Destroy()
			out = oauth.AccessTokenResult{}
		}
	}()
	observed, caller, at, err := s.link.authenticateProviderAccessToken(ctx, r)
	if err != nil {
		return out, err
	}
	account, err := s.link.directory.GetOwnedProviderAccount(ctx, r.TenantID, identity.UserID(caller.Request.Subject.ID), r.Access.Account)
	if err != nil {
		return out, err
	}
	if _, selected := s.link.oauth2Profiles[account.Account.Provider]; !selected {
		return out, identity.ForbiddenError{}
	}
	if err := s.admitRate(ctx, account); err != nil {
		return out, err
	}
	intent, err := s.intent(r)
	if err != nil {
		return out, err
	}
	p := &providerAccessTokenPhase{service: s, request: r, observed: observed, caller: caller, started: at}
	coordinator, registry, err := s.coordinator(p)
	if err != nil {
		return out, err
	}
	registration := kernel.OAuthAccountAccessTokenRegistration()
	scope := kernel.RequestKeyScope{TenantID: r.TenantID, ActorID: identity.ActorID(caller.Request.Subject.ID), ActorKind: authorization.SubjectUser, Method: "POST", RouteID: registration.Operation.OperationID}
	admission := caller.Clone()
	admission.Request.Resource = authorization.Resource{Type: "identity.request-admission", ID: authorization.ResourceID(scope.RouteID)}
	key, wire, err := coordinator.ResolvePreparedRequestKey(ctx, scope, r.Access.IdempotencyKey, intent, admission, registration, p)
	if err != nil {
		return out, err
	}
	defer clear(wire)
	input, err := s.link.openProviderAccessTokenInput(ctx, key, wire)
	if err != nil || input.Account.ID != r.Access.Account || input.ScopeDigest != providerAccessTokenScopeDigest(r.Access.CanonicalScopes()) {
		return out, identity.ForbiddenError{}
	}
	p.input = &input
	receipt, absent, err := p.history(ctx, coordinator)
	if err != nil {
		return out, err
	}
	if absent {
		if !input.validAt(at) {
			return out, identity.ForbiddenError{}
		}
		p.command, err = p.commandForOriginalSession()
		if err != nil {
			return out, err
		}
		p.plan, err = p.declaration(ctx, registry.Descriptors())
		if err != nil {
			return out, err
		}
		p.plan, err = coordinator.PrepareCommandPlan(input.binding(), p.command, p.plan)
		if err != nil {
			return out, err
		}
		receipt, err = p.execute(ctx, coordinator)
		if receipt.Outcome == identity.CommitOutcomeUnknown {
			return out, identity.UnknownCommitError{CommandID: input.binding().CommandID}
		}
		if err != nil {
			return out, err
		}
	}
	if err := validateProviderAccessTokenReceipt(input, receipt); err != nil {
		return out, err
	}
	return p.disclose(ctx)
}

func providerAccessTokenScopeDigest(scopes []string) [32]byte {
	if !rpTokenVaultScopes(scopes) {
		return [32]byte{}
	}
	// Each RFC 6749 scope token excludes spaces; this exact canonical list is
	// unambiguous without altering the authenticated provider response order.
	var frame []byte
	for i, scope := range scopes {
		if i > 0 && scopes[i-1] >= scope {
			return [32]byte{}
		}
		frame = append(frame, scope...)
		frame = append(frame, ' ')
	}
	return sha256.Sum256(frame)
}
