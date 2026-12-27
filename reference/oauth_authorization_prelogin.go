package reference

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

// ComposeStoresWithOAuthPublicOIDCPrelogin selects signed, cookie-bound
// authorization before password sign-in on the minimal public openid issuer.
// The original issuer, session transaction and bearer UserInfo owners remain
// authoritative. HTTP is separately opt-in through HTTPOAuthPublicOIDC.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServerOIDC).
func ComposeStoresWithOAuthPublicOIDCPrelogin(c StoreConfiguration, d ReferenceDependencies, selection oauthpg.AuthorizationPreloginConfig) (StoreSet, error) {
	if c.OAuthPublicOIDC == nil || c.OAuthConfidentialOIDC != nil || c.HTTPOAuthConfidentialOIDC != nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_authorization_prelogin"}
	}
	selection.LookupKeys = slices.Clone(selection.LookupKeys)
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oidcAuthorizationPrelogin: &selection})
}

type oauthAuthorizationPreloginState struct {
	service *oauth.AuthorizationPreloginService
	native  *oauthpg.Store
}

// OAuthAuthorizationPreloginService exposes the selected original signed
// context and native interaction under graph lifetime and tenant admission.
type OAuthAuthorizationPreloginService struct{ state *storeState }

// OAuthAuthorizationPrelogin obtains a selected handle without I/O. It neither
// initializes storage nor enables HTTP or issuance on an unselected graph.
func (f FeatureSet) OAuthAuthorizationPrelogin() (*OAuthAuthorizationPreloginService, error) {
	s := f.state
	if s == nil {
		return nil, identity.InvalidInputError{Field: "reference_oauth_authorization_prelogin"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.features == nil || !s.features.composed || s.features.oauthConfidentialOIDC == nil || s.features.oauthConfidentialOIDC.prelogin == nil {
		return nil, identity.UnavailableError{}
	}
	return &OAuthAuthorizationPreloginService{state: s}, nil
}

func (f *OAuthAuthorizationPreloginService) enter(ctx context.Context, tenant identity.TenantID) (context.Context, *oauthAuthorizationPreloginState, func(), error) {
	if f == nil || f.state == nil {
		return nil, nil, nil, identity.InvalidInputError{Field: "reference_oauth_authorization_prelogin"}
	}
	w, done, err := (composedPasswordReset{state: f.state}).enter(ctx, tenant)
	if err != nil {
		return nil, nil, nil, err
	}
	n := f.state.features.oauthConfidentialOIDC
	if n == nil || n.prelogin == nil || n.prelogin.service == nil || n.prelogin.native == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return w, n.prelogin, done, nil
}

// Begin issues only the original commit-gated flow and signed context.
func (f *OAuthAuthorizationPreloginService) Begin(ctx context.Context, r oauth.AuthorizationPreloginRequest) (oauth.AuthorizationPreloginResult, error) {
	w, owner, done, err := f.enter(ctx, r.TenantID)
	if err != nil {
		return oauth.AuthorizationPreloginResult{}, err
	}
	defer done()
	return owner.service.Begin(w, r)
}

// ClientGetPublicPrelogin discloses only the original minimal display result.
func (f *OAuthAuthorizationPreloginService) ClientGetPublicPrelogin(ctx context.Context, r oauth.ClientGetPublicPreloginRequest) (oauth.ClientGetPublicPreloginResult, error) {
	w, owner, done, err := f.enter(ctx, r.TenantID)
	if err != nil {
		return oauth.ClientGetPublicPreloginResult{}, err
	}
	defer done()
	return owner.service.ClientGetPublicPrelogin(w, r)
}

// Authorize atomically consumes the original signed transaction using the
// current browser session and the original native authorization Work.
func (f *OAuthAuthorizationPreloginService) Authorize(ctx context.Context, r oauth.AuthorizationPreloginContinueRequest) (oauth.AuthorizeResult, error) {
	w, owner, done, err := f.enter(ctx, r.TenantID)
	if err != nil {
		return oauth.AuthorizeResult{}, err
	}
	defer done()
	return owner.service.Authorize(w, r)
}

// RecoverAuthorization queries historical outcome only through the original
// native coordinator. It does not execute, redeliver or renew credentials.
func (f *OAuthAuthorizationPreloginService) RecoverAuthorization(ctx context.Context, r oauthpg.RecoveryRequest) (oauthpg.RecoveryResult, error) {
	if r.OperationID != "identity.oauth-server.authorize" {
		return oauthpg.RecoveryResult{}, oauth.ErrInvalidRequest
	}
	w, owner, done, err := f.enter(ctx, r.TenantID)
	if err != nil {
		return oauthpg.RecoveryResult{}, err
	}
	defer done()
	return owner.native.Recover(w, r)
}

func (*OAuthAuthorizationPreloginService) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.OAuthAuthorizationPreloginService(redacted)"))
}
func (*OAuthAuthorizationPreloginService) LogValue() slog.Value {
	return slog.StringValue("reference.OAuthAuthorizationPreloginService(redacted)")
}
func (*OAuthAuthorizationPreloginService) MarshalJSON() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}
func (*OAuthAuthorizationPreloginService) MarshalText() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}
