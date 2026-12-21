package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// EnterpriseOAuth2GrantRefreshService borrows this graph's lifetime and selected
// native OAuth2 refresh owner. It adds no token custody, protocol implementation,
// session issuance, HTTP route or retry loop. Calls are concurrency-safe; native
// authority and the shared grant-generation fence remain authoritative.
type EnterpriseOAuth2GrantRefreshService struct{ state *storeState }

func composeEnterpriseOAuth2GrantRefresh(selected bool, completion *ssopg.ProviderOAuth2LoginCompletionService,
	validation session.ServiceConfig, profile ssopg.StaticOAuth2LoginProfile,
) (*ssopg.ProviderGrantRefreshService, error) {
	if !selected {
		return nil, nil
	}
	return ssopg.NewProviderGrantRefreshService(completion, ssopg.ProviderGrantRefreshConfig{
		Session: validation,
		Providers: []ssopg.ProviderGrantRefreshProvider{{
			OrganizationID: profile.OrganizationID, ProviderID: profile.ProviderID,
		}},
	})
}

// EnterpriseOAuth2GrantRefresh returns the explicitly selected Go-only refresh
// handle without I/O. Login selection or retained migration history alone does
// not expose it. Operations require initialization and deny after graph Close.
func (f FeatureSet) EnterpriseOAuth2GrantRefresh() (*EnterpriseOAuth2GrantRefreshService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed ||
		f.state.features.enterpriseOAuth2 == nil || f.state.features.enterpriseOAuth2.grantRefresh == nil {
		return nil, identity.UnavailableError{}
	}
	return &EnterpriseOAuth2GrantRefreshService{state: f.state}, nil
}

// Refresh passes the original typed request and current cookie/origin/CSRF to
// the native owner unchanged. Reuse its exact original idempotency key after
// ambiguous or committed outcomes; a returned successor reference does not
// establish that the successor is still current. Provider disposition and local
// commit remain separate native result fields; no provider tokens are returned.
func (s *EnterpriseOAuth2GrantRefreshService) Refresh(ctx context.Context, request sso.RefreshEnterpriseToken,
	browser ssopg.ProviderGrantRefreshBrowser,
) (ssopg.ProviderGrantRefreshResult, error) {
	if s == nil || s.state == nil {
		return ssopg.ProviderGrantRefreshResult{}, identity.UnavailableError{}
	}
	work, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return ssopg.ProviderGrantRefreshResult{}, err
	}
	defer done()
	selected := s.state.features.enterpriseOAuth2
	if selected == nil || selected.grantRefresh == nil {
		return ssopg.ProviderGrantRefreshResult{}, identity.UnavailableError{}
	}
	return selected.grantRefresh.Refresh(work, request, browser)
}
