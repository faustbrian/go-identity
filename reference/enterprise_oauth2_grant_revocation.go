package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// EnterpriseOAuth2GrantRevocationConfiguration selects native revocation at
// one explicit same-origin HTTPS endpoint. The original installed provider and
// current credential generation remain native-owned. Before any operation, the
// native owner requires this URL to equal authenticated installed metadata.
// Construction performs no provider I/O; empty explicit configuration is invalid.
type EnterpriseOAuth2GrantRevocationConfiguration struct {
	EndpointURL string
}

func (EnterpriseOAuth2GrantRevocationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.EnterpriseOAuth2GrantRevocationConfiguration(redacted)"))
}
func (EnterpriseOAuth2GrantRevocationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (EnterpriseOAuth2GrantRevocationConfiguration) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// EnterpriseOAuth2GrantRevocationService borrows this graph's selected native
// owner and lifetime. It owns no token custody, protocol, retry or alternate
// authority. Calls are concurrency-safe; native current authority and the shared
// grant-generation fence control every operation. Zero handles deny.
type EnterpriseOAuth2GrantRevocationService struct{ state *storeState }

func composeEnterpriseOAuth2GrantRevocation(selected *EnterpriseOAuth2GrantRevocationConfiguration,
	completion *ssopg.ProviderOAuth2LoginCompletionService, validation session.ServiceConfig, profile ssopg.StaticOAuth2LoginProfile,
) (*ssopg.ProviderGrantRevocationService, error) {
	if selected == nil {
		return nil, nil
	}
	if selected.EndpointURL == "" {
		return nil, sso.ErrInvalidInput
	}
	return ssopg.NewProviderGrantRevocationService(completion, ssopg.ProviderGrantRevocationConfig{
		Session: validation,
		Endpoints: []ssopg.ProviderGrantRevocationEndpoint{{
			OrganizationID: profile.OrganizationID, ProviderID: profile.ProviderID, URL: selected.EndpointURL,
		}},
	})
}

// EnterpriseOAuth2GrantRevocation returns an explicitly selected Go-only handle
// without I/O. Login, refresh or retained history alone does not expose it.
// Calls require graph initialization and deny after the original graph closes.
func (f FeatureSet) EnterpriseOAuth2GrantRevocation() (*EnterpriseOAuth2GrantRevocationService, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	if f.state.closed || f.state.features == nil || !f.state.features.composed ||
		f.state.features.enterpriseOAuth2 == nil || f.state.features.enterpriseOAuth2.grantRevocation == nil {
		return nil, identity.UnavailableError{}
	}
	return &EnterpriseOAuth2GrantRevocationService{state: f.state}, nil
}

// Revoke passes the exact original typed request and current cookie/origin/CSRF
// to the native owner unchanged. Reuse the same original idempotency key after
// an ambiguous reply, never a new attempt. Local commit, provider disposition and
// LocalErased remain separate native result fields; no provider token is returned.
func (s *EnterpriseOAuth2GrantRevocationService) Revoke(ctx context.Context, request sso.RevokeEnterpriseToken,
	browser ssopg.ProviderGrantRevocationBrowser,
) (ssopg.ProviderGrantRevocationResult, error) {
	if s == nil || s.state == nil {
		return ssopg.ProviderGrantRevocationResult{}, identity.UnavailableError{}
	}
	work, done, err := s.state.enterFeature(ctx, true)
	if err != nil {
		return ssopg.ProviderGrantRevocationResult{}, err
	}
	defer done()
	selected := s.state.features.enterpriseOAuth2
	if selected == nil || selected.grantRevocation == nil {
		return ssopg.ProviderGrantRevocationResult{}, identity.UnavailableError{}
	}
	return selected.grantRevocation.Revoke(work, request, browser)
}
