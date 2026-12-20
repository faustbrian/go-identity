package reference

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	ssohttp "github.com/faustbrian/go-identity/http/sso"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// EnterpriseSSODiscoveryConfiguration opts only the selected static OIDC
// provider, organization and exact domain into anonymous discovery. Discovery
// still reads current native provider and organization proof on every call;
// this policy grants no routing, authentication or sign-in authority. The
// graph's shared counter policy must be built with risk.NewSSODiscoveryPolicy.
type EnterpriseSSODiscoveryConfiguration struct {
	RequiresConfirmation bool
}

func composeEnterpriseSSODiscovery(selection *EnterpriseSSODiscoveryConfiguration, router *ssopg.ProviderRouter,
	evaluation risk.Evaluator, tenant identity.TenantID, profile ssopg.StaticOIDCLoginProfile,
) (*ssopg.ProviderDiscovery, error) {
	if selection == nil {
		return nil, nil
	}
	return ssopg.NewProviderDiscovery(router, evaluation, ssopg.ProviderDiscoveryConfig{
		TenantID: tenant,
		Advertisements: []ssopg.ProviderDiscoveryAdvertisement{{OrganizationID: profile.OrganizationID,
			ProviderID: profile.ProviderID, Domain: profile.Domain, RequiresConfirmation: selection.RequiresConfirmation}},
	})
}

// SSODiscoveryRequest supplies trusted invocation scope to the selected native
// discovery owner. Peer must come from the trusted transport and DeviceID from
// the protected browser-device codec, never arbitrary browser input. Input is
// the bounded domain/email hint; its local part is not used to find an account.
type SSODiscoveryRequest struct {
	TenantID identity.TenantID
	Peer     netip.Addr
	DeviceID string
	Input    sso.DiscoverRequest
}

func (SSODiscoveryRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.SSODiscoveryRequest(redacted)"))
}

func (SSODiscoveryRequest) MarshalJSON() ([]byte, error) { return nil, sso.ErrSensitiveSerialization }
func (SSODiscoveryRequest) MarshalText() ([]byte, error) { return nil, sso.ErrSensitiveSerialization }

// DiscoverSSO performs counted, audited discovery through the selected native
// owner after graph initialization. A match is only a safe provider choice,
// never authentication, organization membership or sign-in authority. Calls
// observe graph shutdown and the caller's earlier deadline; no result is cached.
func (f FeatureSet) DiscoverSSO(ctx context.Context, request SSODiscoveryRequest) (sso.DiscoverResult, error) {
	w, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return sso.DiscoverResult{}, err
	}
	defer done()
	native := f.state.features.enterpriseOIDC
	if native == nil || native.discovery == nil {
		return sso.DiscoverResult{}, identity.UnavailableError{}
	}
	service, err := native.discovery.ForTenantBrowser(request.TenantID, request.Peer, request.DeviceID)
	if err != nil {
		return sso.DiscoverResult{}, err
	}
	return service.Discover(w, request.Input)
}

func (s *Server) appendEnterpriseSSODiscovery(start identityhttp.Feature, network identityhttp.NetworkConfig) (identityhttp.Feature, error) {
	f := s.state.features
	native := f.enterpriseOIDC
	if !native.exposeDiscovery {
		return start, nil
	}
	if native.discovery == nil || f.httpPreAuth == nil || f.httpPreAuth.device == nil || s.state.httpRate == nil {
		return identityhttp.Feature{}, identity.InvalidInputError{Field: "reference_enterprise_sso_discovery"}
	}
	feature, err := ssohttp.NewFeature(ssohttp.Config{Network: network, BrowserDevice: *f.httpPreAuth.device,
		Discovery: native.discovery, Rate: s.state.httpRate.limiter, Now: time.Now, MaximumDuration: min(native.duration, 5*time.Second)})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: start.ID(), Operations: append(start.Operations(), feature.Operations()...)})
}
