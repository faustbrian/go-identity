package reference

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauthserver"
)

func (s *Server) oauthDeviceFeatures(network identityhttp.NetworkConfig) ([]identityhttp.Feature, error) {
	n := s.state.features.oauthDevice
	if n == nil || n.transport == nil {
		return nil, nil
	}
	issuer, err := url.Parse(n.issuer)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	host := issuer.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	var tenantMatched bool
	for _, binding := range network.TenantHosts {
		if binding.Host == host && binding.TenantID == n.scope.TenantID {
			tenantMatched = true
			break
		}
	}
	if !tenantMatched {
		return nil, identityhttp.ErrInvalidInput
	}

	features, err := oauthhttp.NewFeaturesWithDevice(context.Background(), oauthhttp.FeatureConfig{
		Service: n.core, Network: network, Now: time.Now, MaximumDuration: n.maximum,
		Rate: oauthhttp.RateConfig{Shared: s.state.httpRate.backend, Namespace: n.transport.Namespace, Now: time.Now, MaximumDuration: n.rateBudget},
	}, oauthhttp.DeviceFeatureConfig{Service: n.native, SessionCookie: n.cookie})
	if err != nil {
		return nil, err
	}
	var safe *identityhttp.SafeRateLimiter
	release := func() {
		if safe != nil {
			_ = safe.Close()
		}
	}
	if n.accessSigning != nil {
		// JWT access: the issuer's only JWKS route, bound to the signing
		// service of the same authority and store that signs its tokens. It
		// wraps the issuer feature, which must be present.
		issuerFeature := slices.IndexFunc(features, func(f identityhttp.Feature) bool { return f.ID() == "oauth-server" })
		if issuerFeature < 0 {
			return nil, identityhttp.ErrInvalidInput
		}
		safe, err = identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{
			Shared: s.state.httpRate.backend, Namespace: n.transport.Namespace, Now: time.Now, MaximumDuration: n.rateBudget,
			Degraded: n.transport.Degraded, EmergencyMaximumKeys: n.transport.EmergencyMaximumKeys,
		})
		if err != nil {
			return nil, err
		}
		//glippy:ignore context/no-background -- server construction has no request lifecycle; same root as the issuer features above
		features[issuerFeature], err = oauthhttp.NewFeatureWithOAuthJWKS(context.Background(), features[issuerFeature], oauthhttp.OAuthJWKSConfig{
			Service: n.core, Signing: n.accessSigning, Network: network, SafeRate: safe, MaximumDuration: min(n.maximum, 5*time.Second),
		})
		if err != nil {
			release()
			return nil, err
		}
	}
	for i, feature := range features {
		ops := feature.Operations()
		for j := range ops {
			ops[j].Handler = &passkeyLifetimeHandler{state: s.state, next: ops[j].Handler}
		}
		var requires []identityhttp.ModuleID
		if feature.ID() == "oauth-server/device" {
			// Device polling is served on its issuer contribution's token route.
			requires = []identityhttp.ModuleID{"oauth-server"}
		}
		features[i], err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: feature.ID(), Requires: requires, Operations: ops})
		if err != nil {
			release()
			return nil, err
		}
	}
	return features, nil
}
