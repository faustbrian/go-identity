package reference

import (
	"context"
	"net/url"
	"strings"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauthserver"
)

func (s *Server) oauthWorkloadFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	n := s.state.features.oauthWorkload
	if n == nil || n.http == nil {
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
	var tenant string
	for _, binding := range network.TenantHosts {
		if binding.Host == host {
			tenant = string(binding.TenantID)
			break
		}
	}
	if tenant == "" {
		return nil, identityhttp.ErrInvalidInput
	}
	// Reference guardTenant and the HTTP tenant rate bucket resolve this host.
	// Native workload authority instead comes from immutable client registration.
	// Reject conflicting deployment identities before either owner can be used.
	for _, scope := range n.scopes {
		if string(scope.TenantID) != tenant {
			return nil, identityhttp.ErrInvalidInput
		}
	}
	h := n.http
	build := oauthhttp.NewFeature
	if h.WorkloadExchange {
		build = oauthhttp.NewFeatureWithWorkloadExchange
	}
	feature, err := build(context.Background(), oauthhttp.FeatureConfig{Service: n.native, Token: h.Token, Introspect: h.Introspect, Revoke: h.Revoke, Network: network, Rate: oauthhttp.RateConfig{Shared: s.state.httpRate.backend, Namespace: h.Namespace, Now: time.Now, MaximumDuration: n.rateMaximum}, Now: time.Now, MaximumDuration: n.maximum})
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
		// service of the same authority and store that signs its tokens.
		safe, err = identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{
			Shared: s.state.httpRate.backend, Namespace: h.Namespace, Now: time.Now, MaximumDuration: n.rateMaximum,
			Degraded: h.Degraded, EmergencyMaximumKeys: h.EmergencyMaximumKeys,
		})
		if err != nil {
			return nil, err
		}
		//glippy:ignore context/no-background -- server construction has no request lifecycle; same root as the issuer feature above
		feature, err = oauthhttp.NewFeatureWithOAuthJWKS(context.Background(), feature, oauthhttp.OAuthJWKSConfig{
			Service: n.native, Signing: n.accessSigning, Network: network, SafeRate: safe, MaximumDuration: min(n.maximum, 5*time.Second),
		})
		if err != nil {
			release()
			return nil, err
		}
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		release()
		return nil, err
	}
	for i := range ops {
		ops[i].Handler = &passkeyLifetimeHandler{state: s.state, next: ops[i].Handler}
	}
	feature, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server", Operations: ops})
	if err != nil {
		release()
		return nil, err
	}
	return &feature, nil
}
