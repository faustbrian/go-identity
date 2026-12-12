package reference

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauthserver/base"
)

func (s *Server) oauthUserAPIKeyExchangeFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	n := s.state.features.oauthUserAPIKey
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
	// The native key source has one configured tenant. Ingress must resolve
	// the exact OAuth issuer to that tenant, never to a different tenant or
	// public realm. The native HTTP leaf also requires the exact issuer origin.
	if !slices.ContainsFunc(network.TenantHosts, func(binding identityhttp.TenantHost) bool {
		return binding.Host == host && binding.TenantID == n.tenant
	}) {
		return nil, identityhttp.ErrInvalidInput
	}
	h := n.http
	// A co-selected API-key management route can allow a larger JSON body.
	// The token routes retain their published smaller form and decode bounds.
	network.Limits.MaximumBodyBytes = min(network.Limits.MaximumBodyBytes, 16<<10)
	network.Limits.MaximumDecodedBytes = min(network.Limits.MaximumDecodedBytes, 16<<10)
	build := oauthhttp.NewFeature
	if h.Token {
		build = oauthhttp.NewFeatureWithModernUserAPIKeyExchange
		if n.legacy {
			build = oauthhttp.NewFeatureWithLegacyUserAPIKeyExchange
		}
	}
	feature, err := build(context.Background(), oauthhttp.FeatureConfig{
		Service: n.service, Token: h.Token, Introspect: h.Introspect, Revoke: h.Revoke, Network: network,
		Rate: oauthhttp.RateConfig{Shared: s.state.httpRate.backend, Namespace: h.Namespace, Now: time.Now, MaximumDuration: n.rateTimeout},
		Now:  time.Now, MaximumDuration: n.timeout,
	})
	if err != nil {
		return nil, err
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		return nil, err
	}
	for i := range operations {
		operations[i].Handler = &passkeyLifetimeHandler{state: s.state, next: operations[i].Handler}
	}
	feature, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server", Operations: operations})
	return &feature, err
}
