package reference

import (
	"context"
	"net/url"
	"slices"
	"strings"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauthserver/base"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

func (s *Server) oauthSessionAccessFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	n := s.state.features.oauthSessionAccess
	if n == nil || n.rate == nil {
		return nil, nil
	}
	issuer, err := url.Parse(n.issuer.String())
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	host := issuer.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if !slices.ContainsFunc(network.TenantHosts, func(binding identityhttp.TenantHost) bool {
		return binding.Host == host && binding.TenantID == n.tenant
	}) {
		return nil, identityhttp.ErrInvalidInput
	}
	sessions := s.state.features.session.reader
	origin := identityhttp.Origin(issuer.String())
	prepare, err := oauthhttp.NewSessionTokenPrepareFeature(context.Background(), oauthhttp.SessionTokenPrepareFeatureConfig{
		Sessions: sessions, Rate: n.rate, Network: network, SessionCookie: n.cookie,
		Origin: origin, Now: n.clock.Now, MaximumDuration: n.maximum,
		Prepare: func(ctx context.Context, input oauthhttp.SessionTokenPrepareHTTPInput) (oauthhttp.SessionTokenPrepareHTTPResult, error) {
			if input.TenantID != n.tenant {
				return oauthhttp.SessionTokenPrepareHTTPResult{}, oauth.ErrAccessDenied
			}
			result, err := n.proofs.Prepare(ctx, oauthpg.SessionAccessProofRequest{
				TenantID: input.TenantID, Session: input.Bearer, CSRF: input.CSRF,
				Origin: string(input.Origin), Network: input.ClientIP.String(), RequestKey: input.IdempotencyKey,
			})
			return oauthhttp.SessionTokenPrepareHTTPResult{Proof: result.Proof, GrantID: result.GrantID,
				ExpiresAt: result.ExpiresAt, Completion: result.Completion}, err
		},
	})
	if err != nil {
		return nil, err
	}
	exchange, err := oauthhttp.NewSessionTokenFeature(context.Background(), oauthhttp.SessionTokenFeatureConfig{
		Sessions: sessions, Rate: n.rate, Network: network, SessionCookie: n.cookie,
		Origin: origin, Now: n.clock.Now, MaximumDuration: n.maximum,
		Exchange: func(ctx context.Context, input oauthhttp.SessionTokenHTTPInput) (oauthhttp.SessionTokenHTTPResult, error) {
			if input.TenantID != n.tenant {
				return oauthhttp.SessionTokenHTTPResult{}, oauth.ErrAccessDenied
			}
			result, err := n.access.SessionToken(ctx, oauthpg.SessionTokenRequest{
				SessionAccessProofRequest: oauthpg.SessionAccessProofRequest{
					TenantID: input.TenantID, Session: input.Bearer, CSRF: input.CSRF,
					Origin: string(input.Origin), Network: input.ClientIP.String(), RequestKey: input.IdempotencyKey,
				},
				Proof: input.Proof, ProofCommandID: input.ProofCommandID, GrantID: input.GrantID,
			})
			return oauthhttp.SessionTokenHTTPResult{AccessToken: result.AccessToken, Scopes: result.Scopes,
				ExpiresAt: result.ExpiresAt, Completion: result.Completion}, err
		},
	})
	if err != nil {
		return nil, err
	}
	operations := append(prepare.Operations(), exchange.Operations()...)
	for i := range operations {
		operations[i].Handler = &passkeyLifetimeHandler{state: s.state, next: operations[i].Handler}
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: prepare.ID(), Operations: operations})
	return &feature, err
}
