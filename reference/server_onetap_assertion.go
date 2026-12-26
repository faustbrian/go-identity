package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
)

func (s *Server) oneTapAssertionCallbackFeature(network identityhttp.NetworkConfig, n *oneTapState) (identityhttp.Feature, error) {
	if n == nil || !n.directAssertion || n.redirect || n.complete == nil {
		return identityhttp.Feature{}, identity.InvalidInputError{Field: oneTapReferenceField}
	}
	complete := func(ctx context.Context, in oauthhttp.OneTapAssertionHTTPInput) (oauthhttp.OneTapCallbackHTTPResult, error) {
		result, err := n.complete.AssertionCallback(ctx, oauthpg.OneTapAssertionCallbackRequest{FlowID: in.FlowID, FlowCookie: in.FlowCookie, Callback: in.Callback, Network: in.Network, Device: in.Device})
		return oauthhttp.OneTapCallbackHTTPResult{Session: result.Session, CSRF: result.CSRF}, err
	}
	config := oauthhttp.OneTapAssertionCallbackConfig{Network: network, Provider: n.profile, Complete: complete, Rate: s.state.httpRate.limiter, Cookie: n.finalCookie, FlowCookie: n.issuance.Cookie, Device: *s.state.features.httpPreAuth.device, CSRFCookie: n.csrfCookie, Origin: identityhttp.Origin(n.issuance.Origin), TenantID: n.tenant, Audience: n.audience, Now: n.issuance.Clock.Now, MaximumDuration: n.duration}
	if n.linkComplete != nil {
		config.Link = func(ctx context.Context, in oauthhttp.OneTapAssertionHTTPInput, link oauthhttp.OneTapLinkSession) (oauthhttp.OneTapLinkHTTPResult, error) {
			result, err := n.linkComplete.Link(ctx, oauthpg.OneTapLinkCallbackRequest{FlowID: in.FlowID, FlowCookie: in.FlowCookie, Session: link.Session, CSRFToken: link.CSRFToken, Callback: in.Callback, Network: in.Network, Device: in.Device})
			return oauthhttp.OneTapLinkHTTPResult{CommandID: result.CommandID, Outcome: result.Outcome, Replayed: result.Replayed, RetryAfter: result.RetryAfter}, err
		}
		config.RecoverLink = func(ctx context.Context, in oauthhttp.OneTapAssertionHTTPInput) (oauthhttp.OneTapLinkHTTPResult, error) {
			result, err := n.linkComplete.RecoverFlowLink(ctx, in.FlowID, in.FlowCookie)
			return oauthhttp.OneTapLinkHTTPResult{CommandID: result.CommandID, Outcome: result.Outcome, Replayed: result.Replayed, RetryAfter: result.RetryAfter}, err
		}
	}
	return oauthhttp.NewAssertionOneTapCallbackFeature(config)
}
