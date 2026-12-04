package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/session"
)

type accountUnlinkHTTPState struct{ config oauthhttp.AccountUnlinkConfig }

type socialAccountUnlinkHTTP struct {
	owner  *oauthpg.UnlinkService
	revoke bool
}

func (s socialAccountUnlinkHTTP) UnlinkAccount(ctx context.Context, in oauthhttp.AccountUnlinkInput) (identity.AccountUnlinkResult, error) {
	if s.revoke {
		return s.owner.UnlinkKeyedAndRevoke(ctx, oauthpg.KeyedUnlinkRequest(in))
	}
	return s.owner.UnlinkKeyed(ctx, oauthpg.KeyedUnlinkRequest(in))
}

func composeAccountUnlinkHTTP(c StoreConfiguration, social *socialOAuthState, sessions *sessionState, proofs *passwordVerificationState, rates *httpRateState) error {
	if c.SocialOAuth == nil || c.SocialOAuth.Unlink == nil || !c.SocialOAuth.Unlink.HTTP {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_account_unlink"}
	if social == nil || social.unlink == nil || sessions == nil || !sessions.reader.Configured() ||
		proofs == nil || proofs.cookie == nil || proofs.proofs == nil || rates == nil || c.HTTPRate == nil || c.Session == nil ||
		c.Session.Native.Execution.Clock == nil || c.HTTPSession == nil || c.HTTPSession.Transport != session.CredentialCookie ||
		c.HTTPSession.AccountSessions || c.HTTPPasswordVerification == nil || c.HTTPPasswordVerification.Transport != session.CredentialCookie ||
		c.SocialOAuth.Unlink.Primary.Transport != session.CredentialCookie {
		return invalid
	}
	origin := identityhttp.Origin(social.origin)
	if !slices.Contains(c.HTTPPasswordVerification.TrustedOrigins, origin) || !slices.Contains(c.HTTPSession.TrustedOrigins, origin) {
		return invalid
	}
	now := c.Session.Native.Execution.Clock.Now
	limiter, err := identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
		Shared: rates.backend, Namespace: c.HTTPRate.Namespace, Key: c.HTTPRate.IdentifierKey,
		Now: now, MaximumDuration: c.HTTPRate.MaximumDuration,
	})
	if err != nil {
		return err
	}
	social.unlinkHTTP = &accountUnlinkHTTPState{config: oauthhttp.AccountUnlinkConfig{
		Service: socialAccountUnlinkHTTP{owner: social.unlink}, Sessions: sessions.reader,
		Proofs: proofs.proofs, Rate: limiter, Cookie: sessions.config.Cookie,
		CSRFKeys: slices.Clone(c.Session.CSRFKeys), Origin: origin,
		PolicyRevision: social.version, Now: now, MaximumDuration: social.duration,
	}}
	if social.unlinkRevocation {
		social.unlinkHTTP.config.Revocation = socialAccountUnlinkHTTP{owner: social.unlink, revoke: true}
	}
	return nil
}

func (s *Server) accountUnlinkFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	social := s.state.features.socialOAuth
	if social == nil || social.unlinkHTTP == nil {
		return nil, nil
	}
	c := social.unlinkHTTP.config
	c.Network = network
	feature, err := oauthhttp.NewAccountUnlinkFeature(c)
	if err != nil {
		return nil, err
	}
	ops := feature.Operations()
	for i := range ops {
		ops[i].Handler = s.guardSessionLifetime(ops[i].Handler)
	}
	feature, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: feature.ID(), Operations: ops})
	return &feature, err
}
