package oauth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"fmt"
	"slices"
	"time"

	authoidc "github.com/faustbrian/go-authentication/oidc"
)

// maxPlatformAudiences bounds the explicit platform client allowlist.
const maxPlatformAudiences = 8

// TokenCredential is a provider ID token presented directly by a platform
// client, with the exact platform client ID the token was issued to. The
// caller owns clearing IDToken and must not mutate it during verification.
type TokenCredential struct {
	IDToken  []byte
	Audience string
}

// Format redacts the credential.
func (TokenCredential) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.TokenCredential(redacted)"))
}

// MarshalJSON refuses credential serialization.
func (TokenCredential) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText refuses credential serialization.
func (TokenCredential) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

func validPlatformAudiences(audiences []string) bool {
	if len(audiences) > maxPlatformAudiences {
		return false
	}
	seen := make(map[string]bool, len(audiences))
	for _, a := range audiences {
		if !visible(a, 1, 1024) || seen[a] {
			return false
		}
		seen[a] = true
	}
	return true
}

// VerifyTokenCredential proves a directly presented ID token for this generic
// OIDC provider. It makes no network call and grants nothing by itself: the
// native owner must have consumed the one-use pre-auth transaction that holds
// nonce, and must apply the same account, collision and MFA policy as the
// redirect callback.
//
// The token must name exactly c.Audience, which must be in the configured
// PlatformAudiences allowlist (a multi-audience token also needs a matching
// azp). Issuer, signature with the provider's pinned algorithms, exp, iat and
// nbf are checked by the provider's strict validator with its bounded clock
// skew; nonce must equal the transaction nonce; and a token issued more than
// the clock skew before issuedAfter, the transaction start, is refused.
// Providers without platform audiences, and the Google Accounts profile,
// refuse every token credential.
func (p *OIDCProvider) VerifyTokenCredential(ctx context.Context, c TokenCredential, nonce string, issuedAfter time.Time) (ProviderIdentity, error) {
	if ctx == nil || p == nil || !p.ready() || p.googleAccounts || len(p.config.PlatformAudiences) == 0 {
		return ProviderIdentity{}, failure(InvalidInput, nil)
	}
	if len(c.IDToken) == 0 || len(c.IDToken) > p.config.MaxTokenBytes || !visible(c.Audience, 1, 1024) || !canonical32(nonce) || issuedAfter.IsZero() {
		return ProviderIdentity{}, failure(InvalidInput, nil)
	}
	if err := ctx.Err(); err != nil {
		return ProviderIdentity{}, failure(Unknown, ctx)
	}
	if !slices.Contains(p.config.PlatformAudiences, c.Audience) {
		return ProviderIdentity{}, failure(InvalidProof, nil)
	}
	nonceCheck := func(_ context.Context, actual string) error {
		if subtle.ConstantTimeCompare([]byte(actual), []byte(nonce)) != 1 {
			return failure(InvalidProof, nil)
		}
		return nil
	}
	config := validatorConfig(p.config, authoidc.NonceValidatorFunc(nonceCheck))
	config.ClientID = c.Audience
	validator, err := authoidc.NewWithKeySet(config, p.config.KeySet)
	if err != nil {
		return ProviderIdentity{}, failure(InvalidInput, nil)
	}
	token := bytes.Clone(c.IDToken)
	defer clear(token)
	principal, err := validator.ValidateBearer(ctx, string(token))
	if err != nil {
		if ctx.Err() != nil {
			return ProviderIdentity{}, failure(Unknown, ctx)
		}
		return ProviderIdentity{}, failure(InvalidProof, nil)
	}
	metadata, ok := validatedMetadata(token)
	if !ok {
		return ProviderIdentity{}, failure(InvalidProof, nil)
	}
	verified, ok := p.projectValidatedIdentity(token, principal, metadata)
	if !ok || verified.Subject() == "" || verified.IDTokenIssuedAt().Before(issuedAfter.Add(-p.config.ClockSkew)) {
		return ProviderIdentity{}, failure(InvalidProof, nil)
	}
	verified.exchangeClientID, verified.exchangeProviderVersion = c.Audience, p.config.Version
	return verified, nil
}
