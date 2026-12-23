package oauth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	authentication "github.com/faustbrian/go-authentication"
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

// ErrKeySetUnavailable is what a SigningKeySet wraps when it cannot verify
// because it cannot obtain its keys at all, such as a key source outage.
// VerifyTokenCredential then reports Unavailable, a retryable outage, instead
// of InvalidProof. Implementations must never wrap it for an unknown or
// rotated-out kid or for a signature that does not verify: those prove the
// token is not acceptable, and reporting them as an outage would let a forged
// token keep its one-use transaction open for retries.
var ErrKeySetUnavailable = errors.New("oauth: signing keys unavailable")

// reportingKeySet records, for one verification, whether the configured key
// set signalled an outage; the strict validator otherwise folds every key-set
// error into a rejected token.
type reportingKeySet struct {
	set         SigningKeySet
	unavailable atomic.Bool
}

func (k *reportingKeySet) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	payload, err := k.set.VerifySignature(ctx, token)
	if err != nil && errors.Is(err, ErrKeySetUnavailable) {
		k.unavailable.Store(true)
	}
	return payload, err
}

// TokenCredentialVerifier is a provider that can verify directly presented
// ID tokens. AcceptsTokenCredentials reports whether this configuration
// enables them; a token-mode signin-start is refused when it does not.
type TokenCredentialVerifier interface {
	Provider
	AcceptsTokenCredentials() bool
	VerifyTokenCredential(context.Context, TokenCredential, string, time.Time) (ProviderIdentity, error)
}

// AcceptsTokenCredentials reports whether VerifyTokenCredential can accept any
// token: a ready generic profile with at least one platform audience.
func (p *OIDCProvider) AcceptsTokenCredentials() bool {
	return p != nil && p.ready() && !p.googleAccounts && len(p.config.PlatformAudiences) > 0
}

var _ TokenCredentialVerifier = (*OIDCProvider)(nil)

// singleAudience reports whether the validated payload names exactly one aud.
func singleAudience(token []byte) bool {
	parts := bytes.Split(token, []byte("."))
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(string(parts[1]))
	defer clear(payload)
	if err != nil {
		return false
	}
	var claims struct {
		Audience json.RawMessage `json:"aud"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return false
	}
	var one string
	if json.Unmarshal(claims.Audience, &one) == nil {
		return true
	}
	var many []string
	return json.Unmarshal(claims.Audience, &many) == nil && len(many) == 1
}

func validPlatformAudiences(audiences []string, clientID string) bool {
	if len(audiences) > maxPlatformAudiences {
		return false
	}
	seen := make(map[string]bool, len(audiences))
	for _, a := range audiences {
		if !visible(a, 1, 1024) || seen[a] || a == clientID {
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
// The token's aud must be exactly c.Audience, a single value that is in the
// configured PlatformAudiences allowlist; a token with more than one audience
// is refused even when its azp matches. Issuer, signature by the configured
// KeySet with the provider's pinned algorithms (alg none, HMAC and
// header-selected keys such as jku or x5u are never used), exp, iat and nbf
// are checked by the provider's strict validator with its bounded clock skew;
// nonce must equal the transaction nonce; and a token issued more than the
// clock skew before issuedAfter, the transaction start, is refused.
//
// A token carrying c_hash was issued in a front-channel hybrid response and is
// refused, because no authorization code is presented to bind it. at_hash is
// accepted unverified: native SDKs receive ID tokens from the provider's token
// endpoint alongside an access token the platform client does not present
// here, and the ID token's own signature, audience and nonce bind it.
// Providers without platform audiences, and the Google Accounts profile,
// refuse every token credential.
func (p *OIDCProvider) VerifyTokenCredential(ctx context.Context, c TokenCredential, nonce string, issuedAfter time.Time) (ProviderIdentity, error) {
	if ctx == nil || p == nil {
		return ProviderIdentity{}, failure(InvalidInput, nil)
	}
	// A closed or unready provider is an outage of this server, not a fault of
	// the token: it must stay retryable and never close a one-use transaction.
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed || !p.ready() {
		return ProviderIdentity{}, failure(Unavailable, nil)
	}
	if p.googleAccounts || len(p.config.PlatformAudiences) == 0 {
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
	keys := &reportingKeySet{set: p.config.KeySet}
	validator, err := authoidc.NewWithKeySet(config, keys)
	if err != nil {
		// The provider's own configuration was accepted at construction; a
		// per-call validator failure is ours, not the token's.
		return ProviderIdentity{}, failure(Unavailable, nil)
	}
	token := bytes.Clone(c.IDToken)
	defer clear(token)
	principal, err := validator.ValidateBearer(ctx, string(token))
	if err != nil {
		if ctx.Err() != nil {
			return ProviderIdentity{}, failure(Unknown, ctx)
		}
		// A key-set outage is retryable and must not be read as an unproven
		// token, which would close the one-use transaction.
		var authFailure *authentication.Failure
		if keys.unavailable.Load() || errors.As(err, &authFailure) && authFailure.Kind() == authentication.FailureUnavailable {
			return ProviderIdentity{}, failure(Unavailable, nil)
		}
		return ProviderIdentity{}, failure(InvalidProof, nil)
	}
	metadata, ok := validatedMetadata(token)
	if !ok || len(metadata.CodeHash) > 0 || !singleAudience(token) {
		return ProviderIdentity{}, failure(InvalidProof, nil)
	}
	verified, ok := p.projectValidatedIdentity(token, principal, metadata)
	if !ok || verified.Subject() == "" || verified.IDTokenIssuedAt().Before(issuedAfter.Add(-p.config.ClockSkew)) {
		return ProviderIdentity{}, failure(InvalidProof, nil)
	}
	verified.exchangeClientID, verified.exchangeProviderVersion = c.Audience, p.config.Version
	return verified, nil
}
