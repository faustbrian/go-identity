package oauth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"fmt"

	authoidc "github.com/faustbrian/go-authentication/oidc"
)

// SignedAssertion borrows one bounded OIDC ID token for synchronous validation.
// It is not verified evidence or browser admission. The caller owns and clears
// IDToken after the call and must not mutate it during validation.
type SignedAssertion struct{ IDToken []byte }

// SignedAssertionNonce is the canonical original 32-byte nonce from trusted
// initiating custody, never a nonce selected from the submitted token.
type SignedAssertionNonce struct{ OriginalNonce string }

// VerifySignedAssertion validates only the configured strict generic OIDC
// profile, including its exact issuer/client, signature, nonce and time policy.
// Google-specific profiles remain on VerifyGoogleCredential. It performs no
// discovery, token exchange or UserInfo request; the borrowed key set may resolve
// verification keys and must honor context. Present at_hash/c_hash is rejected
// because this direct profile supplies neither original companion token nor code.
//
// Success returns provider evidence only, never local signup/link/session
// authority or one-use admission. Existing selected claims remain observations,
// not mailbox-based identity authority. Input/closed-profile failures return
// InvalidInput, invalid signed proof returns InvalidProof, and cancellation is
// Unavailable with errors.Is custody. All failures have zero identity projection.
// Calls are concurrency-safe for distinct borrowed input; close the provider
// only after admitted calls finish. No token bytes are retained after return.
func (p *OIDCProvider) VerifySignedAssertion(ctx context.Context, assertion SignedAssertion, nonce SignedAssertionNonce) (ProviderIdentity, error) {
	if ctx == nil || !p.ready() || p.googleAccounts || len(assertion.IDToken) == 0 || len(assertion.IDToken) > p.config.MaxTokenBytes || !canonical32(nonce.OriginalNonce) {
		return ProviderIdentity{}, failure(InvalidInput, ctx)
	}
	if ctx.Err() != nil {
		return ProviderIdentity{}, failure(Unavailable, ctx)
	}
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return ProviderIdentity{}, failure(InvalidInput, ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, p.config.Timeout)
	defer cancel()
	token := bytes.Clone(assertion.IDToken)
	defer clear(token)
	nonceCheck := authoidc.NonceValidatorFunc(func(_ context.Context, actual string) error {
		if subtle.ConstantTimeCompare([]byte(actual), []byte(nonce.OriginalNonce)) != 1 {
			return failure(InvalidProof, nil)
		}
		return nil
	})
	validator, err := authoidc.NewWithKeySet(validatorConfig(p.config, nonceCheck), p.config.KeySet)
	if err != nil {
		return ProviderIdentity{}, failure(InvalidProof, ctx)
	}
	principal, err := validator.ValidateBearer(ctx, string(token))
	if ctx.Err() != nil {
		return ProviderIdentity{}, failure(Unavailable, ctx)
	}
	if err != nil {
		return ProviderIdentity{}, failure(InvalidProof, ctx)
	}
	metadata, ok := validatedMetadata(token)
	if !ok || len(metadata.AccessHash) > 0 || len(metadata.CodeHash) > 0 {
		return ProviderIdentity{}, failure(InvalidProof, ctx)
	}
	verified, ok := p.projectValidatedIdentity(token, principal, metadata)
	if !ok {
		return ProviderIdentity{}, failure(InvalidProof, ctx)
	}
	return verified, nil
}

// Format redacts the borrowed assertion in every diagnostic format.
func (SignedAssertion) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.SignedAssertion(redacted)"))
}

// MarshalJSON refuses accidental credential export.
func (SignedAssertion) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText refuses accidental credential export.
func (SignedAssertion) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// Format redacts the original nonce in every diagnostic format.
func (SignedAssertionNonce) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.SignedAssertionNonce(redacted)"))
}

// MarshalJSON refuses accidental nonce export.
func (SignedAssertionNonce) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText refuses accidental nonce export.
func (SignedAssertionNonce) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }
