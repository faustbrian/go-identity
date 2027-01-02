package oauth

import (
	"bytes"
	"context"
	"crypto/subtle"
	"fmt"
	"time"

	authoidc "github.com/faustbrian/go-authentication/oidc"
)

// #nosec G101 -- issuer URL, not a credential.
const appleCredentialIssuer = "https://appleid.apple.com"

// AppleCredential is a synchronous borrowed native Apple ID token, not verified
// identity. The caller owns clearing IDToken and must not mutate it during
// Verify. The verifier retains no token bytes and clears its own mutable copy;
// Go cannot guarantee erasure of compiler/runtime copies. Zero is invalid.
type AppleCredential struct{ IDToken []byte }

// Format redacts the borrowed token in every diagnostic format.
func (AppleCredential) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.AppleCredential(redacted)"))
}

// MarshalJSON refuses accidental token serialization.
func (AppleCredential) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText refuses accidental token serialization.
func (AppleCredential) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// AppleCredentialNonce contains the original canonical base64url 32-byte nonce
// bound by the caller's trusted initiating transaction. Never select it from
// inbound token/request data. Verify compares this exact value without hashing;
// the initiating owner must bind the value it actually sent to Apple. This
// projection grants no origin, transaction, one-use or replay authority. Zero is
// invalid, matching the native nonce contract of the other direct OIDC mode.
type AppleCredentialNonce struct{ OriginalNonce string }

// Format redacts the original nonce in every diagnostic format.
func (AppleCredentialNonce) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.AppleCredentialNonce(redacted)"))
}

// MarshalJSON refuses accidental nonce serialization.
func (AppleCredentialNonce) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText refuses accidental nonce serialization.
func (AppleCredentialNonce) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// AppleCredentialConfig is trusted startup configuration for native Apple ID
// tokens. ClientID is the exact intended native application audience, not a
// client identifier selected by the request. It must contain 1..1024 printable
// ASCII bytes and is never normalized. KeySet and Clock remain caller-owned
// and concurrency-safe; keys must verify Apple signatures and honor context.
// Clock must be nonblocking and panic-free. Nil Clock selects the system clock.
//
// Zero limits select a 16KiB token bound, 10s timeout and 60s clock skew. Token
// bounds are 256B..16KiB; timeout 1..30s; skew 1ns..5m. Skew applies to strict
// token validation but never extends the original signed expiry of evidence.
// Issuer and RS256 are fixed; no endpoint, algorithm or scope input exists.
type AppleCredentialConfig struct {
	ClientID           string
	KeySet             SigningKeySet
	Clock              Clock
	ClockSkew, Timeout time.Duration
	MaxTokenBytes      int
}

// Format redacts configuration and collaborator diagnostics.
func (AppleCredentialConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.AppleCredentialConfig(redacted)"))
}

// MarshalJSON refuses accidental configuration serialization.
func (AppleCredentialConfig) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText refuses accidental configuration serialization.
func (AppleCredentialConfig) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// AppleCredentialVerifier verifies only direct native Apple ID-token proof. It
// has no browser, authorization-code, refresh, scope, account-link or session
// authority. Configuration is immutable; calls are concurrency-safe with distinct
// borrowed inputs and trusted concurrent collaborators. No secret is retained
// and no Close operation is required. Its zero value is invalid.
type AppleCredentialVerifier struct{ config AppleCredentialConfig }

// NewAppleCredentialVerifier validates and snapshots configuration without I/O.
// KeySet supplies trusted Apple verification keys; this constructor neither
// discovers metadata nor selects keys from inbound claims. Invalid configuration
// returns InvalidInput and a nil verifier. Key/clock lifetimes remain the
// caller's responsibility.
func NewAppleCredentialVerifier(c AppleCredentialConfig) (*AppleCredentialVerifier, error) {
	if c.Clock == nil {
		c.Clock = systemClock{}
	}
	if c.Timeout == 0 {
		c.Timeout = 10 * time.Second
	}
	if c.ClockSkew == 0 {
		c.ClockSkew = time.Minute
	}
	if c.MaxTokenBytes == 0 {
		c.MaxTokenBytes = 16 << 10
	}
	if !visible(c.ClientID, 1, 1024) || c.KeySet == nil || c.Timeout < time.Second || c.Timeout > 30*time.Second || c.ClockSkew <= 0 || c.ClockSkew > 5*time.Minute || c.MaxTokenBytes < 256 || c.MaxTokenBytes > 16<<10 {
		return nil, failure(InvalidInput, nil)
	}
	if _, err := authoidc.NewWithKeySet(appleCredentialValidatorConfig(c, nil), c.KeySet); err != nil {
		return nil, failure(InvalidInput, nil)
	}
	return &AppleCredentialVerifier{config: c}, nil
}

// Format redacts configuration and collaborator diagnostics.
func (*AppleCredentialVerifier) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.AppleCredentialVerifier(redacted)"))
}

// MarshalJSON refuses accidental verifier serialization.
func (*AppleCredentialVerifier) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText refuses accidental verifier serialization.
func (*AppleCredentialVerifier) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// AppleCredentialIdentity is immutable verified provider evidence bound to one
// exact native application client. It is not authorization-code exchange proof,
// granted scope, verified email, local account/link or session authority. Zero
// means no verified evidence. Accessors deliberately disclose only selected
// identity/client/time values; diagnostics and serialization remain redacted.
type AppleCredentialIdentity struct {
	identity ProviderIdentity
	clientID string
}

// ProviderID returns apple for verified evidence, or empty for zero.
func (i AppleCredentialIdentity) ProviderID() string { return i.identity.ProviderID() }

// Issuer returns the exact verified Apple issuer, or empty for zero.
func (i AppleCredentialIdentity) Issuer() string { return i.identity.Issuer() }

// Subject returns the unchanged verified Apple subject, or empty for zero.
func (i AppleCredentialIdentity) Subject() string { return i.identity.Subject() }

// ClientID returns the exact configured and verified native audience, or empty
// for zero. It establishes no authorization-code exchange or local permission.
func (i AppleCredentialIdentity) ClientID() string { return i.clientID }

// AuthenticationTime returns only a present validated auth_time. Missing
// auth_time returns zero,false; ID-token issuance does not prove authentication
// freshness and never substitutes for native reauthentication authority.
func (i AppleCredentialIdentity) AuthenticationTime() (time.Time, bool) {
	return i.identity.AuthenticationTime()
}

// IDTokenIssuedAt returns the original validated iat, or zero for no evidence.
func (i AppleCredentialIdentity) IDTokenIssuedAt() time.Time { return i.identity.IDTokenIssuedAt() }

// IDTokenExpiresAt returns the original validated exp, never extended by skew.
func (i AppleCredentialIdentity) IDTokenExpiresAt() time.Time { return i.identity.IDTokenExpiresAt() }

// EvidenceExpiresAt is the absolute cutoff for this observation, equal to the
// original signed exp. Native proof must also respect its initiating transaction
// and local authority lifetimes; this observation does not renew them.
func (i AppleCredentialIdentity) EvidenceExpiresAt() time.Time { return i.identity.EvidenceExpiresAt() }

// Format redacts identity and native-client observations.
func (AppleCredentialIdentity) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.AppleCredentialIdentity(redacted)"))
}

// MarshalJSON refuses accidental identity/client observation serialization.
func (AppleCredentialIdentity) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText refuses accidental identity/client observation serialization.
func (AppleCredentialIdentity) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// Verify validates bounded original signed proof through authentication/oidc:
// exact Apple issuer, RS256, configured native audience/authorized party,
// signature, time and the trusted original nonce. Apple documents issuer,
// client, expiry and nonce checks in developer.apple.com/documentation/
// signinwithapple/verifying-a-user; appleid.apple.com's discovery and /auth/keys
// pin RS256, not the prose label E256. No algorithm is inferred from that label.
//
// No authorization, token, UserInfo or discovery request occurs. The configured
// key set may acquire public verification keys and must honor the bounded
// context. Present at_hash/c_hash, including null/empty, fail closed because
// this direct mode supplies no original access token or code for their checks.
//
// Invalid local input, nil context or nil/zero verifier returns InvalidInput;
// invalid signed proof returns InvalidProof. Cancellation/deadline returns
// Unavailable with errors.Is support. Every failure returns zero evidence and
// discards upstream diagnostics. No nonce consumption or replay prevention
// occurs: the caller must first admit the trusted native initiating transaction.
func (v *AppleCredentialVerifier) Verify(ctx context.Context, credential AppleCredential, nonce AppleCredentialNonce) (AppleCredentialIdentity, error) {
	if ctx == nil || v == nil || v.config.KeySet == nil || len(credential.IDToken) == 0 || len(credential.IDToken) > v.config.MaxTokenBytes || !canonical32(nonce.OriginalNonce) {
		return AppleCredentialIdentity{}, failure(InvalidInput, ctx)
	}
	if ctx.Err() != nil {
		return AppleCredentialIdentity{}, failure(Unavailable, ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, v.config.Timeout)
	defer cancel()

	token := bytes.Clone(credential.IDToken)
	defer clear(token)
	nonceCheck := authoidc.NonceValidatorFunc(func(_ context.Context, actual string) error {
		if subtle.ConstantTimeCompare([]byte(actual), []byte(nonce.OriginalNonce)) != 1 {
			return failure(InvalidProof, nil)
		}
		return nil
	})
	validator, err := authoidc.NewWithKeySet(appleCredentialValidatorConfig(v.config, nonceCheck), v.config.KeySet)
	if err != nil {
		return AppleCredentialIdentity{}, failure(InvalidProof, ctx)
	}
	principal, err := validator.ValidateBearer(ctx, string(token))
	if ctx.Err() != nil {
		return AppleCredentialIdentity{}, failure(Unavailable, ctx)
	}
	if err != nil {
		return AppleCredentialIdentity{}, failure(InvalidProof, ctx)
	}
	metadata, ok := validatedMetadata(token)
	// OIDC Core 3.1.3.6 binds a present hash to its original companion bytes.
	// Neither companion is available in this separate direct-token mode.
	if !ok || len(metadata.AccessHash) > 0 || len(metadata.CodeHash) > 0 {
		return AppleCredentialIdentity{}, failure(InvalidProof, ctx)
	}
	issuedAt, issuedOK := validatedNumericDate(metadata.IssuedAt)
	expiresAt, expiresOK := validatedNumericDate(metadata.ExpiresAt)
	// Expiry is the source proof's absolute cutoff, not exp plus clock skew
	// (OIDC Core 3.1.3.7). Never issue evidence already unusable at completion.
	if !issuedOK || !expiresOK || !expiresAt.After(v.config.Clock.Now()) {
		return AppleCredentialIdentity{}, failure(InvalidProof, ctx)
	}
	authenticatedAt := time.Time{}
	hasAuthenticationTime := len(metadata.AuthenticationTime) > 0
	if hasAuthenticationTime {
		authenticatedAt = principal.AuthenticatedAt()
	}
	cancellationCheckpoint(ctx, checkpointAppleVerified)
	if ctx.Err() != nil {
		return AppleCredentialIdentity{}, failure(Unavailable, ctx)
	}
	verified := ProviderIdentity{provider: "apple", issuer: principal.Issuer(), subject: principal.Subject(), authenticatedAt: authenticatedAt, hasAuthenticationTime: hasAuthenticationTime, idTokenIssuedAt: issuedAt, idTokenExpiresAt: expiresAt}
	return AppleCredentialIdentity{identity: verified, clientID: v.config.ClientID}, nil
}

func appleCredentialValidatorConfig(c AppleCredentialConfig, nonce authoidc.NonceValidator) authoidc.Config {
	return authoidc.Config{Issuer: appleCredentialIssuer, ClientID: c.ClientID, Algorithms: []string{"RS256"}, Clock: c.Clock, ClockSkew: c.ClockSkew, NonceValidator: nonce, MaxTokenBytes: c.MaxTokenBytes, MaxClaims: 128, MaxClaimDepth: 8}
}
