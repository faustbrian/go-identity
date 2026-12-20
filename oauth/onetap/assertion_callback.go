package onetap

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// AssertionConfig explicitly selects one strict generic OIDC assertion profile.
// Provider, exact tenant/origin/policy and Clock are trusted startup inputs with
// Config's borrowed lifetime rules. It selects no vendor endpoints, hosted-domain
// semantics, exchange, account mapping or browser renderer.
type AssertionConfig struct {
	Provider         *oauth.OIDCProvider
	TenantID         identity.TenantID
	Origin, PolicyID string
	PolicyVersion    uint64
	Clock            oauth.Clock
}

// AssertionCallback borrows one direct assertion and every double-submit cookie
// and body occurrence from one request. Origin is trusted transport context.
// This profile has no redirect. Do not retain, log or mutate borrowed input;
// clear assertion bytes after Validate returns.
type AssertionCallback struct {
	Origin                string
	CSRFCookies, CSRFBody []string
	Assertion             oauth.SignedAssertion
}

// AssertionValidator owns immutable generic assertion/browser policy only.
// Validation is read-only and concurrent for distinct borrowed input. It owns
// no transaction, one-use state, resource, goroutine or local session authority.
type AssertionValidator struct {
	policy   *Validator
	selected session.PreAuthProviderBinding
}

// NewAssertionValidator freezes the explicit generic OIDC callback profile
// without clock reads or I/O. Existing Google-only constructors are unchanged.
func NewAssertionValidator(c AssertionConfig) (*AssertionValidator, error) {
	p := c.Provider.Profile()
	if p.GoogleAccounts || p.ID == "" || p.Version == 0 || p.Issuer == "" || p.ClientID == "" || !p.NonceRequired || p.NonceBytes != 32 || !visible(string(c.TenantID), 128) || !visible(c.PolicyID, 128) || c.PolicyVersion == 0 || !canonicalOrigin(c.Origin) || c.Clock == nil {
		return nil, failure(InvalidInput, nil)
	}
	policy := &Validator{config: Config{Provider: c.Provider, TenantID: c.TenantID, Origin: c.Origin, PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion, Clock: c.Clock}, profile: p}
	return &AssertionValidator{policy: policy, selected: session.PreAuthProviderBinding{ProviderID: p.ID, ProviderVersion: p.Version, ClientID: p.ClientID, Mode: session.PreAuthProviderCallback}}, nil
}

// Validate checks exact original provider/client/browser/policy and double-submit
// CSRF before signed assertion work, then rechecks original expiry afterwards.
// The durable owner must still reserve and consume the original flow atomically
// with its account/session effects. Repeating this read grants no one-use claim.
func (v *AssertionValidator) Validate(ctx context.Context, b ProviderBoundAdapterBinding, c AssertionCallback) (ProviderBoundResult, error) {
	if ctx == nil || v == nil || v.policy == nil {
		return ProviderBoundResult{}, failure(InvalidInput, ctx)
	}
	if ctx.Err() != nil {
		return ProviderBoundResult{}, failure(Unavailable, ctx)
	}
	p := v.policy
	if c.Origin != p.config.Origin || !validCSRF(c.CSRFCookies, c.CSRFBody) || !p.matchesOriginalIntent(b.Expected.Intent) || b.Transaction.CheckProvider(p.config.Clock.Now(), b.Expected, v.selected, b.Cookie) != nil {
		return ProviderBoundResult{}, failure(Denied, ctx)
	}
	if len(c.Assertion.IDToken) == 0 || len(c.Assertion.IDToken) > p.profile.MaxTokenBytes {
		return ProviderBoundResult{}, failure(InvalidInput, ctx)
	}
	verified, err := p.config.Provider.VerifySignedAssertion(ctx, c.Assertion, oauth.SignedAssertionNonce{OriginalNonce: base64.RawURLEncoding.EncodeToString(b.Expected.Intent.Nonce[:])})
	if err != nil {
		if ctx.Err() != nil {
			return ProviderBoundResult{}, failure(Unavailable, ctx)
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return ProviderBoundResult{}, &Error{kind: Unavailable, cause: contextCause(err)}
		}
		var rejected *oauth.Error
		if errors.As(err, &rejected) && rejected.Kind() == oauth.InvalidInput {
			return ProviderBoundResult{}, failure(InvalidInput, ctx)
		}
		return ProviderBoundResult{}, failure(InvalidProof, ctx)
	}
	if ctx.Err() != nil {
		return ProviderBoundResult{}, failure(Unavailable, ctx)
	}
	if b.Transaction.CheckProvider(p.config.Clock.Now(), b.Expected, v.selected, b.Cookie) != nil {
		return ProviderBoundResult{}, failure(Denied, ctx)
	}
	original, err := b.Transaction.ProviderBindings()
	if err != nil {
		return ProviderBoundResult{}, failure(Denied, ctx)
	}
	return ProviderBoundResult{identity: verified, original: original}, nil
}

// Format redacts correlated startup policy and assertion input.
func (AssertionConfig) Format(s fmt.State, _ rune) { redact(s) }

// MarshalJSON refuses accidental private policy export.
func (AssertionConfig) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText refuses accidental private policy export.
func (AssertionConfig) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// Format redacts correlated browser and assertion input.
func (AssertionCallback) Format(s fmt.State, _ rune) { redact(s) }

// MarshalJSON refuses accidental browser/assertion export.
func (AssertionCallback) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText refuses accidental browser/assertion export.
func (AssertionCallback) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// Format redacts configured private assertion policy.
func (*AssertionValidator) Format(s fmt.State, _ rune) { redact(s) }

// MarshalJSON refuses accidental private validator export.
func (*AssertionValidator) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText refuses accidental private validator export.
func (*AssertionValidator) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }
