// Package oauthserverbase composes opt-in OAuth token, introspection
// and revocation endpoints without linking the optional device implementation.
// Native OAuth services retain credential, grant, authority and storage ownership.
package oauthserverbase

import (
	"context"
	"fmt"
	"io"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	oauth "github.com/faustbrian/go-oauth-server"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
)

// FeatureConfig borrows the native OAuth service, strong rate store and prompt
// concurrent clock for the lifetime of its handlers. Network is copied; earlier
// request deadlines win over MaximumDuration (1ms..30s). Native RFC8414
// configuration supplies trusted issuer/endpoint availability without storage IO.
// Each route is independently opt-in; Token selects Basic client_credentials.
// Human code/refresh, workload and USER/organization-key exchange
// require their explicit constructors. No device, discovery, password, session
// or other grant endpoints are implicitly selected.
// Constructors start no goroutines and own none of the borrowed resources.
type FeatureConfig struct {
	Service                   *oauth.Service
	Token, Introspect, Revoke bool
	Network                   identityhttp.NetworkConfig
	Rate                      RateConfig
	Now                       func() time.Time
	MaximumDuration           time.Duration
}

// Format redacts the borrowed configuration and credential-bearing service.
func (FeatureConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthserverbase.FeatureConfig(redacted)")
}

// RateConfig borrows one concurrency-safe strong rate backend and a prompt,
// trusted concurrent clock. Namespace is immutable deployment rate identity;
// changing it resets budgets. MaximumDuration is 1ms..2s. There is no local
// fallback, background work or ownership of the borrowed store.
type RateConfig struct {
	Shared          ratelimit.StrictBackend
	Namespace       string
	Now             func() time.Time
	MaximumDuration time.Duration
}

// NewFeature freezes ordinary workload operations and their OpenAPI projection.
// Missing or incompatible selected dependencies return no partial feature.
// It performs no client authentication, admission, network or database IO.
func NewFeature(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeature(ctx, transportConfig(c))
}

// NewFeatureWithWorkloadExchange explicitly selects restricted RFC8693 workload
// access-token exchange on the Basic token route. Token and native workload
// exchange must both be enabled. Human, API-key, device and private exchange
// remain unselected, including on a mixed native issuer.
func NewFeatureWithWorkloadExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeatureWithWorkloadExchange(ctx, transportConfig(c))
}

// NewFeatureWithModernUserAPIKeyExchange selects only modern USER-key exchange
// and its opaque descendants on the Basic token route. Token and the actual
// native modern USER source and keyed recovery must be enabled. Exactly one
// original Idempotency-Key is required; uncertain retries retain that key and
// identical intent. Committed replays return invalid_grant without a token.
// Workload, human, legacy, organization, device and private exchange remain
// unselected.
func NewFeatureWithModernUserAPIKeyExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeatureWithModernUserAPIKeyExchange(ctx, transportConfig(c))
}

// NewFeatureWithModernOrganizationAPIKeyExchange selects only modern
// organization keys and their opaque descendants on the Basic token route.
// Token and the actual native organization source and keyed recovery must be
// enabled. Exactly one original Idempotency-Key is required; uncertain retries
// retain that key and identical intent. Committed replays return invalid_grant
// without a token. USER, workload, human, legacy, device and private exchange
// remain unselected.
func NewFeatureWithModernOrganizationAPIKeyExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeatureWithModernOrganizationAPIKeyExchange(ctx, transportConfig(c))
}

// NewFeatureWithLegacyUserAPIKeyExchange selects the existing bare legacy USER
// key and its opaque descendants on the Basic token route. Token and native
// legacy USER recovery must be enabled. Only UTF-8 form input is accepted;
// the decoded bare subject is 1..4096 bytes and is passed unchanged.
// Exactly one original Idempotency-Key is required. After uncertainty, reuse
// the same key and intent; committed replay returns invalid_grant without a
// credential. It does not select modern, organization or other grant sources.
func NewFeatureWithLegacyUserAPIKeyExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeatureWithLegacyUserAPIKeyExchange(ctx, transportConfig(c))
}

// NewFeatureWithConfidentialCode explicitly selects human authorization-code/
// S256 and refresh grants on the existing Basic token route. Token and native
// code/refresh discovery must be enabled. Fresh known-committed output alone
// can reveal access, optional rotated refresh and selected ID-token custody.
// No proprietary retry header or other grant, authorization or UserInfo route
// is selected; Introspect and Revoke remain independent.
func NewFeatureWithConfidentialCode(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeatureWithConfidentialCode(ctx, transportConfig(c))
}

// NewFeatureWithConfidentialCodeAndHumanExchange adds restricted RFC8693 human
// opaque-access exchange to confidential code/S256 and refresh on the same
// token route. Token and native HumanCodeExchange policy must be enabled.
// Native configured confidential human clients, current authority, lineage,
// scope, target and expiry own exchange. Workload, API-key, public and private
// grants remain unselected; introspection and revocation remain independent.
func NewFeatureWithConfidentialCodeAndHumanExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeatureWithConfidentialCodeAndHumanExchange(ctx, transportConfig(c))
}

// NewFeatureWithPublicCode selects human code/S256 and refresh, plus optional
// revocation, with native public-none and Basic support. It does not import
// device support or select introspection.
func NewFeatureWithPublicCode(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeatureWithPublicCode(ctx, transportConfig(c))
}

func transportConfig(c FeatureConfig) transport.FeatureConfig {
	return transport.FeatureConfig{Service: c.Service, Token: c.Token, Introspect: c.Introspect, Revoke: c.Revoke,
		Network: c.Network, Rate: transport.RateConfig(c.Rate), Now: c.Now, MaximumDuration: c.MaximumDuration}
}
