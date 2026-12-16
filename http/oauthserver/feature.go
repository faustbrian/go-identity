// Package oauthserverhttp composes opt-in OAuth token, introspection
// and revocation endpoints. OAuth core/native adapters retain all credential,
// grant, current-authority, transaction and recovery ownership.
package oauthserverhttp

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	"github.com/faustbrian/go-oauth-server/device"
)

// FeatureConfig borrows the configured native OAuth service, strong rate store
// and prompt concurrent clock for the lifetime of returned handlers. Network is
// copied; earlier request deadlines win over MaximumDuration (1ms..30s).
// Native RFC8414 configuration supplies trusted issuer/endpoint availability
// without storage IO; this feature does not register a discovery endpoint.
//
// Each route is independently opt-in. Token selects client_credentials with
// confidential Basic authentication. Human code/refresh, exchange and device variants require
// their separate constructors. Introspect requires native owning-client introspection.
// Constructors allocate no durable state, start no goroutines and own none of
// the borrowed service/store resources. Consumers must use a real configured
// native service, not supply missing authentication or transaction callbacks.
type FeatureConfig struct {
	Service                   *oauth.Service
	Token, Introspect, Revoke bool
	Network                   identityhttp.NetworkConfig
	Rate                      RateConfig
	Now                       func() time.Time
	MaximumDuration           time.Duration
}

func (FeatureConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthserverhttp.FeatureConfig(redacted)")
}

// NewFeature freezes one complete selected contribution and its OpenAPI wire
// definitions. Native discovery is read only as a configured capability/issuer
// projection; no public metadata route is implicitly exposed. Missing or
// incompatible selected dependencies return no partial feature. It performs no
// client authentication, admission, network or database IO.
func NewFeature(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeature(ctx, transportConfig(c))
}

// NewFeatureWithWorkloadExchange selects the restricted RFC 8693 workload
// access-token grant on the existing Basic token route. Token and explicit
// native workload exchange must both be enabled. Human, API-key, device and
// private exchange are not selected even on a mixed native issuer. The
// default constructor remains client-credentials only.
func NewFeatureWithWorkloadExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeatureWithWorkloadExchange(ctx, transportConfig(c))
}

// NewFeatureWithModernUserAPIKeyExchange selects modern USER-key exchange and
// its opaque descendants from configured Basic clients. Token and the actual
// native modern USER source and keyed recovery must be enabled. Exactly one
// original Idempotency-Key is required; uncertain retries retain that key and
// identical intent. Committed replays return invalid_grant without a token.
// Other exchange and issuance profiles remain unselected; introspection and
// revocation are independent.
func NewFeatureWithModernUserAPIKeyExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeatureWithModernUserAPIKeyExchange(ctx, transportConfig(c))
}

// NewFeatureWithLegacyUserAPIKeyExchange selects only bare legacy USER API
// keys and their opaque descendants from configured Basic clients. Token and
// native legacy USER recovery must be enabled. The decoded UTF-8 key is passed
// unchanged (1..4096 bytes). Exactly one original Idempotency-Key is required;
// retry uncertainty with the same key and intent. Committed replays return
// invalid_grant without a credential. Other grant sources are not selected.
func NewFeatureWithLegacyUserAPIKeyExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeatureWithLegacyUserAPIKeyExchange(ctx, transportConfig(c))
}

// NewFeatureWithModernOrganizationAPIKeyExchange selects modern organization
// keys and their opaque descendants from configured Basic clients. Token and
// the actual native organization source and keyed recovery must be enabled.
// Exactly one original Idempotency-Key is required; uncertain retries retain
// that key and identical intent. Committed replays return invalid_grant without
// a token. USER, workload, human, legacy and other issuance remain unselected;
// introspection and revocation are independent.
func NewFeatureWithModernOrganizationAPIKeyExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeatureWithModernOrganizationAPIKeyExchange(ctx, transportConfig(c))
}

// NewFeatureWithConfidentialCode explicitly selects human authorization-code/
// S256 and refresh grants on the existing Basic token route. Token and native
// code/refresh discovery must be enabled. Only fresh known-committed native
// output can reveal access, optional rotated refresh and selected ID-token
// custody. No proprietary retry header, workload, exchange, device, authorization
// or UserInfo route is selected. Introspect and Revoke remain independent.
func NewFeatureWithConfidentialCode(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeatureWithConfidentialCode(ctx, transportConfig(c))
}

// NewFeatureWithConfidentialCodeAndHumanExchange adds restricted RFC8693
// exchange of native human opaque access tokens to confidential code/S256 and
// refresh on the same token route. Token and native HumanCodeExchange policy
// must be enabled. Only configured confidential human exchange clients may
// exchange; native ownership, lineage, scope, resource and expiry remain
// authoritative. It does not select workload, API-key, public or private grants.
// Introspection and revocation remain independently selected.
func NewFeatureWithConfidentialCodeAndHumanExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeatureWithConfidentialCodeAndHumanExchange(ctx, transportConfig(c))
}

// NewFeatureWithPublicCode selects human code/S256 and refresh for both
// registered public clients and existing Basic clients. A public request
// supplies client_id in the form and no Authorization header. Optional
// revocation honors the same two exclusive native methods. Introspection,
// other grants, authorization and UserInfo are not selected here.
func NewFeatureWithPublicCode(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return transport.NewFeatureWithPublicCode(ctx, transportConfig(c))
}

// DeviceFeatureConfig selects device authorization, native session consent,
// and the device grant on the existing token route. It borrows the configured
// native device service, including current session and protected rate stores.
// The normal session cookie is used only for the browser consent operations.
type DeviceFeatureConfig struct {
	Service       *device.Service
	SessionCookie session.CookiePolicy
}

func (DeviceFeatureConfig) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthserverhttp.DeviceFeatureConfig(redacted)")
}

// NewFeaturesWithDevice returns the issuer and device contributions together.
// Both must be selected. The single token route serves the device grant and,
// only when c.Token is enabled, confidential workload client credentials.
// No provider, store, release or background work is created at construction.
func NewFeaturesWithDevice(ctx context.Context, c FeatureConfig, selected DeviceFeatureConfig) ([]identityhttp.Feature, error) {
	if !selected.Service.Enabled() {
		return nil, identityhttp.ErrInvalidInput
	}
	return transport.NewFeatures(ctx, transportConfig(c), deviceSelection{config: c, selected: selected}, transport.CredentialsGrantProfile)
}

func newDeviceFeature(browser DeviceConsentConfig, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder, rate *transport.Rate) (identityhttp.Feature, error) {
	const owner = "oauth-server/device"
	operations := make([]identityhttp.OperationDescriptor, 0, 4)
	for _, action := range []string{"device-authorize", "device-inspect", "device-approve", "device-deny"} {
		var handler http.Handler
		var err error
		var wireBrowser *DeviceConsentConfig
		csrf := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}
		if action == "device-authorize" {
			handler, err = newDeviceAuthorizationHandler(browser.Service, browser.Now, browser.MaximumDuration, string(browser.Origin), network, decoder, rate)
		} else {
			wireBrowser = &browser
			handler, err = newDeviceConsentHandler(browser, action)
			if action != "device-inspect" {
				csrf = identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
			}
		}
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: owner, OperationID: "identity.oauth-server." + action, Handler: handler, CSRF: csrf, MaximumSerializedBytes: 16384,
		})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire, err = deviceOperationWire(action, wireBrowser, action == "device-inspect")
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(operations, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: owner, Requires: []identityhttp.ModuleID{"oauth-server"}, Operations: operations})
}
