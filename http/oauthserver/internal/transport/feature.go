// Package transport owns the shared, device-free OAuth HTTP transport.
package transport

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauth "github.com/faustbrian/go-oauth-server"
)

// FeatureConfig borrows the native service, rate backend and clock.
type FeatureConfig struct {
	Service                   *oauth.Service
	Token, Introspect, Revoke bool
	Network                   identityhttp.NetworkConfig
	Rate                      RateConfig
	Now                       func() time.Time
	MaximumDuration           time.Duration
}

// TokenGrantProfile is fixed by the public constructor, not request input.
type TokenGrantProfile uint8

const (
	CredentialsGrantProfile TokenGrantProfile = iota
	WorkloadExchangeGrantProfile
	ModernUserAPIKeyExchangeGrantProfile
	ConfidentialCodeGrantProfile
	PublicCodeGrantProfile
	ModernOrganizationAPIKeyExchangeGrantProfile
	LegacyUserAPIKeyExchangeGrantProfile
	ConfidentialCodeAndHumanExchangeGrantProfile
)

func (p TokenGrantProfile) keyedAPIKeyExchange() bool {
	return p == ModernUserAPIKeyExchangeGrantProfile || p == ModernOrganizationAPIKeyExchangeGrantProfile ||
		p == LegacyUserAPIKeyExchangeGrantProfile
}

func (p TokenGrantProfile) humanCode() bool {
	return p == ConfidentialCodeGrantProfile || p == PublicCodeGrantProfile || p == ConfidentialCodeAndHumanExchangeGrantProfile
}

func (p TokenGrantProfile) acceptsPublicClient(action string) bool {
	return p == PublicCodeGrantProfile && (action == "token" || action == "revoke")
}

// DevicePoll carries one parsed request's native poll invocation and projection.
// Only the device facade creates it; the shared transport cannot issue grants.
type DevicePoll func(http.ResponseWriter, *http.Request)

// DeviceSelection is the single optional device composition seam. There is no
// registry or general grant extension mechanism. The facade retains native
// parsing, authentication, polling, consent and device response ownership.
type DeviceSelection interface {
	Validate(issuer string) error
	SelectsToken(url.Values) bool
	DecodeToken(url.Values, []string, int, identityhttp.NetworkFacts) (DevicePoll, error)
	Reject(http.ResponseWriter, *http.Request, error)
	TokenWire(workload, first bool) *identityhttp.WireOperation
	Feature(string, *identityhttp.NetworkResolver, *identityhttp.RequestDecoder, *Rate) (identityhttp.Feature, error)
}

// NewFeature selects only ordinary confidential workload operations.
func NewFeature(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return newWorkloadFeature(ctx, c, CredentialsGrantProfile)
}

// NewFeatureWithWorkloadExchange explicitly selects restricted RFC8693 exchange.
func NewFeatureWithWorkloadExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	if !c.Token || !c.Service.WorkloadExchangeEnabled() {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newWorkloadFeature(ctx, c, WorkloadExchangeGrantProfile)
}

// NewFeatureWithModernUserAPIKeyExchange selects the actual modern USER owner,
// not the ambiguous token-exchange grant advertised by several native profiles.
func NewFeatureWithModernUserAPIKeyExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	if !c.Token || !c.Service.ModernUserAPIKeyExchangeRecoveryEnabled() {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newWorkloadFeature(ctx, c, ModernUserAPIKeyExchangeGrantProfile)
}

// NewFeatureWithModernOrganizationAPIKeyExchange requires the actual native
// organization keyed owner rather than USER or protocol discovery selection.
func NewFeatureWithModernOrganizationAPIKeyExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	if !c.Token || !c.Service.ModernOrganizationAPIKeyExchangeRecoveryEnabled() {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newWorkloadFeature(ctx, c, ModernOrganizationAPIKeyExchangeGrantProfile)
}

// NewFeatureWithLegacyUserAPIKeyExchange requires the actual selected legacy
// USER owner with original-key recovery. Protocol discovery alone is not enough.
func NewFeatureWithLegacyUserAPIKeyExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return newWorkloadFeature(ctx, c, LegacyUserAPIKeyExchangeGrantProfile)
}

// NewFeatureWithConfidentialCode selects only confidential human code/refresh.
func NewFeatureWithConfidentialCode(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	if !c.Token {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newWorkloadFeature(ctx, c, ConfidentialCodeGrantProfile)
}

// NewFeatureWithConfidentialCodeAndHumanExchange selects confidential human
// code/refresh and native restricted human access exchange, never other sources.
func NewFeatureWithConfidentialCodeAndHumanExchange(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	return newWorkloadFeature(ctx, c, ConfidentialCodeAndHumanExchangeGrantProfile)
}

// NewFeatureWithPublicCode adds the native none method to the Basic human
// code/refresh and optional revocation routes. Introspection is not selected.
func NewFeatureWithPublicCode(ctx context.Context, c FeatureConfig) (identityhttp.Feature, error) {
	if !c.Token || c.Introspect {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newWorkloadFeature(ctx, c, PublicCodeGrantProfile)
}

func newWorkloadFeature(ctx context.Context, c FeatureConfig, profile TokenGrantProfile) (identityhttp.Feature, error) {
	features, err := NewFeatures(ctx, c, nil, profile)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return features[0], nil
}

// NewFeatures composes one ordinary issuer and, if explicitly selected, device.
func NewFeatures(ctx context.Context, c FeatureConfig, selected DeviceSelection, profile TokenGrantProfile) ([]identityhttp.Feature, error) {
	invalid := identityhttp.ErrInvalidInput
	if ctx == nil || c.Service == nil || selected == nil && !c.Token && !c.Introspect && !c.Revoke || c.Now == nil ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || c.Network.Limits.MaximumBodyBytes > 16384 || c.Network.Limits.MaximumDecodedBytes > 16384 {
		return nil, invalid
	}
	if profile == ModernUserAPIKeyExchangeGrantProfile && (!c.Token || !c.Service.ModernUserAPIKeyExchangeRecoveryEnabled()) {
		return nil, invalid
	}
	if profile == ModernOrganizationAPIKeyExchangeGrantProfile && (!c.Token || !c.Service.ModernOrganizationAPIKeyExchangeRecoveryEnabled()) {
		return nil, invalid
	}
	if profile == LegacyUserAPIKeyExchangeGrantProfile && (!c.Token || !c.Service.LegacyUserAPIKeyExchangeRecoveryEnabled()) {
		return nil, invalid
	}
	if profile == ConfidentialCodeAndHumanExchangeGrantProfile && (!c.Token || !c.Service.HumanCodeExchangeEnabled()) {
		return nil, invalid
	}
	metadata, err := c.Service.DiscoveryOauth(ctx, oauth.DiscoveryOauthRequest{})
	if err != nil {
		return nil, invalid
	}
	m := metadata.Metadata
	issuerURL, err := url.Parse(m.Issuer)
	if err != nil {
		return nil, invalid
	}
	issuerHost := issuerURL.Hostname()
	if strings.Contains(issuerHost, ":") {
		issuerHost = "[" + issuerHost + "]"
	}
	hostSelected := slices.Contains(c.Network.PublicHosts, issuerHost)
	for _, binding := range c.Network.TenantHosts {
		hostSelected = hostSelected || binding.Host == issuerHost
	}
	if !hostSelected {
		return nil, invalid
	}
	tokenSelected := c.Token || selected != nil
	workloadToken := c.Token && (profile == CredentialsGrantProfile || profile == WorkloadExchangeGrantProfile)
	if (c.Token || c.Introspect || c.Revoke) && !slices.Contains(m.TokenEndpointAuthMethodsSupported, "client_secret_basic") ||
		tokenSelected && m.TokenEndpoint != m.Issuer+"/oauth2/token" || workloadToken && !slices.Contains(m.GrantTypesSupported, "client_credentials") ||
		(profile == WorkloadExchangeGrantProfile || profile.keyedAPIKeyExchange() || profile == ConfidentialCodeAndHumanExchangeGrantProfile) && !slices.Contains(m.GrantTypesSupported, string(oauth.TokenExchangeGrant)) ||
		profile.humanCode() && (!slices.Contains(m.GrantTypesSupported, string(oauth.AuthorizationCodeGrant)) || !slices.Contains(m.GrantTypesSupported, string(oauth.RefreshTokenGrant)) || !slices.Contains(m.CodeChallengeMethodsSupported, "S256")) ||
		c.Revoke && m.RevocationEndpoint != m.Issuer+"/oauth2/revoke" || c.Introspect && m.IntrospectionEndpoint != m.Issuer+"/oauth2/introspect" {
		return nil, invalid
	}
	if profile == PublicCodeGrantProfile {
		methods := []string{"client_secret_basic", "none"}
		if !c.Token || c.Introspect || !slices.Equal(m.TokenEndpointAuthMethodsSupported, methods) ||
			c.Revoke && !slices.Equal(m.RevocationEndpointAuthMethodsSupported, methods) {
			return nil, invalid
		}
	}
	if selected != nil && (profile != CredentialsGrantProfile || selected.Validate(m.Issuer) != nil) {
		return nil, invalid
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return nil, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return nil, err
	}
	rate, err := NewRate(c.Rate, m.Issuer)
	if err != nil {
		return nil, err
	}
	var ops []identityhttp.OperationDescriptor
	for _, route := range []struct {
		action string
		on     bool
	}{{"token", tokenSelected}, {"introspect", c.Introspect}, {"revoke", c.Revoke}} {
		if !route.on {
			continue
		}
		var deviceToken DeviceSelection
		if route.action == "token" {
			deviceToken = selected
		}
		h, err := NewProtocolHandler(c, route.action, m.Issuer, network, decoder, rate, deviceToken, profile)
		if err != nil {
			return nil, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "oauth-server", OperationID: "identity.oauth-server." + route.action, Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384})
		if err != nil {
			return nil, err
		}
		if deviceToken != nil {
			op.Wire = deviceToken.TokenWire(c.Token, len(ops) == 0)
		} else {
			op.Wire = OperationWire(route.action, len(ops) == 0, profile)
		}
		ops = append(ops, op)
	}
	issuer, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server", Operations: ops})
	if err != nil {
		return nil, err
	}
	if selected == nil {
		return []identityhttp.Feature{issuer}, nil
	}
	deviceFeature, err := selected.Feature(m.Issuer, network, decoder, rate)
	if err != nil {
		return nil, err
	}
	return []identityhttp.Feature{issuer, deviceFeature}, nil
}
