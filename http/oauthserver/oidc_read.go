package oauthserverhttp

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
)

// OIDCReadFeatureConfig selects the minimal confidential Basic code/refresh,
// openid provider's three read routes. Service is the actual
// composed native OIDC child. ProtocolFeatures must contain the same selected
// sibling contributions (including their dependencies) mounted with this feature:
// every advertised authorization/token/revocation/introspection/logout endpoint
// must have its exact canonical route. Metadata is never rewritten to conceal
// absent siblings. Existing feature constructors remain unchanged.
//
// SafeRate is the borrowed shared rate.safe owner for discovery/JWKS; Rate selects
// the existing issuer protocol owner for UserInfo. Network is copied. All borrowed
// owners must outlive concurrent handlers. MaximumDuration is 1ms..30s and never
// extends an earlier request deadline. Construction performs no IO/publication,
// starts no goroutines and owns no resources. An admitted JWKS request invokes
// the existing native key-publication lifecycle before returning its exact keys;
// this intentional native side effect is not an HTTP key-policy implementation.
type OIDCReadFeatureConfig struct {
	Service          *oidc.Service
	ProtocolFeatures []identityhttp.Feature
	Network          identityhttp.NetworkConfig
	SafeRate         *identityhttp.SafeRateLimiter
	Rate             RateConfig
	MaximumDuration  time.Duration
}

func (OIDCReadFeatureConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.OIDCReadFeatureConfig(redacted)"))
}

// NewOIDCReadFeature explicitly selects canonical discovery, JWKS and bearer-only
// UserInfo. Missing/incompatible native configuration, admission or mounted
// metadata dependencies return no partial feature. Only the Authorization bearer
// reaches native UserInfoByBearer; no client selector or session fallback exists.
func NewOIDCReadFeature(ctx context.Context, c OIDCReadFeatureConfig) (identityhttp.Feature, error) {
	return newOIDCReadFeature(ctx, c, []string{"public"}, []string{"openid"}, nil)
}

// NewHumanExchangeOIDCReadFeature selects the default-subject openid read routes
// for native confidential code/refresh and restricted human access exchange.
// ProtocolFeatures must include the mounted confidential human-exchange token
// sibling, not an ordinary or generic token route. Native discovery is preserved;
// public clients, pairwise subjects, extra claims and logout remain unselected.
// The same borrowed owners and lifetime rules as OIDCReadFeatureConfig apply.
func NewHumanExchangeOIDCReadFeature(ctx context.Context, c OIDCReadFeatureConfig) (identityhttp.Feature, error) {
	return newOIDCReadWithGrants(ctx, c, []string{"public"}, []string{"openid"}, []string{"client_secret_basic"},
		[]string{"authorization_code", "refresh_token", string(oauth.TokenExchangeGrant)}, nil)
}

// NewPublicOIDCReadFeature selects discovery, JWKS and bearer-only UserInfo
// for the minimal managed public browser issuer. Both Basic and public none
// must be mounted for token and revocation as advertised by native discovery.
func NewPublicOIDCReadFeature(ctx context.Context, c OIDCReadFeatureConfig) (identityhttp.Feature, error) {
	return newOIDCReadWithAuthentication(ctx, c, []string{"public"}, []string{"openid"}, []string{"client_secret_basic", "none"}, nil)
}

// NewPublicEmailOIDCReadFeature selects discovery, JWKS and bearer-only UserInfo
// for a native default-subject issuer with exactly openid and email. Both Basic
// and public none authentication must be mounted as advertised. The native child
// owns email claims; this selection enables no other claims, introspection or logout.
func NewPublicEmailOIDCReadFeature(ctx context.Context, c OIDCReadFeatureConfig) (identityhttp.Feature, error) {
	return newOIDCReadWithAuthentication(ctx, c, []string{"public"}, []string{"email", "openid"}, []string{"client_secret_basic", "none"}, nil)
}

// NewPublicProfileOIDCReadFeature selects discovery, JWKS and bearer-only UserInfo
// for a native default-subject issuer with exactly openid and profile. Both Basic
// and public none authentication must be mounted as advertised. The native child
// and bearer store own consented display-name policy; no other claims,
// introspection or logout are selected.
func NewPublicProfileOIDCReadFeature(ctx context.Context, c OIDCReadFeatureConfig) (identityhttp.Feature, error) {
	return newOIDCReadWithAuthentication(ctx, c, []string{"public"}, []string{"openid", "profile"}, []string{"client_secret_basic", "none"}, nil)
}

// NewPairwiseOIDCReadFeature selects the same read routes for a native
// confidential issuer with both default and pairwise subjects. The caller must
// compose native pairwise subject custody and bearer UserInfo for the matching
// registered clients. Discovery must already describe both subject types;
// this constructor neither enables a native profile nor rewrites metadata.
func NewPairwiseOIDCReadFeature(ctx context.Context, c OIDCReadFeatureConfig) (identityhttp.Feature, error) {
	return newOIDCReadFeature(ctx, c, []string{"public", "pairwise"}, []string{"openid"}, nil)
}

// NewEmailOIDCReadFeature selects discovery, JWKS and bearer-only UserInfo
// for a native default-subject issuer with exactly openid and email. The
// native child must own the email claim policy and the issuer must already
// enable its matching bearer store. This constructor does not change claims,
// enable other scopes or select browser logout.
func NewEmailOIDCReadFeature(ctx context.Context, c OIDCReadFeatureConfig) (identityhttp.Feature, error) {
	return newOIDCReadFeature(ctx, c, []string{"public"}, []string{"email", "openid"}, nil)
}

// NewProfileOIDCReadFeature selects discovery, JWKS and bearer-only UserInfo
// for a native default-subject issuer with exactly openid and profile. The
// native child and bearer store must already select consented display-name
// policy. This constructor does not select other claims or browser logout.
func NewProfileOIDCReadFeature(ctx context.Context, c OIDCReadFeatureConfig) (identityhttp.Feature, error) {
	return newOIDCReadFeature(ctx, c, []string{"public"}, []string{"openid", "profile"}, nil)
}

func newOIDCReadFeature(ctx context.Context, c OIDCReadFeatureConfig, subjectTypes, profileScopes []string, logout *OIDCLogoutConfig) (identityhttp.Feature, error) {
	return newOIDCReadWithAuthentication(ctx, c, subjectTypes, profileScopes, []string{"client_secret_basic"}, logout)
}

func newOIDCReadWithAuthentication(ctx context.Context, c OIDCReadFeatureConfig, subjectTypes, profileScopes, authMethods []string, logout *OIDCLogoutConfig) (identityhttp.Feature, error) {
	return newOIDCReadWithGrants(ctx, c, subjectTypes, profileScopes, authMethods, []string{"authorization_code", "refresh_token"}, logout)
}

func newOIDCReadWithGrants(ctx context.Context, c OIDCReadFeatureConfig, subjectTypes, profileScopes, authMethods, grantTypes []string, logout *OIDCLogoutConfig) (identityhttp.Feature, error) {
	invalid := identityhttp.ErrInvalidInput
	if ctx == nil || c.Service == nil || !c.SafeRate.Configured() || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		len(c.ProtocolFeatures) == 0 || len(c.ProtocolFeatures) >= 64 || c.Network.Limits.MaximumBodyBytes > 16384 || c.Network.Limits.MaximumDecodedBytes > 16384 {
		return identityhttp.Feature{}, invalid
	}
	metadata, err := c.Service.Discovery(ctx)
	if err != nil {
		return identityhttp.Feature{}, invalid
	}
	issuer := metadata.Issuer
	endpoint, err := url.Parse(issuer)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || issuer != "https://"+endpoint.Host ||
		metadata.JWKSURI != issuer+"/.well-known/jwks.json" || metadata.UserInfoEndpoint != issuer+"/oauth2/userinfo" ||
		!slices.Equal(c.Service.Scopes().Scopes(), profileScopes) || !slices.Equal(metadata.SubjectTypesSupported, subjectTypes) ||
		!slices.Equal(metadata.TokenEndpointAuthMethodsSupported, authMethods) || !slices.Equal(metadata.RevocationEndpointAuthMethodsSupported, authMethods) ||
		!slices.Equal(metadata.GrantTypesSupported, grantTypes) {
		return identityhttp.Feature{}, invalid
	}
	if slices.Contains(grantTypes, string(oauth.TokenExchangeGrant)) && metadata.EndSessionEndpoint != "" {
		return identityhttp.Feature{}, invalid
	}
	if slices.Contains(authMethods, "none") {
		// Only the explicitly paired browser owner can serve advertised logout in
		// the public profile. Public introspection remains unselected.
		if metadata.IntrospectionEndpoint != "" || (logout == nil && metadata.EndSessionEndpoint != "") {
			return identityhttp.Feature{}, invalid
		}
	}
	claims := oidcSubjectOnly
	switch {
	case slices.Contains(profileScopes, "phone"):
		if !slices.Contains(metadata.ScopesSupported, "phone") || !slices.Contains(metadata.ClaimsSupported, "phone_number") || !slices.Contains(metadata.ClaimsSupported, "phone_number_verified") || metadata.EndSessionEndpoint != "" {
			return identityhttp.Feature{}, invalid
		}
		claims = oidcPhoneClaims
	case slices.Contains(profileScopes, "email"):
		if !slices.Contains(metadata.ScopesSupported, "email") || !slices.Contains(metadata.ClaimsSupported, "email") ||
			!slices.Contains(metadata.ClaimsSupported, "email_verified") || metadata.EndSessionEndpoint != "" {
			return identityhttp.Feature{}, invalid
		}
		claims = oidcEmailClaims
	case slices.Contains(profileScopes, "profile"):
		if !slices.Contains(metadata.ScopesSupported, "profile") || !slices.Contains(metadata.ClaimsSupported, "name") || metadata.EndSessionEndpoint != "" {
			return identityhttp.Feature{}, invalid
		}
		claims = oidcNameClaim
	}
	host := endpoint.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	allowed := slices.Contains(c.Network.PublicHosts, host)
	for _, tenant := range c.Network.TenantHosts {
		allowed = allowed || tenant.Host == host
	}
	if !allowed {
		return identityhttp.Feature{}, invalid
	}
	dependencies := metadata
	if logout != nil {
		if metadata.EndSessionEndpoint != issuer+logoutArrivalPath || !slices.ContainsFunc(c.Network.TenantHosts, func(binding identityhttp.TenantHost) bool { return binding.Host == host }) {
			return identityhttp.Feature{}, invalid
		}
		// The three logout descriptors are part of this feature, not siblings.
		dependencies.EndSessionEndpoint = ""
	}
	requires, err := oidcReadDependencies(c.ProtocolFeatures, dependencies)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	rate, err := transport.NewRate(transport.RateConfig{Shared: c.Rate.Shared, Namespace: c.Rate.Namespace, Now: c.Rate.Now, MaximumDuration: c.Rate.MaximumDuration}, issuer)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	operations := make([]identityhttp.OperationDescriptor, 0, 3)
	for _, action := range []string{"discovery-oidc", "jwks", "userinfo"} {
		handler, err := newOIDCReadHandler(c, action, issuer, network, decoder, rate)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "oauth-server/oidc", OperationID: "identity.oauth-server." + action, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = oidcReadWire(action, metadata, claims)
		operations = append(operations, op)
	}
	if logout != nil {
		browser, err := oidcLogoutOperations(c, *logout, issuer, network, decoder, rate)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(operations, browser...)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "oauth-server/oidc", Requires: requires, Operations: operations})
}

func oidcReadDependencies(features []identityhttp.Feature, metadata oidc.Discovery) ([]identityhttp.ModuleID, error) {
	if _, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: features}); err != nil {
		return nil, err
	}
	type endpoint struct{ action, method, path, uri string }
	endpoints := []endpoint{
		{"authorize", "GET", "/oauth2/authorize", metadata.AuthorizationEndpoint},
		{"token", "POST", "/oauth2/token", metadata.TokenEndpoint},
		{"revoke", "POST", "/oauth2/revoke", metadata.RevocationEndpoint},
	}
	if metadata.IntrospectionEndpoint != "" {
		endpoints = append(endpoints, endpoint{"introspect", "POST", "/oauth2/introspect", metadata.IntrospectionEndpoint})
	}
	if metadata.EndSessionEndpoint != "" {
		endpoints = append(endpoints, endpoint{"end-session", "GET", "/oauth2/end-session", metadata.EndSessionEndpoint})
	}
	var requires []identityhttp.ModuleID
	for _, endpoint := range endpoints {
		if endpoint.uri != metadata.Issuer+endpoint.path {
			return nil, identityhttp.ErrInvalidInput
		}
		var owner identityhttp.ModuleID
		for _, feature := range features {
			if feature.ID() == "oauth-server/oidc" {
				return nil, identityhttp.ErrInvalidInput
			}
			for _, op := range feature.Operations() {
				if op.Record.OperationID == "identity.oauth-server."+endpoint.action && op.Route.Method == endpoint.method && op.Route.Path == endpoint.path {
					if !oidcAdvertisedClientMethodsMatch(endpoint.action, op.Wire, metadata) {
						return nil, identityhttp.ErrInvalidInput
					}
					owner = feature.ID()
				}
			}
		}
		if owner == "" {
			return nil, identityhttp.ErrInvalidInput
		}
		if !slices.Contains(requires, owner) {
			requires = append(requires, owner)
		}
	}
	return requires, nil
}

func oidcAdvertisedClientMethodsMatch(action string, wire *identityhttp.WireOperation, metadata oidc.Discovery) bool {
	if action == "token" && slices.Contains(metadata.GrantTypesSupported, string(oauth.TokenExchangeGrant)) {
		// Basic authentication alone does not distinguish the human exchange
		// endpoint from the code-only, workload or API-key token profiles.
		selected := transport.OperationWire(action, false, transport.ConfidentialCodeAndHumanExchangeGrantProfile)
		return wire != nil && bytes.Equal(wire.Definition, selected.Definition)
	}
	var methods []string
	switch action {
	case "token":
		methods = metadata.TokenEndpointAuthMethodsSupported
	case "revoke":
		methods = metadata.RevocationEndpointAuthMethodsSupported
	}
	if !slices.Contains(methods, "none") {
		return true
	}
	mixed := transport.OperationWire(action, false, transport.PublicCodeGrantProfile)
	return wire != nil && bytes.Equal(wire.Definition, mixed.Definition)
}
