package oauthserverhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	oauth "github.com/faustbrian/go-oauth-server"
)

const (
	oauthDiscoveryOperation = "identity.oauth-server.discovery-oauth"
	oauthDiscoveryPath      = "/.well-known/oauth-authorization-server"
)

// OAuthDiscoveryConfig selects the RFC8414 authorization-server metadata
// route for an issuer feature that is already mounted. Service is the same
// native issuer the feature was built from; its discovery must be enabled.
// SafeRate is the borrowed shared rate.safe owner. Network is copied.
// MaximumDuration is 1ms..30s and never extends an earlier request deadline.
// Construction performs no IO, starts no goroutines and owns no resources.
type OAuthDiscoveryConfig struct {
	Service         *oauth.Service
	Network         identityhttp.NetworkConfig
	SafeRate        *identityhttp.SafeRateLimiter
	MaximumDuration time.Duration
}

func (OAuthDiscoveryConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.OAuthDiscoveryConfig(redacted)"))
}

// NewFeatureWithOAuthDiscovery adds GET /.well-known/oauth-authorization-server
// to an existing oauth-server issuer feature. The native metadata is served
// unchanged and is never rewritten to hide a route: every advertised
// authorization, token, revocation and introspection endpoint must be mounted
// in feature at its canonical path, and every mounted one must be advertised.
// Advertised public none authentication requires the mounted public token and
// revocation wire. An advertised jwks_uri (JWT access) must be the canonical
// JWKS path and is served in the RFC 8414 document; the discovery operation
// then requires the JWKS route, so a router or selection refuses any
// composition that does not also mount it (NewFeatureWithOAuthJWKS or the
// OIDC read feature). Disabled discovery, a missing route or a second
// discovery mount returns no partial feature.
func NewFeatureWithOAuthDiscovery(ctx context.Context, feature identityhttp.Feature, c OAuthDiscoveryConfig) (identityhttp.Feature, error) {
	invalid := identityhttp.ErrInvalidInput
	if ctx == nil || c.Service == nil || !c.SafeRate.Configured() || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		feature.ID() != "oauth-server" || c.Network.Limits.MaximumBodyBytes > 16384 || c.Network.Limits.MaximumDecodedBytes > 16384 {
		return identityhttp.Feature{}, invalid
	}
	discovered, err := c.Service.DiscoveryOauth(ctx, oauth.DiscoveryOauthRequest{})
	if err != nil {
		return identityhttp.Feature{}, invalid
	}
	metadata := discovered.Metadata
	issuer := metadata.Issuer
	endpoint, err := url.Parse(issuer)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || issuer != "https://"+endpoint.Host {
		return identityhttp.Feature{}, invalid
	}
	host := endpoint.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	allowed := slices.Contains(c.Network.PublicHosts, host)
	for _, tenant := range c.Network.TenantHosts {
		allowed = allowed || tenant.Host == host
	}
	if !allowed || !oauthDiscoveryRoutesMounted(feature, metadata) || !oauthJWKSAdvertisement(feature, issuer, discovered.JWKSURI) {
		return identityhttp.Feature{}, invalid
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	handler, err := newOAuthDiscoveryHandler(c, issuer, network, decoder)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "oauth-server", OperationID: oauthDiscoveryOperation, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = oauthDiscoveryWire(discovered.Document())
	if discovered.JWKSURI != "" {
		op.RequiredRoutes = []identityhttp.RequiredRoute{{OperationID: oauthJWKSOperation, Method: http.MethodGet, Path: oauthJWKSPath}}
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: feature.ID(), Operations: append(feature.Operations(), op)})
}

// oauthJWKSAdvertisement requires an advertised jwks_uri to be the canonical
// JWKS path, and an unadvertised one to have no JWKS route in feature. Whether
// the route is mounted is decided at composition through RequiredRoutes.
func oauthJWKSAdvertisement(feature identityhttp.Feature, issuer, advertised string) bool {
	if advertised == "" {
		return !slices.ContainsFunc(feature.Operations(), func(op identityhttp.OperationDescriptor) bool { return op.Record.OperationID == oauthJWKSOperation })
	}
	return advertised == issuer+oauthJWKSPath
}

// oauthDiscoveryRoutesMounted requires the advertised endpoints and the
// feature's protocol routes to be the same set, at their canonical paths.
func oauthDiscoveryRoutesMounted(feature identityhttp.Feature, m oauth.DiscoveryOauthMetadata) bool {
	routes := []struct{ action, method, path, advertised string }{
		{"authorize", http.MethodGet, "/oauth2/authorize", m.AuthorizationEndpoint},
		{"token", http.MethodPost, "/oauth2/token", m.TokenEndpoint},
		{"revoke", http.MethodPost, "/oauth2/revoke", m.RevocationEndpoint},
		{"introspect", http.MethodPost, "/oauth2/introspect", m.IntrospectionEndpoint},
	}
	for _, route := range routes {
		var mounted *identityhttp.OperationDescriptor
		for _, op := range feature.Operations() {
			switch op.Record.OperationID {
			case oauthDiscoveryOperation:
				return false
			case "identity.oauth-server." + route.action:
				if op.Route.Method != route.method || op.Route.Path != route.path {
					return false
				}
				mounted = &op
			}
		}
		if (mounted != nil) != (route.advertised != "") || route.advertised != "" && route.advertised != m.Issuer+route.path {
			return false
		}
		if mounted != nil && !oauthAdvertisedClientMethodsMatch(route.action, mounted.Wire, m) {
			return false
		}
	}
	return true
}

// oauthAdvertisedClientMethodsMatch requires the advertised client
// authentication methods, and for token the advertised grant types, to be
// exactly what the mounted operation's wire accepts.
func oauthAdvertisedClientMethodsMatch(action string, wire *identityhttp.WireOperation, m oauth.DiscoveryOauthMetadata) bool {
	var methods []string
	switch action {
	case "token":
		methods = m.TokenEndpointAuthMethodsSupported
	case "revoke":
		methods = m.RevocationEndpointAuthMethodsSupported
	default:
		return true
	}
	if wire == nil {
		return false
	}
	accepted, grants, ok := oauthWireAcceptance(wire.Definition)
	if !ok || !sameSet(methods, accepted) || action == "token" && !sameSet(m.GrantTypesSupported, grants) {
		return false
	}
	if !slices.Contains(methods, "none") {
		return true
	}
	public := transport.OperationWire(action, false, transport.PublicCodeGrantProfile)
	return bytes.Equal(wire.Definition, public.Definition)
}

// oauthWireAcceptance reads the client authentication methods (Basic and the
// unauthenticated public form) and grant_type constants a wire accepts. The
// device grant belongs to the separately selected device metadata.
func oauthWireAcceptance(definition []byte) (methods, grants []string, ok bool) {
	var operation struct {
		Security []map[string]json.RawMessage `json:"security"`
	}
	if json.Unmarshal(definition, &operation) != nil || len(operation.Security) == 0 {
		return nil, nil, false
	}
	for _, requirement := range operation.Security {
		switch {
		case len(requirement) == 0:
			methods = append(methods, "none")
		case len(requirement) == 1 && requirement["OAuthWorkloadBasic"] != nil:
			methods = append(methods, "client_secret_basic")
		default:
			return nil, nil, false
		}
	}
	for _, match := range wireGrantType.FindAllSubmatch(definition, -1) {
		grant := string(match[1])
		if grant != "urn:ietf:params:oauth:grant-type:device_code" && !slices.Contains(grants, grant) {
			grants = append(grants, grant)
		}
	}
	return methods, grants, true
}

var wireGrantType = regexp.MustCompile(`"grant_type":\{"const":"([^"]+)"`)

// sameSet reports whether a and b hold the same distinct values.
func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

func newOAuthDiscoveryHandler(c OAuthDiscoveryConfig, issuer string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder) (http.Handler, error) {
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[identityhttp.NetworkFacts]{MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (identityhttp.NetworkFacts, error) {
			var facts identityhttp.NetworkFacts
			invalid := transport.Failure{Status: 400, Code: "invalid_request"}
			if r == nil || r.URL == nil || r.URL.Path != oauthDiscoveryPath || r.URL.RawPath != "" {
				return facts, transport.Failure{Status: 404, Code: "invalid_request"}
			}
			if r.Method != http.MethodGet {
				return facts, transport.Failure{Status: 405, Code: "invalid_request"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength != 0 || r.Body != nil && r.Body != http.NoBody {
				return facts, invalid
			}
			for name := range r.Header {
				if strings.EqualFold(name, "Content-Type") {
					return facts, invalid
				}
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return facts, invalid
			}
			if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
				return facts, invalid
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Scheme() != "https" || facts.Origin() != issuer {
				return facts, transport.Failure{Status: 421, Code: "invalid_request"}
			}
			return facts, nil
		},
		// Discovery is public metadata; these stages invent no identity.
		Authenticate: func(_ *http.Request, facts identityhttp.NetworkFacts) (identityhttp.NetworkFacts, error) {
			return facts, nil
		},
		Admit: func(r *http.Request, facts identityhttp.NetworkFacts) error {
			out, err := c.SafeRate.Admit(r.Context(), facts, oauthDiscoveryOperation, "")
			if err != nil {
				return transport.RateFailure(out.RetryAfter, err)
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, _ identityhttp.NetworkFacts) {
			out, err := c.Service.DiscoveryOauth(r.Context(), oauth.DiscoveryOauthRequest{})
			if err != nil || r.Context().Err() != nil {
				// A failed public projection is unavailable, never a partial
				// or rewritten document.
				oauthDiscoveryReject(w, r, transport.Failure{Status: 503, Code: "temporarily_unavailable"})
				return
			}
			transport.WriteJSON(w, 200, out.Document())
		}, Reject: oauthDiscoveryReject})
}

func oauthDiscoveryReject(w http.ResponseWriter, r *http.Request, err error) {
	if transport.ProtocolError(err).Status == 405 {
		w.Header().Set("Allow", "GET")
		transport.WriteJSON(w, 405, map[string]string{"error": "invalid_request"})
		return
	}
	transport.Reject(w, r, err)
}

func oauthDiscoveryWire(metadata oauth.DiscoveryOauthDocument) *identityhttp.WireOperation {
	errorSchema := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "temporarily_unavailable"}}}}
	responses := map[string]any{}
	for _, status := range []string{"200", "400", "404", "405", "421", "429", "503"} {
		// Discovery has no request-time policy inputs; the native immutable
		// projection binds every advertised field.
		schema := errorSchema
		if status == "200" {
			schema = map[string]any{"const": metadata}
		}
		responses[status] = map[string]any{"description": "Bounded no-store native projection or redacted transport denial.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "GET"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	description := "Public HTTPS GET with no query, body, Authorization or Idempotency-Key. The existing shared rate.safe owner admits before the native RFC8414 projection. Ambient cookies confer no authority."
	definition, _ := json.Marshal(map[string]any{"operationId": oauthDiscoveryOperation, "description": description, "security": []any{}, "responses": responses})
	return &identityhttp.WireOperation{Definition: definition}
}
