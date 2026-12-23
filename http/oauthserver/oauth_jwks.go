package oauthserverhttp

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	oauth "github.com/faustbrian/go-oauth-server"
	oidc "github.com/faustbrian/go-oauth-server/oidc"
)

const (
	oauthJWKSOperation = "identity.oauth-server.jwks"
	oauthJWKSPath      = "/.well-known/jwks.json"
)

// OAuthJWKSConfig selects the RFC 8414 jwks_uri route for an OAuth-only
// issuer with RFC 9068 JWT access, where no OIDC child serves JWKS. Service
// is the issuer the feature was built from; its discovery must advertise
// exactly Issuer+"/.well-known/jwks.json". Signing must be the issuer store's
// own signing service (the authority its access tokens use); the store does
// not expose its authority, so this is not checked here, and a foreign signer
// publishes keys no access token of this issuer verifies against. SafeRate is
// the borrowed shared rate.safe owner. Network is copied. MaximumDuration is
// 1ms..5s, the OIDC JWKS bound, and
// never extends an earlier request deadline. Construction performs no IO,
// starts no goroutines and owns no resources. An admitted request invokes the
// native key-publication lifecycle before returning its exact keys, as the
// OIDC JWKS route does.
type OAuthJWKSConfig struct {
	Service         *oauth.Service
	Signing         *oauth.SigningService
	Network         identityhttp.NetworkConfig
	SafeRate        *identityhttp.SafeRateLimiter
	MaximumDuration time.Duration
}

func (OAuthJWKSConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.OAuthJWKSConfig(redacted)"))
}

// NewFeatureWithOAuthJWKS adds GET /.well-known/jwks.json to an existing
// oauth-server issuer feature. It serves the same operation, wire and bytes
// as the OIDC child's JWKS route (oauthserver.JWKS), so a deployment selects
// exactly one of them. Discovery without the canonical jwks_uri (opaque
// access), a host outside the network policy or a second JWKS mount returns
// no partial feature.
func NewFeatureWithOAuthJWKS(ctx context.Context, feature identityhttp.Feature, c OAuthJWKSConfig) (identityhttp.Feature, error) {
	invalid := identityhttp.ErrInvalidInput
	if ctx == nil || c.Service == nil || c.Signing == nil || !c.SafeRate.Configured() || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 5*time.Second ||
		feature.ID() != "oauth-server" || c.Network.Limits.MaximumBodyBytes > 16384 || c.Network.Limits.MaximumDecodedBytes > 16384 {
		return identityhttp.Feature{}, invalid
	}
	discovered, err := c.Service.DiscoveryOauth(ctx, oauth.DiscoveryOauthRequest{})
	if err != nil {
		return identityhttp.Feature{}, invalid
	}
	issuer := discovered.Metadata.Issuer
	endpoint, err := url.Parse(issuer)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || issuer != "https://"+endpoint.Host || discovered.JWKSURI != issuer+oauthJWKSPath {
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
	if !allowed || slices.ContainsFunc(feature.Operations(), func(op identityhttp.OperationDescriptor) bool { return op.Record.OperationID == oauthJWKSOperation }) {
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
	handler, err := newOAuthJWKSHandler(c, issuer, network, decoder)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "oauth-server", OperationID: oauthJWKSOperation, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	// The OIDC JWKS wire takes no metadata input, so both routes publish the
	// identical contract.
	op.Wire = oidcReadWire("jwks", oidc.Discovery{}, oidcSubjectOnly)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: feature.ID(), Operations: append(feature.Operations(), op)})
}

func newOAuthJWKSHandler(c OAuthJWKSConfig, issuer string, network *identityhttp.NetworkResolver, decoder *identityhttp.RequestDecoder) (http.Handler, error) {
	return identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[identityhttp.NetworkFacts]{MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (identityhttp.NetworkFacts, error) {
			var facts identityhttp.NetworkFacts
			invalid := transport.Failure{Status: 400, Code: "invalid_request"}
			if r == nil || r.URL == nil || r.URL.Path != oauthJWKSPath || r.URL.RawPath != "" {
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
			facts, err := network.Resolve(r)
			if err != nil || facts.Scheme() != "https" || facts.Origin() != issuer {
				return facts, transport.Failure{Status: 421, Code: "invalid_request"}
			}
			if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
				return facts, invalid
			}
			return facts, nil
		},
		// JWKS is public key material; these stages invent no identity.
		Authenticate: func(_ *http.Request, facts identityhttp.NetworkFacts) (identityhttp.NetworkFacts, error) {
			return facts, nil
		},
		Admit: func(r *http.Request, facts identityhttp.NetworkFacts) error {
			out, err := c.SafeRate.Admit(r.Context(), facts, oauthJWKSOperation, "")
			if err != nil {
				return transport.RateFailure(out.RetryAfter, err)
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, _ identityhttp.NetworkFacts) {
			// The native owner durably publishes before projecting its actual
			// keys. HTTP neither filters nor activates them.
			out, err := c.Signing.JWKS(r.Context())
			if err != nil || r.Context().Err() != nil {
				err = oauth.ErrUnavailable
				if r.Context().Err() != nil {
					err = r.Context().Err()
				}
				oidcReadReject(w, r, err)
				return
			}
			transport.WriteJSON(w, 200, out)
		}, Reject: oidcReadReject})
}
