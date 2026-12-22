package oauthserverhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/http/oauthserver/internal/transport"
	oauth "github.com/faustbrian/go-oauth-server"
)

const (
	protectedResourceMetadataOperation = "identity.oauth-server.protected-resource-metadata"
	protectedResourceMetadataPath      = "/.well-known/oauth-protected-resource"
)

// ProtectedResourceMetadataConfig selects the RFC 9728 route for one
// protected resource. Verifier is the single-client verifier the resource
// uses to admit access tokens, so the published document and enforcement
// come from one policy; the session-access verifier is refused. SafeRate is
// the borrowed shared rate.safe owner. Network is copied and must select the
// resource origin's host. MaximumDuration is 1ms..30s.
type ProtectedResourceMetadataConfig struct {
	Verifier        *oauth.ResourceVerifier
	Network         identityhttp.NetworkConfig
	SafeRate        *identityhttp.SafeRateLimiter
	MaximumDuration time.Duration
}

func (ProtectedResourceMetadataConfig) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("oauthserverhttp.ProtectedResourceMetadataConfig(redacted)"))
}

// NewProtectedResourceMetadataOperation returns GET
// /.well-known/oauth-protected-resource for the verifier's resource origin.
// Append it to the oauth-server feature that is mounted on that origin. The
// route serves the native document unchanged and no-store, and accepts only a
// bare HTTPS GET whose origin is the resource itself: nothing is derived from
// the request host. Construction performs no IO and starts no goroutines.
func NewProtectedResourceMetadataOperation(ctx context.Context, c ProtectedResourceMetadataConfig) (identityhttp.OperationDescriptor, error) {
	invalid := identityhttp.ErrInvalidInput
	if ctx == nil || c.Verifier == nil || !c.SafeRate.Configured() || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		c.Network.Limits.MaximumBodyBytes > 16384 || c.Network.Limits.MaximumDecodedBytes > 16384 {
		return identityhttp.OperationDescriptor{}, invalid
	}
	projected, err := c.Verifier.ProtectedResourceMetadata(ctx, oauth.ProtectedResourceMetadataRequest{})
	if err != nil {
		return identityhttp.OperationDescriptor{}, invalid
	}
	metadata := projected.Metadata
	resource, err := url.Parse(metadata.Resource)
	if err != nil || resource.Scheme != "https" || resource.Host == "" || metadata.Resource != "https://"+resource.Host {
		return identityhttp.OperationDescriptor{}, invalid
	}
	host := resource.Hostname()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	allowed := slices.Contains(c.Network.PublicHosts, host)
	for _, tenant := range c.Network.TenantHosts {
		allowed = allowed || tenant.Host == host
	}
	if !allowed {
		return identityhttp.OperationDescriptor{}, invalid
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	handler, err := identityhttp.NewOperationPipeline(identityhttp.OperationPipelineConfig[identityhttp.NetworkFacts]{MaximumDuration: c.MaximumDuration,
		Decode: func(r *http.Request) (identityhttp.NetworkFacts, error) {
			var facts identityhttp.NetworkFacts
			bad := transport.Failure{Status: 400, Code: "invalid_request"}
			if r == nil || r.URL == nil || r.URL.Path != protectedResourceMetadataPath || r.URL.RawPath != "" {
				return facts, transport.Failure{Status: 404, Code: "invalid_request"}
			}
			if r.Method != http.MethodGet {
				return facts, transport.Failure{Status: 405, Code: "invalid_request"}
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil || r.URL.Fragment != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength != 0 || r.Body != nil && r.Body != http.NoBody {
				return facts, bad
			}
			for name := range r.Header {
				if strings.EqualFold(name, "Content-Type") {
					return facts, bad
				}
			}
			if _, _, err := decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
				return facts, bad
			}
			if _, _, err := decoder.Bearer(r, identityhttp.HeaderForbidden); err != nil {
				return facts, bad
			}
			facts, err := network.Resolve(r)
			if err != nil || facts.Scheme() != "https" || facts.Origin() != metadata.Resource {
				return facts, transport.Failure{Status: 421, Code: "invalid_request"}
			}
			return facts, nil
		},
		// The document is public; these stages invent no identity.
		Authenticate: func(_ *http.Request, facts identityhttp.NetworkFacts) (identityhttp.NetworkFacts, error) {
			return facts, nil
		},
		Admit: func(r *http.Request, facts identityhttp.NetworkFacts) error {
			out, err := c.SafeRate.Admit(r.Context(), facts, protectedResourceMetadataOperation, "")
			if err != nil {
				return transport.RateFailure(out.RetryAfter, err)
			}
			return nil
		},
		Handle: func(w http.ResponseWriter, r *http.Request, _ identityhttp.NetworkFacts) {
			out, err := c.Verifier.ProtectedResourceMetadata(r.Context(), oauth.ProtectedResourceMetadataRequest{})
			if err != nil || r.Context().Err() != nil {
				oauthDiscoveryReject(w, r, transport.Failure{Status: 503, Code: "temporarily_unavailable"})
				return
			}
			transport.WriteJSON(w, 200, out.Metadata)
		}, Reject: oauthDiscoveryReject})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "oauth-server", OperationID: protectedResourceMetadataOperation, Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: 16384})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = protectedResourceMetadataWire(metadata)
	return op, nil
}

func protectedResourceMetadataWire(metadata oauth.ProtectedResourceMetadata) *identityhttp.WireOperation {
	errorSchema := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "temporarily_unavailable"}}}}
	responses := map[string]any{}
	for _, status := range []string{"200", "400", "404", "405", "421", "429", "503"} {
		schema := errorSchema
		if status == "200" {
			schema = map[string]any{"const": metadata}
		}
		responses[status] = map[string]any{"description": "Bounded no-store native projection or redacted transport denial.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "GET"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	description := "Public HTTPS GET on the protected resource's origin with no query, body, Authorization or Idempotency-Key. The existing shared rate.safe owner admits before the native RFC 9728 projection of the resource verifier's own policy."
	definition, _ := json.Marshal(map[string]any{"operationId": protectedResourceMetadataOperation, "description": description, "security": []any{}, "responses": responses})
	return &identityhttp.WireOperation{Definition: definition}
}
