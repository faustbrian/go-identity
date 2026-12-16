package scimhttp

import (
	"context"
	"fmt"
	"net/http"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	jsonschema "github.com/faustbrian/go-json-schema/v2"
	scim "github.com/faustbrian/go-scim"
)

// ManagedServiceProviderConfigExecutor owns the issued bearer, both current
// resource policies, effective connection limits and final disclosure fence.
// It borrows the request and calls the supplied admission gate once after
// authentication and request validation, before rendering. It must be safe
// for concurrent calls and must not retain the request or gate.
type ManagedServiceProviderConfigExecutor interface {
	ExecuteManagedAdmittedServiceProviderConfig(context.Context, identity.TenantID, scim.Request, int, scim.ServiceProviderCapabilities, scim.ProtocolAdmission) (scim.Response, error)
}

// ManagedServiceProviderConfig selects the effective managed capability document.
// Capabilities must describe actual mounted routes; Limits and MaximumMembers
// must match their native configuration. Use the same Network and Rate as the
// managed routes. MaximumDuration is 1ms..30s; earlier deadlines win. Borrowed
// dependencies must outlive all requests.
type ManagedServiceProviderConfig struct {
	Network         identityhttp.NetworkConfig
	Executor        ManagedServiceProviderConfigExecutor
	Rate            ProtocolRateConfig
	Limits          scim.Limits
	MaximumDuration time.Duration
	MaximumMembers  int
	Capabilities    scim.ServiceProviderCapabilities
}

// Format redacts native dependencies and protocol rate-key custody.
func (ManagedServiceProviderConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimhttp.ManagedServiceProviderConfig(redacted)"))
}

// MarshalJSON rejects implicit runtime configuration export.
func (ManagedServiceProviderConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText rejects implicit runtime configuration export.
func (ManagedServiceProviderConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// NewManagedServiceProviderConfigFeature selects only the canonical HTTPS
// ServiceProviderConfig GET with an explicit managed bearer. It does not
// select any resource, catalog or Bulk route. Do not combine it with
// NewBulkFeature, which owns the same operation under a different profile.
func NewManagedServiceProviderConfigFeature(c ManagedServiceProviderConfig) (identityhttp.Feature, error) {
	if missingManagedOwner(c.Executor) || c.Capabilities == (scim.ServiceProviderCapabilities{}) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	if policy := c.Capabilities.GroupBulkPolicy(); policy != (scim.BulkPolicy{}) &&
		(!managedBulkFitsNetwork(policy, c.Network) || policy.MaxPayloadBytes > c.Limits.BodyBytes) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	h, err := newManagedDiscoveryHTTP(c.Network, c.Rate, c.Limits, c.MaximumDuration, c.MaximumMembers)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	h.route = discoveryRoute{operation: scim.ServiceProviderConfig, id: discoveryOperation,
		path: "/scim/v2/ServiceProviderConfig", scheme: "SCIMManagedServiceProviderConfigBearer"}
	executor, profile := c.Executor, c.Capabilities
	h.executeNative = func(ctx context.Context, tenant identity.TenantID, request scim.Request, maximumMembers int, admit scim.ProtocolAdmission) (scim.Response, error) {
		return executor.ExecuteManagedAdmittedServiceProviderConfig(ctx, tenant, request, maximumMembers, profile, admit)
	}
	document := managedServiceProviderConfigSchema(profile, c.Limits.PageMax)
	// Use the same closed schema for the native response and for OpenAPI so
	// a mismatched effective profile cannot be advertised or disclosed.
	schema, err := compileProviderConfigSchema(document)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	h.validateDocument = func(ctx context.Context, body []byte) bool {
		result, err := schema.Validate(ctx, body)
		return err == nil && result.Valid
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "scim", OperationID: h.route.id, Handler: http.HandlerFunc(h.serve),
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: unsignedByteLimit(c.Limits.ResponseBytes),
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = managedDiscoveryWireDefinition(h.route, []fields{}, document, "Authorized effective managed capabilities.",
		"Exact canonical HTTPS capability GET. No body, query, content headers, cookies, conditionals, trailers or Idempotency-Key. Both native resource policies precede one shared atomic protocol admission. The selected runtime flags, page limit and optional immutable Group-only Bulk limits are required. User or mixed Bulk and password change are not advertised.")
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: []identityhttp.OperationDescriptor{op}})
}

func managedServiceProviderConfigSchema(profile scim.ServiceProviderCapabilities, pageMax int) fields {
	return effectiveServiceProviderConfigSchema(serviceProviderConfigProfile{
		bulk: profile.GroupBulkPolicy(), pageMax: pageMax, patch: profile.SupportsPatch(), filterAndSort: profile.SupportsFilterAndSort(), etag: profile.SupportsETag(),
	})
}

type serviceProviderConfigProfile struct {
	bulk                       scim.BulkPolicy
	pageMax                    int
	patch, filterAndSort, etag bool
}

func compileProviderConfigSchema(document fields) (*jsonschema.Schema, error) {
	compiler, err := jsonschema.NewCompiler()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	schema, err := compiler.Compile(context.Background(), wireJSON(document))
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	return schema, nil
}

func effectiveServiceProviderConfigSchema(profile serviceProviderConfigProfile) fields {
	flag := func(value bool) fields {
		return wireObject([]string{"supported"}, fields{"supported": fields{"const": value}})
	}
	scheme := wireObject([]string{"type", "name", "description", "specUri", "primary"}, fields{
		"type": fields{"const": "oauthbearertoken"}, "name": fields{"const": "OAuth Bearer Token"},
		"description": fields{"const": "Scoped bearer token"}, "specUri": fields{"const": "https://www.rfc-editor.org/rfc/rfc6750"},
		"primary": fields{"const": true},
	})
	return wireObject([]string{"schemas", "patch", "bulk", "filter", "changePassword", "sort", "etag", "authenticationSchemes"}, fields{
		"schemas": schemaURN(discoveryURN),
		"patch":   flag(profile.patch),
		"bulk": wireObject([]string{"supported", "maxOperations", "maxPayloadSize"}, fields{
			"supported":     fields{"const": profile.bulk != (scim.BulkPolicy{})},
			"maxOperations": fields{"const": profile.bulk.MaxOperations}, "maxPayloadSize": fields{"const": profile.bulk.MaxPayloadBytes},
		}),
		"filter": wireObject([]string{"supported", "maxResults"}, fields{
			"supported": fields{"const": profile.filterAndSort}, "maxResults": fields{"const": profile.pageMax},
		}),
		"changePassword": flag(false), "sort": flag(profile.filterAndSort), "etag": flag(profile.etag),
		"authenticationSchemes": fields{"type": "array", "minItems": 1, "maxItems": 1, "items": scheme},
	})
}
