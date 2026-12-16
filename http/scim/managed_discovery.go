package scimhttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scim "github.com/faustbrian/go-scim"
)

// ManagedDiscoveryExecutor owns the current managed bearer, both resource
// policies, catalog selection and the final disclosure fence. It calls admit
// synchronously with its configured tenant and client once after authorization
// and request validation and before lookup or rendering. Inputs and gate are
// borrowed for this call; implementations must be concurrency-safe, honor ctx,
// and not retain inputs or start detached work.
type ManagedDiscoveryExecutor interface {
	ExecuteManagedAdmittedDiscovery(context.Context, identity.TenantID, scim.Request, int, scim.ProtocolAdmission) (scim.Response, error)
}

// ManagedDiscoveryConfig selects the combined Schema and ResourceType catalog.
// Network must match the outer HTTPS router and Limits the native profile.
// Rate shares the native SCIM protocol quota, and MaximumMembers matches the
// configured Group ceiling (0..scim.DefaultGroupMembers; zero permits only
// empty groups). MaximumDuration is 1ms..30s and earlier deadlines win. Borrowed
// dependencies must outlive all requests.
type ManagedDiscoveryConfig struct {
	Network         identityhttp.NetworkConfig
	Executor        ManagedDiscoveryExecutor
	Rate            ProtocolRateConfig
	Limits          scim.Limits
	MaximumDuration time.Duration
	MaximumMembers  int
}

// Format redacts native dependencies and protocol rate-key custody.
func (ManagedDiscoveryConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimhttp.ManagedDiscoveryConfig(redacted)"))
}

// MarshalJSON rejects implicit runtime configuration export.
func (ManagedDiscoveryConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText rejects implicit runtime configuration export.
func (ManagedDiscoveryConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

type discoveryRoute struct {
	operation scim.Operation
	id, path  string
	parameter string
	schemaURN string
	scheme    string
}

const (
	discoverySchemaURN = "urn:ietf:params:scim:schemas:core:2.0:Schema"
	discoveryTypeURN   = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
)

// NewManagedDiscoveryFeature selects only the four canonical Schema and
// ResourceType list and item GETs. It does not select ServiceProviderConfig,
// Bulk, resources or writes. Compose its disjoint Operations under feature ID
// "scim" and make both advertised collection endpoints available. The router
// owns canonical literal item path binding; the outer server owns raw IO.
func NewManagedDiscoveryFeature(c ManagedDiscoveryConfig) (identityhttp.Feature, error) {
	if missingManagedOwner(c.Executor) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	boundary, err := newManagedDiscoveryHTTP(c.Network, c.Rate, c.Limits, c.MaximumDuration, c.MaximumMembers)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	boundary.executeNative = c.Executor.ExecuteManagedAdmittedDiscovery
	var operations []identityhttp.OperationDescriptor
	for _, route := range [...]discoveryRoute{
		{scim.SchemasList, "identity.scim.schemas-list", "/scim/v2/Schemas", "", discoverySchemaURN, "SCIMManagedSchemasBearer"},
		{scim.SchemaGet, "identity.scim.schema-get", "/scim/v2/Schemas", "schema_uri", discoverySchemaURN, "SCIMManagedSchemaBearer"},
		{scim.ResourceTypesList, "identity.scim.resource-types-list", "/scim/v2/ResourceTypes", "", discoveryTypeURN, "SCIMManagedResourceTypesBearer"},
		{scim.ResourceTypeGet, "identity.scim.resource-type-get", "/scim/v2/ResourceTypes", "resource_type_id", discoveryTypeURN, "SCIMManagedResourceTypeBearer"},
	} {
		h := boundary
		h.route = route
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
			Owner: "scim", OperationID: route.id, Handler: http.HandlerFunc(h.serve),
			CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: unsignedByteLimit(c.Limits.ResponseBytes),
		})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire = managedDiscoveryWire(route, c.Limits, int(c.Network.Limits.MaximumURLBytes))
		operations = append(operations, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: operations})
}

type managedDiscoveryHTTP struct {
	network          *identityhttp.NetworkResolver
	decoder          *identityhttp.RequestDecoder
	executeNative    func(context.Context, identity.TenantID, scim.Request, int, scim.ProtocolAdmission) (scim.Response, error)
	validateDocument func(context.Context, []byte) bool
	rate             *protocolRate
	limits           scim.Limits
	duration         time.Duration
	maximumMembers   int
	route            discoveryRoute
}

func newManagedDiscoveryHTTP(c identityhttp.NetworkConfig, quota ProtocolRateConfig, limits scim.Limits, duration time.Duration, maximumMembers int) (managedDiscoveryHTTP, error) {
	if len(c.TenantHosts) == 0 || duration < time.Millisecond || duration > 30*time.Second || maximumMembers < 0 || maximumMembers > scim.DefaultGroupMembers {
		return managedDiscoveryHTTP{}, identityhttp.ErrInvalidInput
	}
	if _, err := scim.ParseMappingPath("id", nil, limits); err != nil {
		return managedDiscoveryHTTP{}, identityhttp.ErrInvalidInput
	}
	network, decoder, err := identityhttp.NewSCIMRequestBoundary(c)
	if err != nil {
		return managedDiscoveryHTTP{}, err
	}
	rate, err := newProtocolRate(quota)
	if err != nil {
		return managedDiscoveryHTTP{}, err
	}
	return managedDiscoveryHTTP{network: network, decoder: decoder, rate: rate, limits: limits, duration: duration, maximumMembers: maximumMembers}, nil
}

func (h managedDiscoveryHTTP) serve(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	response, denial := h.execute(r.WithContext(ctx))
	if ctx.Err() != nil {
		response, denial = scim.Response{}, scim.NewError(503, "")
	}
	writeProtocolResponse(w, response.Body, denial)
}

func (h managedDiscoveryHTTP) execute(r *http.Request) (response scim.Response, denial *scim.Error) {
	defer func() {
		if recover() != nil {
			response, denial = scim.Response{}, scim.NewError(503, "")
		}
	}()
	target, path := "", h.route.path
	if h.route.parameter != "" {
		target = r.PathValue(h.route.parameter)
		if target == "" || target == "." || target == ".." || target == ".search" || strings.ContainsAny(target, "/%?#\\{}") {
			return scim.Response{}, scim.NewError(404, "")
		}
		path += "/" + target
	}
	if r.URL == nil || r.URL.Path != path || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		return scim.Response{}, scim.NewError(404, "")
	}
	if r.Method != http.MethodGet {
		return scim.Response{}, scim.NewError(405, "")
	}
	if len(target) > h.limits.StringBytes {
		return scim.Response{}, scim.NewError(400, "invalidValue")
	}
	facts, err := h.network.Resolve(r)
	if err != nil {
		if errors.Is(err, identityhttp.ErrUnavailable) {
			return scim.Response{}, scim.NewError(503, "")
		}
		return scim.Response{}, scim.NewError(400, "invalidValue")
	}
	if facts.Scheme() != "https" || facts.Realm() != identityhttp.RealmTenant {
		return scim.Response{}, scim.NewError(403, "")
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || r.Body != nil && r.Body != http.NoBody || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 {
		return scim.Response{}, scim.NewError(400, "invalidValue")
	}
	for header := range r.Header {
		switch strings.ToLower(header) {
		case "content-type", "content-encoding":
			return scim.Response{}, scim.NewError(415, "")
		case "cookie", "trailer", "if-match", "if-none-match", "if-modified-since", "if-unmodified-since", "if-range", "range":
			return scim.Response{}, scim.NewError(400, "invalidValue")
		}
	}
	if _, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return scim.Response{}, scim.NewError(400, "invalidValue")
	}
	credential, _, err := h.decoder.Bearer(r, identityhttp.HeaderRequired)
	if err != nil {
		return scim.Response{}, scim.NewError(401, "")
	}

	request := scim.Request{Operation: h.route.operation, Credential: credential, ResourceID: target}
	calls, admitted := 0, false
	gate := func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		calls++
		if calls != 1 {
			return scim.NewError(503, "")
		}
		if client.TenantID != facts.TenantID() {
			return scim.NewError(403, "")
		}
		denial := h.rate.admit(ctx, client, facts.ClientIP())
		admitted = denial == nil
		return denial
	}
	response, err = h.executeNative(r.Context(), facts.TenantID(), request, h.maximumMembers, gate)
	if calls > 1 || r.Context().Err() != nil {
		return scim.Response{}, scim.NewError(503, "")
	}
	if err != nil {
		var protocol *scim.Error
		if !errors.As(err, &protocol) || protocol == nil {
			return scim.Response{}, scim.NewError(503, "")
		}
		// A catalog miss is selected only after authorized admission to a
		// concrete item lookup. A native pre-admission 404 cannot disclose it.
		if protocol.StatusCode() == 404 && (target == "" || calls != 1 || !admitted) {
			return scim.Response{}, scim.NewError(503, "")
		}
		return scim.Response{}, protocol
	}
	if calls != 1 || !admitted || !validDiscoveryResponseEnvelope(response, h.limits.ResponseBytes) {
		return scim.Response{}, scim.NewError(503, "")
	}
	if h.validateDocument != nil {
		if !h.validateDocument(r.Context(), response.Body) {
			return scim.Response{}, scim.NewError(503, "")
		}
	} else if !h.route.validDocument(response.Body, target, h.limits) {
		return scim.Response{}, scim.NewError(503, "")
	}
	return response, nil
}

func validDiscoveryResponseEnvelope(response scim.Response, maximum int) bool {
	return response.Status == 200 && response.ContentType == scimMedia && len(response.Body) != 0 && len(response.Body) <= maximum && response.ETag == "" && response.Location == ""
}

func (route discoveryRoute) validDocument(body []byte, target string, limits scim.Limits) bool {
	if route.parameter != "" {
		return validDiscoveryItem(body, route.schemaURN, target, limits.StringBytes)
	}
	var list struct {
		Schemas      []string          `json:"schemas"`
		Resources    []json.RawMessage `json:"Resources"`
		TotalResults *int              `json:"totalResults"`
		StartIndex   *int              `json:"startIndex"`
		ItemsPerPage *int              `json:"itemsPerPage"`
	}
	if json.Unmarshal(body, &list) != nil || len(list.Schemas) != 1 || list.Schemas[0] != managedUsersListResponseURN || list.Resources == nil || len(list.Resources) > limits.ResourceAttributes || list.TotalResults == nil || list.StartIndex == nil || list.ItemsPerPage == nil {
		return false
	}
	if *list.StartIndex != 1 || *list.TotalResults != len(list.Resources) || *list.ItemsPerPage != len(list.Resources) {
		return false
	}
	for _, item := range list.Resources {
		if !validDiscoveryItem(item, route.schemaURN, "", limits.StringBytes) {
			return false
		}
	}
	return true
}

func validDiscoveryItem(body []byte, urn, target string, maximumString int) bool {
	var item struct {
		Schemas []string `json:"schemas"`
		ID      string   `json:"id"`
	}
	return json.Unmarshal(body, &item) == nil && len(item.Schemas) == 1 && item.Schemas[0] == urn &&
		item.ID != "" && len(item.ID) <= maximumString && (target == "" || item.ID == target)
}
