package scimhttp

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scim "github.com/faustbrian/go-scim"
)

// ManagedGroupBulkExecutor owns current issued-bearer and connection authority,
// Group-only request parsing, bounded graph execution and durable original-result
// replay. It calls admission once synchronously after current native
// authentication and Bulk authorization, before execution or replay disclosure.
// Request and callback are borrowed only during this call. Successful bytes must be detached from
// request storage. Implementations must honor ctx, support concurrent calls,
// retain no input or callback, and start no detached work. An error discloses no
// partial response and does not by itself prove rollback of uncertain effects.
type ManagedGroupBulkExecutor interface {
	ExecuteManagedGroupBulkProtocol(context.Context, identity.TenantID, scim.BulkRequest, scim.ProtocolAdmission) ([]byte, error)
}

// ManagedGroupBulkConfig selects native managed Group-only Bulk. Request and
// Response must match the immutable native execution policies. Request payload
// capacity must fit both Network raw and decoded limits, so co-selected discovery
// can truthfully advertise it. Network must match the outer HTTPS router. Rate
// borrows the same atomic backend, namespace and digest key as the other SCIM
// protocol operations. Dependencies are concurrency-safe and outlive requests;
// no backend or server lifetime transfers. MaximumDuration is 1ms..30s and earlier
// request or native deadlines win. Construction performs no IO.
type ManagedGroupBulkConfig struct {
	Network         identityhttp.NetworkConfig
	Executor        ManagedGroupBulkExecutor
	Rate            ProtocolRateConfig
	Request         scim.BulkPolicy
	Response        scim.BulkResponsePolicy
	MaximumDuration time.Duration
}

// Format redacts native dependencies and protocol rate-key custody.
func (ManagedGroupBulkConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimhttp.ManagedGroupBulkConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (ManagedGroupBulkConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime configuration export.
func (ManagedGroupBulkConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// NewManagedGroupBulkFeature selects only POST /scim/v2/Bulk through the existing
// bounded Bulk transport. The actual HTTPS tenant and explicit issued bearer go
// to the native managed owner; there is no cookie, alternate or preprovisioned
// authority fallback. An optional original Idempotency-Key remains native-owned;
// no header allocates a transport command, cache or retry. Compose disjoint
// Operations under feature ID "scim" and select managed discovery separately
// using the same immutable GroupBulkPolicy. User or mixed Bulk is not selected.
// The outer server retains body closure and raw IO/write deadline ownership.
func NewManagedGroupBulkFeature(c ManagedGroupBulkConfig) (identityhttp.Feature, error) {
	if missingManagedOwner(c.Executor) || len(c.Network.TenantHosts) == 0 ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second ||
		!validBulkPolicies(c.Request, c.Response) || !managedBulkFitsNetwork(c.Request, c.Network) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	network, decoder, err := identityhttp.NewSCIMRequestBoundary(c.Network)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	rate, err := newProtocolRate(c.Rate)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	h := bulkHTTP{network: network, decoder: decoder, executeBulk: c.Executor.ExecuteManagedGroupBulkProtocol,
		rate: rate, request: c.Request, response: c.Response, maximumDelay: c.MaximumDuration}
	handler := h.handler(bulkOperation)
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "scim", OperationID: bulkOperation, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone},
		MaximumSerializedBytes: uint64(c.Response.MaxBytes), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if denial := managedGroupBulkEnvelope(r); denial != nil {
				writeProtocolResponse(w, nil, denial)
				return
			}
			handler.ServeHTTP(w, r)
		}),
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = managedGroupBulkWire(c.Request)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: []identityhttp.OperationDescriptor{op}})
}

func validBulkPolicies(request scim.BulkPolicy, response scim.BulkResponsePolicy) bool {
	return request.MaxOperations >= 1 && request.MaxOperations <= 1000 &&
		request.MaxPayloadBytes >= 16384 && request.MaxPayloadBytes <= 2<<20 &&
		request.MaxOperationBytes >= 1024 && request.MaxOperationBytes <= 1<<20 && request.MaxOperationBytes <= request.MaxPayloadBytes &&
		response.MaxBytes >= 16384 && response.MaxBytes <= 4<<20 &&
		response.ErrorDetailBytes >= 0 && response.ErrorDetailBytes <= scim.DefaultLimits().ErrorDetailBytes
}

func managedBulkFitsNetwork(request scim.BulkPolicy, network identityhttp.NetworkConfig) bool {
	return request.MaxPayloadBytes > 0 && uint64(request.MaxPayloadBytes) <= network.Limits.MaximumBodyBytes &&
		uint64(request.MaxPayloadBytes) <= network.Limits.MaximumDecodedBytes
}

func managedGroupBulkEnvelope(r *http.Request) *scim.Error {
	if r.URL == nil || r.URL.Path != "/scim/v2/Bulk" || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		return scim.NewError(404, "")
	}
	if r.Method != http.MethodPost {
		return scim.NewError(405, "")
	}
	if len(r.Trailer) != 0 {
		return scim.NewError(400, "invalidValue")
	}
	for header := range r.Header {
		switch strings.ToLower(header) {
		case "if-match", "if-none-match", "if-modified-since", "if-unmodified-since", "if-range", "range":
			return scim.NewError(400, "invalidValue")
		}
	}
	return nil
}
