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

// ManagedGroupAndUserDeleteBulkExecutor owns the explicit native Group and
// acyclic User DELETE profile, including parsing, current issued-bearer and
// connection authority, resource limits, graph execution and durable replay.
// It invokes admission once synchronously after native authorization and before
// execution or replay disclosure. Inputs and callback are borrowed for the call;
// successful bytes must be detached. Implementations must honor ctx, support
// concurrent calls, retain no inputs or callback and start no detached work.
// Errors disclose no partial result and do not themselves prove rollback.
type ManagedGroupAndUserDeleteBulkExecutor interface {
	ExecuteManagedGroupAndUserDeleteBulkProtocol(context.Context, identity.TenantID, scim.BulkRequest, scim.ProtocolAdmission) ([]byte, error)
}

// ManagedBulkExecutor owns native managed Group Bulk with explicitly selected
// acyclic User operations. Its immutable native selection must agree with
// ManagedBulkConfig and the selected constructor. Native parsing, resource
// limits, current issued-bearer and connection authority, graph execution and
// durable replay remain native-owned.
// Admission is called once synchronously after native authorization and before
// execution or replay disclosure. Inputs and callback are borrowed for the call;
// successful bytes must be detached. Implementations must honor ctx, support
// concurrent calls, retain no inputs or callback and start no detached work.
// Errors disclose no partial result and do not themselves prove rollback.
type ManagedBulkExecutor interface {
	ExecuteManagedBulkProtocol(context.Context, identity.TenantID, scim.BulkRequest, scim.ProtocolAdmission) ([]byte, error)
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

// ManagedGroupAndUserDeleteBulkConfig selects native managed Group operations
// and acyclic User DELETE, not other User Bulk methods. Request and Response
// must match the immutable native policies; payload capacity must fit both
// Network raw and decoded limits. Network must match the outer HTTPS router.
// Rate borrows the same atomic backend, namespace and digest key as the other
// SCIM protocol routes. Dependencies must be concurrency-safe and outlive
// requests; no backend or server lifetime transfers. MaximumDuration is
// 1ms..30s; earlier request or native deadlines win. Construction performs no IO.
type ManagedGroupAndUserDeleteBulkConfig struct {
	Network         identityhttp.NetworkConfig
	Executor        ManagedGroupAndUserDeleteBulkExecutor
	Rate            ProtocolRateConfig
	Request         scim.BulkPolicy
	Response        scim.BulkResponsePolicy
	MaximumDuration time.Duration
}

// ManagedBulkConfig selects Group Bulk with independently opted-in acyclic
// User POST and DELETE. Groups are always enabled. NewManagedBulkFeature does
// not select User PUT; NewManagedBulkWithUserReplaceFeature adds acyclic User
// PUT without changing these flags. User PATCH and cycles are unsupported.
// Trusted assembly must bind Executor to the identical immutable Request,
// Response, UserCreate and UserDelete native policies:
// the flags describe the wire profile, not an HTTP parser or authority check.
// Payload capacity must fit both Network raw and decoded limits; Network must
// match the outer HTTPS router. Rate borrows the same atomic backend, namespace
// and digest key as the other SCIM protocol routes. Dependencies must be
// concurrency-safe and outlive requests; no backend or server lifetime transfers.
// MaximumDuration is 1ms..30s; earlier request or native deadlines win.
// Construction performs no IO.
type ManagedBulkConfig struct {
	Network         identityhttp.NetworkConfig
	Executor        ManagedBulkExecutor
	Rate            ProtocolRateConfig
	Request         scim.BulkPolicy
	Response        scim.BulkResponsePolicy
	MaximumDuration time.Duration
	UserCreate      bool
	UserDelete      bool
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

// Format redacts native dependencies and protocol rate-key custody.
func (ManagedGroupAndUserDeleteBulkConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimhttp.ManagedGroupAndUserDeleteBulkConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (ManagedGroupAndUserDeleteBulkConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime configuration export.
func (ManagedGroupAndUserDeleteBulkConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// Format redacts native dependencies and protocol rate-key custody.
func (ManagedBulkConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimhttp.ManagedBulkConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (ManagedBulkConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime configuration export.
func (ManagedBulkConfig) MarshalText() ([]byte, error) {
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
	if missingManagedOwner(c.Executor) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newManagedBulkFeature(managedBulkConfig{
		Network: c.Network, Rate: c.Rate, Request: c.Request, Response: c.Response, MaximumDuration: c.MaximumDuration,
		execute: c.Executor.ExecuteManagedGroupBulkProtocol, wire: managedGroupBulkWire,
	})
}

// NewManagedGroupAndUserDeleteBulkFeature selects only POST /scim/v2/Bulk for
// native Group POST/PUT/PATCH/DELETE and acyclic User DELETE. It calls exactly
// ExecuteManagedGroupAndUserDeleteBulkProtocol; native parsing determines the
// supported graph and rejects other User variants. The actual HTTPS tenant and
// issued bearer are forwarded without cookie or preprovisioned authority.
// Optional original Idempotency-Key custody and replay remain native-owned;
// transport allocates no command, cache or retry. This is an alternative to
// NewManagedGroupBulkFeature on the same operation, not an additional route.
// Resource routes and discovery remain separately selected. The outer server
// retains body closure and raw IO/write deadline ownership.
func NewManagedGroupAndUserDeleteBulkFeature(c ManagedGroupAndUserDeleteBulkConfig) (identityhttp.Feature, error) {
	if missingManagedOwner(c.Executor) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	return newManagedBulkFeature(managedBulkConfig{
		Network: c.Network, Rate: c.Rate, Request: c.Request, Response: c.Response, MaximumDuration: c.MaximumDuration,
		execute: c.Executor.ExecuteManagedGroupAndUserDeleteBulkProtocol, wire: managedGroupAndUserDeleteBulkWire,
	})
}

// NewManagedBulkFeature selects only POST /scim/v2/Bulk through
// ExecuteManagedBulkProtocol. Every profile enables Groups. UserCreate adds
// acyclic User POST to /Users with its own data and request-local bulkId, without
// a version; UserDelete independently adds acyclic User DELETE. User PUT, PATCH
// and cycles are unsupported. Trusted assembly must match both flags and the
// request/response policies to the immutable native owner. The shared transport
// forwards the actual HTTPS tenant, issued bearer, original body and optional
// Idempotency-Key without parsing operations or adding custody, cache or retry.
// This is an alternative to the existing Bulk selectors on the same operation;
// resource routes and discovery remain separately selected. The outer server
// retains body closure and raw IO/write deadline ownership.
func NewManagedBulkFeature(c ManagedBulkConfig) (identityhttp.Feature, error) {
	if missingManagedOwner(c.Executor) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	userCreate, userDelete := c.UserCreate, c.UserDelete
	return newManagedBulkFeature(managedBulkConfig{
		Network: c.Network, Rate: c.Rate, Request: c.Request, Response: c.Response, MaximumDuration: c.MaximumDuration,
		execute: c.Executor.ExecuteManagedBulkProtocol,
		wire: func(policy scim.BulkPolicy) *identityhttp.WireOperation {
			return managedBulkWire(policy, userCreate, userDelete)
		},
	})
}

// NewManagedBulkWithUserReplaceFeature selects POST /scim/v2/Bulk through the
// same ExecuteManagedBulkProtocol port and shared bounded transport as
// NewManagedBulkFeature. It additionally advertises acyclic User PUT at
// /Users/{id}, with complete writable data and a required strong original child
// version. UserCreate and UserDelete retain their independent selections;
// User PATCH and cycles remain unsupported. Trusted assembly must supply an
// immutable native executor that supports exactly this replacement profile and
// the configured flags and request/response policies. This constructor does
// not enable native methods or validate operations itself. The actual tenant,
// issued bearer, original body and optional outer Idempotency-Key are forwarded
// unchanged, with no second authorization, command, cache or retry. This is an
// alternative selector on the same route; resource routes and discovery remain
// separate. Outer body closure and raw IO/write deadlines remain server-owned.
func NewManagedBulkWithUserReplaceFeature(c ManagedBulkConfig) (identityhttp.Feature, error) {
	if missingManagedOwner(c.Executor) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	userCreate, userDelete := c.UserCreate, c.UserDelete
	return newManagedBulkFeature(managedBulkConfig{
		Network: c.Network, Rate: c.Rate, Request: c.Request, Response: c.Response, MaximumDuration: c.MaximumDuration,
		execute: c.Executor.ExecuteManagedBulkProtocol,
		wire: func(policy scim.BulkPolicy) *identityhttp.WireOperation {
			return managedBulkWithUserReplaceWire(policy, userCreate, userDelete)
		},
	})
}

// ManagedBulkUserMutations independently advertises acyclic User PUT and PATCH
// on the selected Bulk operation. POST and DELETE retain ManagedBulkConfig's
// independent flags. This trusted wire selection grants no native capability;
// assembly must bind the opaque executor to the identical native selections.
// The zero value selects neither mutation.
type ManagedBulkUserMutations struct {
	Replace bool
	Patch   bool
}

// NewManagedBulkWithUserMutationsFeature selects only POST /scim/v2/Bulk through
// the existing opaque ExecuteManagedBulkProtocol port and bounded transport.
// PATCH advertises complete PatchOp data, a canonical User resource and its
// required strong original child version. Replace independently advertises PUT;
// UserCreate and UserDelete remain independent. Trusted assembly must bind the
// executor to the matching immutable native User mutation selection and limits.
// Native parsing, authority, original Work, successor recovery and acyclic-only
// enforcement stay native-owned. No standalone route, discovery, authorization,
// command, result cache or retry is added. With PATCH off, the existing
// constructor and emitted OpenAPI are reused unchanged.
func NewManagedBulkWithUserMutationsFeature(c ManagedBulkConfig, users ManagedBulkUserMutations) (identityhttp.Feature, error) {
	if !users.Patch {
		if users.Replace {
			return NewManagedBulkWithUserReplaceFeature(c)
		}
		return NewManagedBulkFeature(c)
	}
	if missingManagedOwner(c.Executor) {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	userCreate, userDelete := c.UserCreate, c.UserDelete
	return newManagedBulkFeature(managedBulkConfig{
		Network: c.Network, Rate: c.Rate, Request: c.Request, Response: c.Response, MaximumDuration: c.MaximumDuration,
		execute: c.Executor.ExecuteManagedBulkProtocol,
		wire: func(policy scim.BulkPolicy) *identityhttp.WireOperation {
			return managedBulkWithUserMutationsWire(policy, userCreate, userDelete, users)
		},
	})
}

type managedBulkConfig struct {
	Network         identityhttp.NetworkConfig
	Rate            ProtocolRateConfig
	Request         scim.BulkPolicy
	Response        scim.BulkResponsePolicy
	MaximumDuration time.Duration
	execute         func(context.Context, identity.TenantID, scim.BulkRequest, scim.ProtocolAdmission) ([]byte, error)
	wire            func(scim.BulkPolicy) *identityhttp.WireOperation
}

func newManagedBulkFeature(c managedBulkConfig) (identityhttp.Feature, error) {
	if len(c.Network.TenantHosts) == 0 ||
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
	h := bulkHTTP{network: network, decoder: decoder, executeBulk: c.execute,
		rate: rate, request: c.Request, response: c.Response, maximumDelay: c.MaximumDuration}
	handler := h.handler(bulkOperation)
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "scim", OperationID: bulkOperation, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone},
		MaximumSerializedBytes: unsignedByteLimit(c.Response.MaxBytes), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	op.Wire = c.wire(c.Request)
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
