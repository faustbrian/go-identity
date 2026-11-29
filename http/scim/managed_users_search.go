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

const (
	managedUsersSearchOperation = "identity.scim.user-search"
	managedUsersSearchPath      = "/scim/v2/Users/.search"
)

// ManagedUsersSearchExecutor owns current bearer, connection and operation
// authority, SearchRequest planning and the complete native User snapshot.
// It invokes admission synchronously exactly once after planning and current
// authorization, before any resource read, with its configured tenant/client.
// Inputs and admission are borrowed for the bounded call. Implementations must
// honor ctx, support concurrency, retain no invocation and start no detached work.
type ManagedUsersSearchExecutor interface {
	ExecuteManagedAdmittedUserSearch(context.Context, identity.TenantID, scim.Request, scim.ProtocolAdmission) (scim.Response, error)
}

// ManagedUsersSearchConfig selects one native-owned protocol read. Network
// must match the outer HTTPS router and Limits the native profile. Rate shares
// the existing SCIM atomic backend, namespace and digest key with sibling
// routes. Borrowed owners must outlive requests; no lifetime transfers.
// MaximumDuration is 1ms..30s; earlier request/native deadlines win.
type ManagedUsersSearchConfig struct {
	Network         identityhttp.NetworkConfig
	Executor        ManagedUsersSearchExecutor
	Rate            ProtocolRateConfig
	Limits          scim.Limits
	MaximumDuration time.Duration
}

// Format redacts borrowed dependencies and rate-key custody.
func (ManagedUsersSearchConfig) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("scimhttp.ManagedUsersSearchConfig(redacted)"))
}

// MarshalJSON refuses implicit runtime configuration export.
func (ManagedUsersSearchConfig) MarshalJSON() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// MarshalText refuses implicit runtime configuration export.
func (ManagedUsersSearchConfig) MarshalText() ([]byte, error) {
	return nil, identityhttp.ErrInvalidInput
}

// NewManagedUsersSearchFeature selects only POST /scim/v2/Users/.search via
// an issued managed SCIM bearer. Bounded raw SearchRequest bytes go to the
// native owner unchanged. This does not select GET, Group or root search.
// Compose disjoint Operations under the canonical feature ID "scim". Keep
// the outer request and server raw-I/O limits; no body read, persistence or
// quota admission runs during construction.
func NewManagedUsersSearchFeature(c ManagedUsersSearchConfig) (identityhttp.Feature, error) {
	if missingManagedOwner(c.Executor) || len(c.Network.TenantHosts) == 0 || c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second {
		return identityhttp.Feature{}, identityhttp.ErrInvalidInput
	}
	if _, err := scim.ParseMappingPath("userName", nil, c.Limits); err != nil {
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
	maximumBody := min(c.Limits.BodyBytes, int(c.Network.Limits.MaximumBodyBytes), int(c.Network.Limits.MaximumDecodedBytes))
	h := managedUsersSearchHTTP{network: network, decoder: decoder, executor: c.Executor, rate: rate,
		bodyMaximum: maximumBody, responseMaximum: c.Limits.ResponseBytes, pageMaximum: c.Limits.PageMax, duration: c.MaximumDuration}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "scim", OperationID: managedUsersSearchOperation, Handler: http.HandlerFunc(h.serve),
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: uint64(c.Limits.ResponseBytes),
	})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = managedUsersSearchWire(c.Limits, maximumBody)
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "scim", Operations: []identityhttp.OperationDescriptor{op}})
}

type managedUsersSearchHTTP struct {
	network         *identityhttp.NetworkResolver
	decoder         *identityhttp.RequestDecoder
	executor        ManagedUsersSearchExecutor
	rate            *protocolRate
	bodyMaximum     int
	responseMaximum int
	pageMaximum     int
	duration        time.Duration
}

func (h managedUsersSearchHTTP) serve(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	result, denial := h.execute(ctx, r)
	if ctx.Err() != nil {
		result, denial = nil, scim.NewError(503, "")
	}
	writeProtocolResponse(w, result, denial)
}

func (h managedUsersSearchHTTP) execute(ctx context.Context, original *http.Request) (result []byte, denial *scim.Error) {
	defer func() {
		if recover() != nil {
			result, denial = nil, scim.NewError(503, "")
		}
	}()
	r := original.WithContext(ctx)
	if r.URL.Path != managedUsersSearchPath || r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path {
		return nil, scim.NewError(404, "")
	}
	if r.Method != http.MethodPost {
		return nil, scim.NewError(405, "")
	}
	facts, err := h.network.Resolve(r)
	if err != nil {
		if errors.Is(err, identityhttp.ErrUnavailable) {
			return nil, scim.NewError(503, "")
		}
		return nil, scim.NewError(400, "invalidValue")
	}
	if facts.Scheme() != "https" || facts.Realm() != identityhttp.RealmTenant {
		return nil, scim.NewError(403, "")
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return nil, scim.NewError(400, "invalidValue")
	}
	for header := range r.Header {
		switch strings.ToLower(header) {
		case "cookie", "if-match", "if-none-match", "if-modified-since", "if-unmodified-since", "if-range", "range":
			return nil, scim.NewError(400, "invalidValue")
		}
	}
	if _, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderForbidden); err != nil {
		return nil, scim.NewError(400, "invalidValue")
	}
	credential, _, err := h.decoder.Bearer(r, identityhttp.HeaderRequired)
	if err != nil {
		return nil, scim.NewError(401, "")
	}
	body, bodyError := readBulkBody(r, h.bodyMaximum)
	if bodyError != nil {
		return nil, bodyError
	}
	defer clear(body)
	// Direct mounts do not have the outer router's read guard. Observe the
	// incoming request only after the body read can have populated trailers.
	if len(original.Trailer) != 0 {
		return nil, scim.NewError(400, "invalidSyntax")
	}
	contentType, _ := protocolHeader(r, "Content-Type")
	encoding, _ := protocolHeader(r, "Content-Encoding")
	request := scim.Request{Operation: scim.UserSearch, Credential: credential, Body: body, ContentType: contentType, ContentEncoding: encoding}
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
	response, err := h.executor.ExecuteManagedAdmittedUserSearch(r.Context(), facts.TenantID(), request, gate)
	if err != nil {
		var protocol *scim.Error
		if errors.As(err, &protocol) && protocol != nil {
			return nil, protocol
		}
		return nil, scim.NewError(503, "")
	}
	if calls != 1 || !admitted || r.Context().Err() != nil || !h.validResponse(response) {
		return nil, scim.NewError(503, "")
	}
	return response.Body, nil
}

func (h managedUsersSearchHTTP) validResponse(response scim.Response) bool {
	if response.Status != http.StatusOK || response.ContentType != scimMedia || response.ETag != "" || response.Location != "" ||
		len(response.Body) == 0 || len(response.Body) > h.responseMaximum {
		return false
	}
	// Check the protocol envelope; the native snapshot owns every projected
	// User field. Return its original bytes instead of decoding and remapping data.
	var page struct {
		Schemas      []string
		TotalResults *int
		StartIndex   *int
		ItemsPerPage *int
		Resources    []json.RawMessage
	}
	if err := json.Unmarshal(response.Body, &page); err != nil || len(page.Schemas) != 1 || page.Schemas[0] != managedUsersListResponseURN ||
		page.TotalResults == nil || page.StartIndex == nil || page.ItemsPerPage == nil || page.Resources == nil {
		return false
	}
	count := len(page.Resources)
	return *page.StartIndex >= 1 && *page.TotalResults >= count && *page.ItemsPerPage == count && count <= h.pageMaximum
}
