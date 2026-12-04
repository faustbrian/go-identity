package sessionhttp

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	auditSearchOperation = "identity.audit.search"
	auditSearchPath      = "/v1/audit/search"
	// All three identifiers can carry 1024 bytes each. At 500 records,
	// JSON's six-byte escapes alone can exceed the two-field List ceiling.
	auditSearchResponseBytes = 12 << 20
)

// AuditSearchInput carries exact predicates, ordered projection and borrowed
// ordinary-session custody. It must not be logged, persisted or retained.
type AuditSearchInput struct {
	// TenantID is resolved from the trusted HTTPS network facts.
	TenantID identity.TenantID
	// Bearer is borrowed original-session custody, never an alternate header.
	Bearer authentication.BearerCredential
	// From is the inclusive lower UTC recording-time boundary.
	From time.Time
	// To is the inclusive upper UTC recording-time boundary.
	To time.Time
	// Limit bounds the native page to 1..500 records.
	Limit uint32
	// Cursor identifies an opaque continuation and confers no authority.
	Cursor string
	// EventTypes matches registered actions.
	EventTypes []string
	// ActorIDs matches identifiers of audited actors.
	ActorIDs []string
	// SubjectIDs matches canonical user subjects.
	SubjectIDs []string
	// ResourceIDs matches canonical audited target identifiers.
	ResourceIDs []string
	// Fields requests permission-filtered fields in the exact response order.
	Fields []string
}

// Format prevents accidental disclosure of credential, filters and cursor.
func (AuditSearchInput) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "sessionhttp.AuditSearchInput(redacted)")
}

// MarshalJSON denies serialization of borrowed credentials.
func (AuditSearchInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText denies implicit text or map-key export.
func (AuditSearchInput) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// AuditSearchResult contains only permission-filtered projections.
type AuditSearchResult struct {
	// Records contains the native page in recording order and must not be nil.
	Records []AuditGetRecord
	// NextCursor is the opaque native continuation, or empty at completion.
	NextCursor string
	// QueryDigest identifies normalized query intent, not the current page.
	QueryDigest [32]byte
	// InvestigationID optionally identifies the retained query with QueryDigest.
	// It conveys no authority; empty preserves the non-retaining profile.
	InvestigationID identity.InvestigationID
}

// AuditSearchNative owns fresh original-session authentication, exact
// investigation, predicate, event and field authorization, and acknowledged
// protected audit before disclosure. It must call admission synchronously
// once after authorization and before lookup, honoring its error. Calls are
// bounded and cancellable. Never retain the input or callback.
type AuditSearchNative interface {
	AuditSearchWithAdmission(context.Context, AuditSearchInput, func(context.Context, identity.UserID) error) (AuditSearchResult, error)
}

// AuditSearchRate borrows the shared audited administrative quota, not an
// independent search budget. Success has no retry hint; an audited limit must
// have a bounded 1..60 second whole-second hint. All other failures deny.
type AuditSearchRate interface {
	Configured() bool
	AdmitAuditSearch(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

// AuditSearchConfig selects one detached original-cookie search operation.
// Borrowed Native and Rate must be concurrent-safe and outlive all requests.
type AuditSearchConfig struct {
	// Network resolves the exact HTTPS tenant and enforces request bounds.
	Network identityhttp.NetworkConfig
	// OriginalCookieName selects the ordinary secure session cookie.
	OriginalCookieName string
	// Native is the borrowed authorization and query owner.
	Native AuditSearchNative
	// Rate is the borrowed shared administrative limiter.
	Rate AuditSearchRate
	// MaximumDuration caps the operation at 1ms..30s without extending an inbound deadline.
	MaximumDuration time.Duration
}

// NewAuditSearchOperation constructs the canonical optional GET descriptor
// without registering routes or performing IO. Only the mapped HTTPS tenant
// and original ordinary cookie can supply custody. Query arrays each use one
// JSON value in the bounded URL. No response changes cookies.
func NewAuditSearchOperation(c AuditSearchConfig) (identityhttp.OperationDescriptor, error) {
	name := c.OriginalCookieName
	if adminStatusMissing(c.Native) || adminStatusMissing(c.Rate) || !c.Rate.Configured() ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || !validAuditReadCookieName(name) {
		return identityhttp.OperationDescriptor{}, identityhttp.ErrInvalidInput
	}
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	decoder, err := identityhttp.NewRequestDecoder(c.Network.Limits)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	h := auditSearchHandler{network: network, decoder: decoder, cookie: name, native: c.Native, rate: c.Rate, duration: c.MaximumDuration}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/reference", OperationID: auditSearchOperation, Handler: h,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}, MaximumSerializedBytes: auditSearchResponseBytes,
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = auditSearchWire(name)
	return op, nil
}

type auditSearchHandler struct {
	network  *identityhttp.NetworkResolver
	decoder  *identityhttp.RequestDecoder
	cookie   string
	native   AuditSearchNative
	rate     AuditSearchRate
	duration time.Duration
}

func (h auditSearchHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		writeAuditGetError(w, 400, "invalid_request")
		return
	}
	if r.URL.Path != auditSearchPath || r.URL.EscapedPath() != auditSearchPath {
		writeAuditGetError(w, 404, "not_found")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeAuditGetError(w, 405, "method_not_allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.duration)
	defer cancel()
	input, facts, err := h.decode(r.WithContext(ctx))
	if err != nil {
		status, code := adminStatusError(err)
		writeAuditGetError(w, status, code)
		return
	}
	admission := auditReadAdmission{ctx: ctx, facts: facts, rate: h.rate.AdmitAuditSearch}
	// Keep the HTTP response oracle independent of any slices the native
	// owner can observe. It cannot broaden the caller's requested shape.
	result, err := h.native.AuditSearchWithAdmission(ctx, cloneAuditSearchInput(input), admission.admit)
	if !admission.completed(w, err) {
		return
	}
	if !admission.disclosable() || !validAuditSearchResult(result, input) {
		writeAuditGetError(w, 503, "unavailable")
		return
	}
	body, err := json.Marshal(struct {
		Records         []AuditGetRecord         `json:"records"`
		NextCursor      string                   `json:"nextCursor"`
		Digest          string                   `json:"queryDigest"`
		InvestigationID identity.InvestigationID `json:"investigationId,omitempty"`
	}{result.Records, result.NextCursor, hex.EncodeToString(result.QueryDigest[:]), result.InvestigationID})
	if err != nil || len(body)+1 > auditSearchResponseBytes || !admission.disclosable() {
		writeAuditGetError(w, 503, "unavailable")
		return
	}
	response(w, 200, string(body))
}

func (h auditSearchHandler) decode(r *http.Request) (AuditSearchInput, identityhttp.NetworkFacts, error) {
	var input AuditSearchInput
	var empty identityhttp.NetworkFacts
	if !validAuditReadEnvelope(r, h.cookie) {
		return input, empty, identityhttp.DecodeError{}
	}
	values, err := h.decoder.Query(r)
	if err != nil {
		return input, empty, err
	}
	query, err := decodeAuditSearchQuery(values)
	if err != nil {
		return input, empty, err
	}
	facts, bearer, err := resolveAuditReadCredential(r, h.network, h.decoder, h.cookie)
	if err != nil {
		return input, empty, err
	}
	return AuditSearchInput{
		TenantID: facts.TenantID(), Bearer: bearer, From: query.from, To: query.to, Limit: query.limit, Cursor: query.cursor,
		EventTypes: query.eventTypes, ActorIDs: query.actorIDs, SubjectIDs: query.subjectIDs, ResourceIDs: query.resourceIDs, Fields: query.fields,
	}, facts, nil
}

func cloneAuditSearchInput(in AuditSearchInput) AuditSearchInput {
	in.EventTypes = slices.Clone(in.EventTypes)
	in.ActorIDs = slices.Clone(in.ActorIDs)
	in.SubjectIDs = slices.Clone(in.SubjectIDs)
	in.ResourceIDs = slices.Clone(in.ResourceIDs)
	in.Fields = slices.Clone(in.Fields)
	return in
}

func validAuditSearchResult(result AuditSearchResult, input AuditSearchInput) bool {
	if result.Records == nil || len(result.Records) > int(input.Limit) || !auditListCursor(result.NextCursor) || result.QueryDigest == ([32]byte{}) {
		return false
	}
	if result.InvestigationID != "" && !result.InvestigationID.Valid() {
		return false
	}
	seen := make(map[identity.AuditID]struct{}, len(result.Records))
	for _, record := range result.Records {
		if _, duplicate := seen[record.RecordID]; duplicate {
			return false
		}
		if record.TenantID != input.TenantID || !record.RecordID.Valid() || !adminSessionListID(string(record.TenantID)) ||
			!adminSessionListInstant(record.OccurredAt) || !validAuditSearchEventType(record.EventType) ||
			len(input.EventTypes) != 0 && !slices.Contains(input.EventTypes, record.EventType) ||
			len(record.Fields) != len(input.Fields) {
			return false
		}
		for i, field := range record.Fields {
			if field.Name != input.Fields[i] || field.Redacted != (field.Value == "") ||
				len(field.Value) > auditGetFieldValueBytes || !utf8.ValidString(field.Value) || strings.ContainsRune(field.Value, '\x00') {
				return false
			}
		}
		seen[record.RecordID] = struct{}{}
	}
	return true
}
