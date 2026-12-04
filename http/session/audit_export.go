package sessionhttp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	auditExportOperation = "identity.audit.export"
	auditExportPath      = "/v1/audit/export"
	// The public AuditExport contract fixes these absolute export ceilings.
	auditExportMaximumRecords = 10000
	auditExportMaximumBytes   = 64 << 20
)

// AuditExportInput borrows original ordinary-session custody and exact export
// intent for one bounded native call. TenantID comes only from trusted network
// mapping. The handle, query digest, key and cursor convey no authority. Do not
// log, retain or persist this input.
type AuditExportInput struct {
	TenantID        identity.TenantID
	Bearer          authentication.BearerCredential
	CSRF            session.CSRFToken
	Key             identity.IdempotencyKey
	InvestigationID identity.InvestigationID
	QueryDigest     [32]byte
	// Format is exactly jsonl or csv, never caller-selected media or a filename.
	Format         string
	MaximumRecords uint32
	MaximumBytes   uint64
	Reason         string
	Cursor         string
}

// String suppresses credentials, private intent and the opaque cursor.
func (AuditExportInput) String() string { return "sessionhttp.AuditExportInput(redacted)" }

// GoString suppresses the input in Go-syntax diagnostics.
func (in AuditExportInput) GoString() string { return in.String() }

// LogValue emits no private intent, cursor or credentials.
func (in AuditExportInput) LogValue() slog.Value { return slog.StringValue(in.String()) }

// MarshalJSON denies implicit original-credential serialization.
func (AuditExportInput) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText denies implicit text or map-key credential export.
func (AuditExportInput) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// AuditExportResult transfers one permission-filtered export stream to the
// transport, which closes it on every returned path, including native error.
// ContentLength and ContentDigest describe those exact bytes. AuditID is the
// original protected export access record; ContinuationCursor is empty at
// completion. Any native error invalidates all result fields.
type AuditExportResult struct {
	Stream             io.ReadCloser
	ContentLength      uint64
	ContentDigest      [32]byte
	ContinuationCursor string
	AuditID            identity.AuditID
}

// AuditExportNative owns fresh original-session authentication, stored-session
// CSRF, registered reason, investigation binding and current event/field grants.
// It calls admission synchronously exactly once with the authenticated current
// actor after authorization and before request-key mutation or export work.
// It must honor admission errors, never retain inputs or callbacks, and support
// concurrent bounded cancellation-aware calls. A successful stream requires
// acknowledged protected audit and durable output; transport adds no authority.
type AuditExportNative interface {
	AuditExportWithAdmission(context.Context, AuditExportInput, func(context.Context, identity.UserID) error) (AuditExportResult, error)
}

// AuditExportRate borrows the shared audited rate.admin owner. Success has no
// retry hint. ErrRateLimited requires 1..60 whole seconds; other errors and
// malformed retry hints fail closed without advertising a retry.
type AuditExportRate interface {
	Configured() bool
	AdmitAuditExport(context.Context, identityhttp.NetworkFacts, identity.UserID) (time.Duration, error)
}

// AuditExportConfig selects one detached export operation. Network and origins
// are copied immutable policies; borrowed Native and Rate must be concurrent
// owners and outlive all requests. MaximumDuration is 1ms..30s and never extends
// an inbound deadline. OriginalCookieName selects an ordinary __Host- cookie.
type AuditExportConfig struct {
	Network            identityhttp.NetworkConfig
	TrustedOrigins     []identityhttp.Origin
	OriginalCookieName string
	Native             AuditExportNative
	Rate               AuditExportRate
	MaximumDuration    time.Duration
}

// NewAuditExportOperation constructs canonical POST /v1/audit/export without
// IO or route mounting. Only a mapped HTTPS tenant, exact trusted Origin,
// original cookie, stored-session X-CSRF-Token and one exact Idempotency-Key
// are accepted. Strict named JSON carries only bounded export intent. Results
// are raw attachment bytes, never JSON framing, cookies or new credentials.
func NewAuditExportOperation(c AuditExportConfig) (identityhttp.OperationDescriptor, error) {
	if adminStatusMissing(c.Native) || adminStatusMissing(c.Rate) || !c.Rate.Configured() ||
		c.MaximumDuration < time.Millisecond || c.MaximumDuration > 30*time.Second || !validAuditReadCookieName(c.OriginalCookieName) {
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
	origins, err := identityhttp.NewOriginGuard(identityhttp.OriginGuardConfig{Network: network, TrustedOrigins: c.TrustedOrigins, RefererFallback: identityhttp.RefererFallbackDeny})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	csrf, err := identityhttp.NewCSRFDecoder(identityhttp.CSRFDecoderConfig{Origins: origins, FormField: "csrf_token"})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	h := auditExportHandler{network: network, decoder: decoder, origin: origins, csrf: csrf, cookie: c.OriginalCookieName, native: c.Native, rate: c.Rate, duration: c.MaximumDuration}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/reference", OperationID: auditExportOperation, Handler: h,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096,
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = auditExportWire(c.OriginalCookieName)
	return op, nil
}

type auditExportHandler struct {
	network  *identityhttp.NetworkResolver
	decoder  *identityhttp.RequestDecoder
	origin   *identityhttp.OriginGuard
	csrf     *identityhttp.CSRFDecoder
	cookie   string
	native   AuditExportNative
	rate     AuditExportRate
	duration time.Duration
}

func (h auditExportHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.URL == nil {
		writeAuditGetError(w, 400, "invalid_request")
		return
	}
	if r.URL.Path != auditExportPath || r.URL.EscapedPath() != auditExportPath {
		writeAuditGetError(w, 404, "not_found")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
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
	// net/http may assign the original request's trailer map only at EOF;
	// the WithContext copy used for bounded decoding cannot observe that assignment.
	if len(r.Trailer) != 0 {
		writeAuditGetError(w, 400, "invalid_request")
		return
	}
	if ctx.Err() != nil {
		writeAuditGetError(w, 503, "unavailable")
		return
	}
	admission := auditReadAdmission{ctx: ctx, facts: facts, rate: h.rate.AdmitAuditExport}
	out, err := h.native.AuditExportWithAdmission(ctx, input, admission.admit)
	if !adminStatusMissing(out.Stream) {
		defer out.Stream.Close()
	}
	if errors.Is(err, session.ErrInvalidInput) {
		err = identity.InvalidInputError{Field: "audit_export"}
	}
	if !admission.completed(w, err) {
		return
	}
	// An authorized JSONL projection may contain no visible rows, even while
	// traversal continues. CSV always contains its header (native export format).
	validEmpty := out.ContentLength != 0 || input.Format == "jsonl" && out.ContentDigest == sha256.Sum256(nil)
	if !admission.disclosable() || adminStatusMissing(out.Stream) || !validEmpty || out.ContentLength > input.MaximumBytes ||
		out.ContentDigest == ([32]byte{}) || !out.AuditID.Valid() || !auditExportCursor(out.ContinuationCursor) {
		writeAuditGetError(w, 503, "unavailable")
		return
	}
	media, filename := "application/x-ndjson", "audit-export.jsonl"
	if input.Format == "csv" {
		media, filename = "text/csv", "audit-export.csv"
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", media)
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Content-Length", strconv.FormatUint(out.ContentLength, 10))
	w.Header().Set("Content-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(out.ContentDigest[:])+":")
	w.Header().Set("X-Audit-ID", string(out.AuditID))
	if out.ContinuationCursor != "" {
		w.Header().Set("X-Continuation-Cursor", out.ContinuationCursor)
	}
	w.WriteHeader(http.StatusOK)
	if out.ContentLength == 0 {
		return
	}
	// Native output is already bounded and committed. Content-Length exposes
	// interrupted transfers; never append an error document or read past it.
	_, _ = io.CopyN(w, out.Stream, int64(out.ContentLength))
}

func (h auditExportHandler) decode(r *http.Request) (AuditExportInput, identityhttp.NetworkFacts, error) {
	var input AuditExportInput
	var empty identityhttp.NetworkFacts
	if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 {
		return input, empty, identityhttp.DecodeError{}
	}
	for name := range r.Header {
		switch auditRetentionPolicyChannel(name) {
		case "authorization", "proxyauthorization", "xapikey", "xidempotencykey", "trailer":
			return input, empty, identityhttp.DecodeError{}
		case "idempotencykey":
			if !strings.EqualFold(name, "Idempotency-Key") {
				return input, empty, identityhttp.DecodeError{}
			}
		case "csrftoken", "xcsrftoken":
			if !strings.EqualFold(name, "X-CSRF-Token") {
				return input, empty, identityhttp.DecodeError{}
			}
		}
	}
	key, _, err := h.decoder.IdempotencyKey(r, identityhttp.HeaderRequired)
	if err != nil {
		return input, empty, err
	}
	for _, cookie := range r.Cookies() {
		name := auditRetentionPolicyChannel(cookie.Name)
		if name == "idempotencykey" || name == "xidempotencykey" || name == "csrftoken" || name == "xcsrftoken" ||
			name == auditRetentionPolicyChannel(h.cookie) && cookie.Name != h.cookie {
			return input, empty, identityhttp.DecodeError{}
		}
	}
	facts, err := h.network.Resolve(r)
	if err != nil {
		if _, malformed := errors.AsType[identityhttp.DecodeError](err); malformed {
			err = adminStatusMisdirected{}
		}
		return input, empty, err
	}
	if facts.Realm() != identityhttp.RealmTenant || facts.Scheme() != "https" || facts.TenantID() == "" {
		return input, empty, adminStatusMisdirected{}
	}
	if _, err := h.origin.CheckBound(r, identityhttp.Origin(facts.Origin())); err != nil {
		return input, empty, err
	}
	bearer, _, err := h.decoder.CookieBearer(r, h.cookie, identityhttp.HeaderRequired)
	if err != nil {
		return input, empty, err
	}
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](h.decoder, r)
	if err != nil {
		return input, empty, err
	}
	if len(r.Trailer) != 0 || len(fields) < 6 || len(fields) > 7 {
		return input, empty, identityhttp.DecodeError{}
	}
	for name := range fields {
		switch name {
		case "investigationId", "queryDigest", "format", "maximumRecords", "maximumBytes", "reason", "cursor":
		default:
			return input, empty, identityhttp.DecodeError{}
		}
	}
	var investigation, digest, format, reason, cursor string
	if !adminStatusValue(fields["investigationId"], &investigation) || !adminStatusValue(fields["queryDigest"], &digest) ||
		!adminStatusValue(fields["format"], &format) || !adminStatusValue(fields["reason"], &reason) {
		return input, empty, identityhttp.DecodeError{}
	}
	if raw, present := fields["cursor"]; present && !adminStatusValue(raw, &cursor) {
		return input, empty, identityhttp.DecodeError{}
	}
	id, err := identity.ParseInvestigationID(investigation)
	if err != nil || len(digest) != 64 || format != "jsonl" && format != "csv" || !auditExportReason(reason) || !auditExportCursor(cursor) {
		return input, empty, identityhttp.DecodeError{}
	}
	digestBytes, err := hex.DecodeString(digest)
	if err != nil || hex.EncodeToString(digestBytes) != digest {
		return input, empty, identityhttp.DecodeError{}
	}
	var query [32]byte
	copy(query[:], digestBytes)
	records, recordsOK := auditRetentionPolicyUint(fields["maximumRecords"], 32)
	maximumBytes, bytesOK := auditRetentionPolicyUint(fields["maximumBytes"], 64)
	if query == ([32]byte{}) || !recordsOK || records > auditExportMaximumRecords || !bytesOK || maximumBytes > auditExportMaximumBytes {
		return input, empty, identityhttp.DecodeError{}
	}
	csrf, _, err := identityhttp.DecodeCSRF(h.csrf, r, session.ParseCSRFToken)
	if err != nil {
		return input, empty, err
	}
	input = AuditExportInput{TenantID: facts.TenantID(), Bearer: bearer, CSRF: csrf, Key: key, InvestigationID: id, QueryDigest: query, Format: format,
		MaximumRecords: uint32(records), MaximumBytes: maximumBytes, Reason: reason, Cursor: cursor}
	return input, facts, nil
}

func auditExportReason(value string) bool {
	if len(value) == 0 || len(value) > 512 {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func auditExportCursor(value string) bool {
	if len(value) > 1024 {
		return false
	}
	for i := range len(value) {
		if value[i] < '!' || value[i] > '~' {
			return false
		}
	}
	return true
}
