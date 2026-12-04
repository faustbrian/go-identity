package reference

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"log/slog"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const (
	// The public AuditExport operation fixes these absolute ceilings.
	auditExportMaxRecords = 10000
	auditExportMaxBytes   = 64 << 20
	auditExportMaxReason  = 512
	auditExportMaxCursor  = 1024
)

// AuditExportRequest selects one bounded export from a retained investigation.
// The bound investigator supplies original-cookie custody separately. A
// handle, cursor or retry key does not grant authorization or replace CSRF.
type AuditExportRequest struct {
	// TenantID selects the exact authenticated tenant.
	TenantID identity.TenantID
	// InvestigationID and QueryDigest must match the original retained query.
	InvestigationID identity.InvestigationID
	// QueryDigest identifies immutable Search or List intent, not result bytes.
	QueryDigest [32]byte
	// Format selects the representation of the same redacted projection.
	Format AuditExportFormat
	// MaximumRecords is the record ceiling for this export (1..10000).
	MaximumRecords uint32
	// MaximumBytes is the byte ceiling for this export (1..67108864).
	MaximumBytes uint64
	// Reason must be a registered machine-readable export reason.
	Reason string
	// Cursor resumes a previously admitted export traversal, or is empty.
	Cursor string
	// IdempotencyKey correlates exact authorized retries of this export.
	IdempotencyKey identity.IdempotencyKey
	// CSRF is the proof for the original authenticated cookie session.
	CSRF session.CSRFToken
}

// String omits the private request and transport credentials.
func (AuditExportRequest) String() string { return "reference.AuditExportRequest(redacted)" }

// GoString omits request facts from Go-syntax diagnostics.
func (r AuditExportRequest) GoString() string { return r.String() }

// LogValue emits no request facts, cursor or credentials.
func (AuditExportRequest) LogValue() slog.Value {
	return slog.StringValue(AuditExportRequest{}.String())
}

// MarshalJSON denies implicit serialization of the export request.
func (AuditExportRequest) MarshalJSON() ([]byte, error) { return nil, session.ErrSecretSerialization }

// MarshalText denies implicit text serialization of the export request.
func (AuditExportRequest) MarshalText() ([]byte, error) { return nil, session.ErrSecretSerialization }

// AuditExportResult identifies the exact, bounded, permission-filtered export
// bytes and the original protected access record.
type AuditExportResult struct {
	// Stream owns the returned bytes; the caller must close it.
	Stream io.ReadCloser
	// ContentLength is the exact number of bytes returned by Stream.
	ContentLength uint64
	// ContentDigest is SHA-256 over those exact bytes.
	ContentDigest [32]byte
	// ContinuationCursor resumes the same traversal, or is empty at completion.
	ContinuationCursor string
	// AuditID identifies immutable protected export access evidence.
	AuditID identity.AuditID
}

// auditExportRequestIntent correlates structural request input. Authorization,
// registered reason lookup and cursor authentication are separate admission
// checks. Keep credentials and the opaque cursor out of retained intent.
func auditExportRequestIntent(req AuditExportRequest) (identity.RequestIntent, error) {
	if !identity.AuditID(req.TenantID).Valid() || !req.InvestigationID.Valid() || req.QueryDigest == ([32]byte{}) || !req.Format.Valid() ||
		req.MaximumRecords == 0 || req.MaximumRecords > auditExportMaxRecords || req.MaximumBytes == 0 || req.MaximumBytes > auditExportMaxBytes ||
		!validAuditExportReason(req.Reason) || !validAuditExportCursorInput(req.Cursor) || req.IdempotencyKey == (identity.IdempotencyKey{}) {
		return identity.RequestIntent{}, identity.InvalidInputError{Field: "audit_export"}
	}
	cursorDigest := sha256.Sum256([]byte("identity.audit.export/request-cursor/v1\x00" + req.Cursor))
	text := func(name, value string) identity.FeatureField {
		return identity.FeatureField{Name: name, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: value}}
	}
	return identity.NewRequestIntent([]identity.FeatureField{
		text("export.tenant", string(req.TenantID)),
		text("export.investigation", string(req.InvestigationID)),
		{Name: "export.query-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: req.QueryDigest[:]}},
		text("export.format", string(req.Format)),
		{Name: "export.maximum-records", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: uint64(req.MaximumRecords)}},
		{Name: "export.maximum-bytes", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: req.MaximumBytes}},
		text("export.reason", req.Reason),
		{Name: "export.cursor-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: cursorDigest[:]}},
	})
}

// auditExportRequestDigest commits the same sorted, typed facts as the keyed
// command, without serializing transport credentials or Go union layouts.
func auditExportRequestDigest(key [32]byte, req AuditExportRequest) ([32]byte, error) {
	if key == ([32]byte{}) {
		return [32]byte{}, identity.UnavailableError{}
	}
	intent, err := auditExportRequestIntent(req)
	if err != nil {
		return [32]byte{}, err
	}
	fields, ok := intent.Fields()
	if !ok {
		return [32]byte{}, identity.UnavailableError{}
	}
	mac := hmac.New(sha256.New, key[:])
	_, _ = io.WriteString(mac, "identity.audit.export/request/v1\x00")
	var integer [8]byte
	writeUint64 := func(v uint64) {
		binary.BigEndian.PutUint64(integer[:], v)
		_, _ = mac.Write(integer[:])
	}
	writeText := func(v string) {
		writeUint64(uint64(len(v)))
		_, _ = io.WriteString(mac, v)
	}
	for _, field := range fields {
		writeText(field.Name)
		switch field.Value.Kind {
		case identity.FeatureText:
			_, _ = io.WriteString(mac, "s")
			writeText(field.Value.Text)
		case identity.FeatureBytes:
			_, _ = io.WriteString(mac, "b")
			writeUint64(uint64(len(field.Value.Bytes)))
			_, _ = mac.Write(field.Value.Bytes)
		case identity.FeatureUint64:
			_, _ = io.WriteString(mac, "u")
			writeUint64(field.Value.Uint64)
		default:
			return [32]byte{}, identity.UnavailableError{}
		}
	}
	var digest [32]byte
	copy(digest[:], mac.Sum(nil))
	return digest, nil
}

// auditExportEvidenceDigest mirrors Audit/PostgreSQL's protected export
// linkage. Only the two keyed digests enter the audit commitment; the actual
// content digest stays with the sealed artifact.
func auditExportEvidenceDigest(query, request [32]byte) string {
	digest := sha256.New()
	_, _ = io.WriteString(digest, "identity.audit.export/evidence/v1\x00")
	_, _ = digest.Write(query[:])
	_, _ = digest.Write(request[:])
	return hex.EncodeToString(digest.Sum(nil))
}

func validAuditExportReason(value string) bool {
	if len(value) == 0 || len(value) > auditExportMaxReason {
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

func validAuditExportCursorInput(value string) bool {
	if len(value) > auditExportMaxCursor {
		return false
	}
	for i := range len(value) {
		if c := value[i]; c < '!' || c > '~' {
			return false
		}
	}
	return true
}
