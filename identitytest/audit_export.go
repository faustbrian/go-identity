package identitytest

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// AuditExportRequest selects one bounded native export from an already retained
// investigation. Client and Origin use PasswordLoginRequest's verified loopback
// TLS profile, with HTTP/1 only. Session is the original adopted ordinary cookie
// for that exact Origin; Client.Jar is neither read nor updated. CSRF is its
// original native synchronizer. InvestigationID and QueryDigest retain the
// original native query, not authority to read or export it.
//
// ExportFormat is exactly jsonl or csv. MaximumRecords is 1..10000; MaximumBytes is
// 1..67108864. Reason is a native machine-readable reason of 1..512 lowercase
// ASCII letters, digits, periods, hyphens or underscores; the server alone owns
// its registration. Cursor is an unchanged optional native continuation of at
// most 1024 visible ASCII bytes. RequestKey is the original 1..256-byte native
// HTTP-token key. Preserve every input, including the original cookie and key,
// after uncertain IO: only an explicit caller repeat requests native recovery.
// Do not mutate inputs or client configuration during a call or response read.
type AuditExportRequest struct {
	Client          *http.Client
	Origin          string
	Session         SessionFixture
	CSRF            string
	RequestKey      string
	InvestigationID identity.InvestigationID
	QueryDigest     [32]byte
	ExportFormat    string
	MaximumRecords  uint32
	MaximumBytes    uint64
	Reason          string
	Cursor          string
}

// Format withholds session custody, key, synchronizer and investigation intent.
func (AuditExportRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.AuditExportRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (AuditExportRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "audit_export_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (AuditExportRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "audit_export_serialization"}
}

// IdentitytestAuditExport sends exactly one POST /v1/audit/export with the
// native investigationId/queryDigest/format/maximumRecords/maximumBytes/reason
// JSON and optional unchanged cursor, original cookie, exact Origin, original
// CSRF and explicit Idempotency-Key. It is unavailable outside tests. It creates
// no investigation, authority, proof or key; it never follows redirects,
// automatically retries, continues pagination or adopts response credentials.
// Native authentication, authorization, redaction, quota and export recovery
// remain server-owned. The request body is non-replayable by net/http.
//
// The original response is returned unread and untouched, including raw export
// bytes, metadata, denials, redirects and uncertain outcomes. Nil error means
// HTTP completed, not that access was granted or export committed. Interpret
// the native result and promptly close its body. Never log or serialize the
// response: it may contain audit data, and Request retains original credentials,
// key and investigation intent. Failure does not establish rollback.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, cancels remaining IO
// and closes only cloned idle connections, not the borrowed client/jar or server
// records. Errors disclose fixed text or original context errors, never private
// inputs, URLs, response data or transport details.
func IdentitytestAuditExport(owner testing.TB, ctx context.Context, req AuditExportRequest) (*http.Response, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return nil, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "audit_export"}
	body, err := auditExportBody(req)
	if err != nil {
		return nil, err
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	// Like AuditList, refuse protocol opt-ins before cloning the caller's
	// transport. Fresh HTTP/1 plus GetBody=nil keeps native retries caller-owned.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	cookie, err := originalRefreshCookie(req.Session, origin)
	if err != nil {
		return nil, err
	}
	if !isOriginalAuditReadCookie(cookie.Name) || cookie.Name == "__Host-identity_device" {
		return nil, invalid
	}
	if _, err := session.ParseToken(cookie.Value); err != nil {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	owned := client.Transport.(*http.Transport)
	owned.Protocols = new(http.Protocols)
	owned.Protocols.SetHTTP1(true)
	owned.ForceAttemptHTTP2 = false
	owned.TLSNextProto = nil
	owned.TLSClientConfig.NextProtos = []string{"http/1.1"}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/audit/export", bytes.NewReader(body))
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Origin", req.Origin)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", req.CSRF)
	request.Header.Set("Idempotency-Key", req.RequestKey)
	request.AddCookie(&cookie)
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		failure := passwordLoginError(ctx)
		cancel()
		return nil, failure
	}
	if err := ctx.Err(); err != nil {
		_ = response.Body.Close()
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}

func auditExportBody(req AuditExportRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "audit_export"}
	if !req.InvestigationID.Valid() || req.QueryDigest == ([32]byte{}) || req.ExportFormat != "jsonl" && req.ExportFormat != "csv" ||
		req.MaximumRecords == 0 || req.MaximumRecords > 10000 || req.MaximumBytes == 0 || req.MaximumBytes > 64<<20 ||
		len(req.Reason) == 0 || len(req.Reason) > 512 || len(req.Cursor) > 1024 {
		return nil, invalid
	}
	// Match http/session/audit_export.go's wire shapes without interpreting
	// registered reasons, authenticated cursors or current access grants.
	for i := range len(req.Reason) {
		c := req.Reason[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return nil, invalid
		}
	}
	for i := range len(req.Cursor) {
		if req.Cursor[i] < '!' || req.Cursor[i] > '~' {
			return nil, invalid
		}
	}
	body, err := json.Marshal(struct {
		InvestigationID identity.InvestigationID `json:"investigationId"`
		QueryDigest     string                   `json:"queryDigest"`
		Format          string                   `json:"format"`
		MaximumRecords  uint32                   `json:"maximumRecords"`
		MaximumBytes    uint64                   `json:"maximumBytes"`
		Reason          string                   `json:"reason"`
		Cursor          string                   `json:"cursor,omitempty"`
	}{req.InvestigationID, hex.EncodeToString(req.QueryDigest[:]), req.ExportFormat, req.MaximumRecords, req.MaximumBytes, req.Reason, req.Cursor})
	if err != nil || len(body) > 4096 {
		return nil, invalid
	}
	return body, nil
}
