package identitytest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// PrivacyExportCancelRequest borrows an existing native export's exact JobID
// and ExpectedVersion from retained status. Client, Origin and Session use
// the verified HTTP/1 loopback TLS and original adopted ordinary cookie profile
// of AuditExportRequest. CSRF is the original stored synchronizer. Client.Jar
// is neither read nor updated. Do not mutate inputs or client configuration
// during the request or response read.
type PrivacyExportCancelRequest struct {
	Client          *http.Client
	Origin          string
	Session         SessionFixture
	CSRF            string
	JobID           identity.PrivacyExportJobID
	ExpectedVersion uint64
}

// Format withholds session custody, synchronizer and export intent.
func (PrivacyExportCancelRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PrivacyExportCancelRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (PrivacyExportCancelRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "privacy_export_cancel_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (PrivacyExportCancelRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "privacy_export_cancel_serialization"}
}

// IdentitytestPrivacyExportCancel performs one original POST to
// /v1/privacy-export/cancel with the exact jobID and expectedVersion, original
// cookie, exact Origin and stored X-CSRF-Token. The native operation forbids
// Idempotency-Key. This test-only helper never creates an export, follows
// redirects, automatically repeats cancellation or adopts response cookies.
// An explicit subsequent call retains the caller's supplied job, version and
// current authority; the server alone owns repeat and erasure semantics.
//
// The original response is returned unread, preserving pending, unknown,
// erased, held, denied and uncertain native results. Nil error means only HTTP
// completion, not cancellation or erasure. Assert the native result and promptly
// close its body. Never log or serialize it: its Request retains the original
// cookie and synchronizer, and the body may contain private data. Failure does
// not establish rollback or justify automatically repeating an uncertain call.
//
// Earlier context/client deadlines win over the eight-second request and
// response-read bound. Test cleanup closes the returned body, cancels remaining
// IO and closes cloned idle connections, not the borrowed client/jar or server
// records. Owned request bytes are cleared after use. Errors reveal only fixed
// text or original context errors, never URLs, credentials or response data.
func IdentitytestPrivacyExportCancel(owner testing.TB, ctx context.Context, req PrivacyExportCancelRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "privacy_export_cancel"}
	intent := identity.PrivacyExportCancelRequest{JobID: req.JobID, ExpectedVersion: req.ExpectedVersion}
	if intent.Validate() != nil {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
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
	owned.DisableCompression = true

	wire, err := json.Marshal(struct {
		JobID           identity.PrivacyExportJobID `json:"jobID"`
		ExpectedVersion uint64                      `json:"expectedVersion"`
	}{req.JobID, req.ExpectedVersion})
	if err != nil {
		cancel()
		return nil, invalid
	}
	response, err := privacyExportDownloadPost(ctx, client, req.Origin, "/v1/privacy-export/cancel", cookie, req.CSRF, wire)
	if err != nil {
		cancel()
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = response.Body.Close()
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
