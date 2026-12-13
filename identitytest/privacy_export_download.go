package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// PrivacyExportDownloadRequest borrows an already-ready native export's exact
// JobID, publication ExpectedVersion and configured Audience. Client, Origin and
// Session use the verified HTTP/1 loopback TLS and original adopted ordinary
// cookie profile of AuditExportRequest. CSRF is the original stored issuance
// synchronizer. Client.Jar is neither read nor updated. Do not mutate inputs or
// client configuration during the dialog or response read.
type PrivacyExportDownloadRequest struct {
	Client          *http.Client
	Origin          string
	Session         SessionFixture
	CSRF            string
	JobID           identity.PrivacyExportJobID
	ExpectedVersion uint64
	Audience        string
}

// Format withholds session custody, synchronizer and export intent.
func (PrivacyExportDownloadRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PrivacyExportDownloadRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (PrivacyExportDownloadRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "privacy_export_download_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (PrivacyExportDownloadRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "privacy_export_download_serialization"}
}

// IdentitytestPrivacyExportDownload performs one original POST to
// /v1/privacy-export/download-capability-issue with jobID, expectedVersion and
// audience, the original cookie, exact Origin and original X-CSRF-Token. Only
// a successful exact native issuance response permits one original POST to
// /v1/privacy-export/download with jobID and its unchanged opaque capability,
// the same original cookie and Origin, and no synchronizer or retry key.
//
// This test-only helper never creates or starts an export, follows redirects,
// automatically retries, adopts a response cookie or exposes/persists an issued
// capability. A denied, malformed, uncertain or cookie-changing issuance is
// closed and returned as a redacted error, never forwarded to download. The
// server owns capability validity, authorization, expiry and one-use disclosure;
// parsing its response establishes only the wire shape, not those guarantees.
// Failure does not establish rollback; do not repeat an uncertain dialog.
//
// The original download response is returned unread, including native archive
// bytes, metadata, denials, redirects and uncertain outcomes. Nil error means
// only HTTP completion. Assert the native result and promptly close its body.
// Never log or serialize it: its Request retains the original cookie, and its
// body may contain private data. Owned wire buffers are cleared after use;
// Go JSON parsing is not guaranteed erasable storage.
//
// Earlier context/client deadlines win over the shared eight-second dialog and
// response-read bound. Test cleanup closes the returned body, cancels remaining
// IO and closes cloned idle connections, not the borrowed client/jar or server
// records. Both requests are non-replayable HTTP/1. Errors reveal only fixed
// text or original context errors, never URLs, credentials or response data.
func IdentitytestPrivacyExportDownload(owner testing.TB, ctx context.Context, req PrivacyExportDownloadRequest) (*http.Response, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return nil, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	invalid := identity.InvalidInputError{Field: "privacy_export_download"}
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := identity.ParsePrivacyExportJobID(string(req.JobID)); err != nil || req.ExpectedVersion == 0 {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	if _, err := session.NewSessionTransferTarget(req.Origin, req.Audience, session.TransferResponseOnly); err != nil {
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
		Audience        string                      `json:"audience"`
	}{req.JobID, req.ExpectedVersion, req.Audience})
	if err != nil {
		cancel()
		return nil, invalid
	}
	issued, err := privacyExportDownloadPost(ctx, client, req.Origin, "/v1/privacy-export/download-capability-issue", cookie, req.CSRF, wire)
	if err != nil {
		cancel()
		return nil, err
	}
	wire, err = privacyExportDownloadIssuedBody(ctx, issued, req.JobID, req.ExpectedVersion)
	if err != nil {
		cancel()
		return nil, err
	}
	response, err := privacyExportDownloadPost(ctx, client, req.Origin, "/v1/privacy-export/download", cookie, "", wire)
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

func privacyExportDownloadPost(ctx context.Context, client *http.Client, origin, path string, cookie http.Cookie, csrf string, wire []byte) (*http.Response, error) {
	body := &privacyExportDownloadRequestBody{wire: wire}
	defer body.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, body)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "privacy_export_download"}
	}
	request.Header.Set("Origin", origin)
	request.Header.Set("Content-Type", "application/json")
	if csrf != "" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	request.AddCookie(&cookie)
	request.ContentLength = int64(len(wire))
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	return response, nil
}

// net/http may close a request asynchronously after returning early response
// headers. Read and Close share custody so erasure cannot race its writer, and
// a retained response.Request.Body cannot reveal an already-spent capability.
type privacyExportDownloadRequestBody struct {
	mu     sync.Mutex
	wire   []byte
	offset int
	closed bool
}

func (b *privacyExportDownloadRequestBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	if b.offset == len(b.wire) {
		return 0, io.EOF
	}
	n := copy(p, b.wire[b.offset:])
	b.offset += n
	return n, nil
}

func (b *privacyExportDownloadRequestBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.wire)
	b.wire = nil
	b.closed = true
	return nil
}

func (*privacyExportDownloadRequestBody) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.privacyExportDownloadRequestBody([REDACTED])")
}

func privacyExportDownloadIssuedBody(ctx context.Context, response *http.Response, job identity.PrivacyExportJobID, version uint64) ([]byte, error) {
	defer response.Body.Close()
	invalid := identity.UnavailableError{}
	if response.StatusCode != http.StatusOK || len(response.Header.Values("Set-Cookie")) != 0 ||
		len(response.Header.Values("Content-Type")) != 1 || response.Header.Get("Content-Type") != "application/json" ||
		len(response.Header.Values("Cache-Control")) != 1 || response.Header.Get("Cache-Control") != "no-store" {
		return nil, invalid
	}
	// The native HTTP operation declares a 16 KiB envelope and <=8192-byte
	// capability (http/session/privacy_download.go); bound before JSON parsing.
	wire, err := io.ReadAll(io.LimitReader(response.Body, maximumPasswordLoginBytes+1))
	defer clear(wire)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(wire) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(wire))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, invalid
	}
	fields := make(map[string]json.RawMessage, 3)
	for decoder.More() {
		token, err := decoder.Token()
		name, ok := token.(string)
		if err != nil || !ok || (name != "capability" && name != "expiresAt" && name != "version") || fields[name] != nil {
			return nil, invalid
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, invalid
		}
		defer clear(value)
		fields[name] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') || len(fields) != 3 {
		return nil, invalid
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, invalid
	}
	var capability string
	var expires time.Time
	var gotVersion uint64
	if json.Unmarshal(fields["capability"], &capability) != nil || len(capability) == 0 || len(capability) > 8192 ||
		json.Unmarshal(fields["expiresAt"], &expires) != nil || expires.IsZero() ||
		json.Unmarshal(fields["version"], &gotVersion) != nil || gotVersion != version {
		return nil, invalid
	}
	return json.Marshal(struct {
		JobID      identity.PrivacyExportJobID `json:"jobID"`
		Capability string                      `json:"capability"`
	}{job, capability})
}
