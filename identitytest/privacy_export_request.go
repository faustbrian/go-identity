package identitytest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

// PrivacyExportRequest borrows an already-adopted ordinary browser session,
// original stored synchronizer and caller-owned exact retry key. Client and
// Origin use PrivacyExportCancelRequest's verified loopback HTTP/1 TLS profile.
// Client.Jar is neither read nor updated. The closed subject scope and portable
// V1 format are fixed by the native request operation, never caller authority.
// Do not mutate inputs or client configuration during the call/response read.
type PrivacyExportRequest struct {
	Client     *http.Client
	Origin     string
	Session    SessionFixture
	CSRF       string
	RequestKey string
}

// Format withholds original browser, synchronizer and retry-key custody.
func (PrivacyExportRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PrivacyExportRequest([REDACTED])")
}

// MarshalJSON denies incidental export of borrowed credentials and intent.
func (PrivacyExportRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "privacy_export_request_serialization"}
}

// MarshalText denies incidental textual export of borrowed custody.
func (PrivacyExportRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "privacy_export_request_serialization"}
}

// IdentitytestPrivacyExportRequest sends exactly one original keyed POST to
// /v1/privacy-export/request with the original cookie, Origin and X-CSRF-Token.
// Its only JSON fields are scope="subject", format="identity-portable-json-v1"
// and the unchanged password borrowed only for this invocation. Password is not
// retained in request configuration, destroyed, logged, fingerprinted or exposed
// as a generic proof. The caller retains its Secret and must destroy it. Owned
// encoded request bytes are cleared after sending; Go JSON/string conversion
// does not guarantee runtime-wide memory erasure.
//
// This test-only helper neither issues a session/proof, calls a reauthentication
// fallback, adopts cookies, follows redirects nor automatically retries. Only an
// explicit caller repeat submits the caller's same original key and input. The
// native server alone owns source freshness, policy, proof, admission, snapshot
// and recovery. No local parsing or HTTP completion establishes a queued export.
//
// The original response is returned unread, including denials, redirects and
// ambiguous results. Nil error means only HTTP completion, not a native commit.
// Interpret the native result and promptly close its body. Never log/serialize
// it: Request retains original cookie, synchronizer and key, and its body may be
// private. An error does not prove rollback or authorize a replacement key.
// Earlier context/client deadlines win over the shared eight-second request and
// response-read bound. Test cleanup closes the response body, cancels remaining
// IO and closes only cloned idle connections, not caller/server state. Errors
// expose only fixed text or original context errors, never transport details.
func IdentitytestPrivacyExportRequest(owner testing.TB, ctx context.Context, req PrivacyExportRequest, password primitive.Secret) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "privacy_export_request"}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil || password.Len() < 1 || password.Len() > maximumPasswordLoginBytes {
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
	var wire []byte
	err = password.Use(func(raw []byte) error {
		if !utf8.Valid(raw) {
			return invalid
		}
		var encodeErr error
		wire, encodeErr = json.Marshal(struct {
			Scope    string `json:"scope"`
			Format   string `json:"format"`
			Password string `json:"password"`
		}{"subject", "identity-portable-json-v1", string(raw)})
		if encodeErr != nil || len(wire) > maximumPasswordLoginBytes {
			return invalid
		}
		return nil
	})
	if err != nil {
		clear(wire)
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

	body := &privacyExportDownloadRequestBody{wire: wire}
	defer body.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, req.Origin+"/v1/privacy-export/request", body)
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Header.Set("Origin", req.Origin)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", req.CSRF)
	request.Header.Set("Idempotency-Key", req.RequestKey)
	request.AddCookie(&cookie)
	request.ContentLength = int64(len(wire))
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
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
