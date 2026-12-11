package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// SessionCookieLabelRequest selects one original ordinary-cookie session's
// device-label update. Client and Origin use PasswordLoginRequest's canonical,
// verified loopback TLS profile. Client.Jar is the original isolated browser
// jar, including a CookieJar from IdentitytestCookies; it must be nonnil. The
// helper never replaces the jar, issues a cookie or manufactures authority.
// Do not mutate inputs/client configuration or share the jar with another
// concurrent session dialog while the request or response is in use.
//
// SessionID and ExpectedVersion are the exact original native session identity
// and positive, incrementable version. DeviceLabel is untrusted display text:
// at most 128 UTF-8 bytes without controls, preserved without normalization.
// An empty string explicitly clears the label. CSRF is the caller's current
// native synchronizer, and RequestKey is the original 16..128-byte HTTP token
// idempotency key. For an intentional retry, supply the current proof while
// preserving the original session ID, version, label and key. Never rebuild
// that intent from a newer read. Server authentication, policy and original-key
// replay coordination remain authoritative; this helper does not interpret them.
type SessionCookieLabelRequest struct {
	Client          *http.Client
	Origin          string
	CSRF            string
	RequestKey      string
	SessionID       string
	ExpectedVersion uint64
	DeviceLabel     string
}

// Format withholds synchronizer, key, label and original client/jar custody.
func (SessionCookieLabelRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SessionCookieLabelRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (SessionCookieLabelRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_cookie_label_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (SessionCookieLabelRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "session_cookie_label_serialization"}
}

// IdentitytestSessionCookieLabel sends one POST /v1/session/update carrying
// exactly sessionID, expectedVersion and deviceLabel, with the original jar,
// exact Origin and caller-supplied CSRF/key headers. It is unavailable outside
// tests. It never follows redirects, automatically retries or makes the sent
// body replayable, despite the Idempotency-Key header. It does not read current
// session state or select account sets, companion cookies or bearer authority.
//
// The original response is returned unread and untouched, including denials,
// conflicts, uncertain commits, replay acknowledgements and fresh proof headers.
// Nil error means HTTP completed, not that an update committed. The caller must
// interpret the native result, preserve uncertainty and promptly close the body.
// Never log or serialize the response: its Request retains credentials and key.
// Native response cookies pass through the original jar's own policy; the
// helper does not synthesize cookie changes or adopt replacement proof itself.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, cancels remaining
// IO and closes only the cloned transport's idle connections, not the original
// client/jar or server session. Errors contain only fixed text or original
// context errors, never transport details, URLs, credentials or response bodies.
func IdentitytestSessionCookieLabel(owner testing.TB, ctx context.Context, req SessionCookieLabelRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "session_cookie_label"}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	if req.Client.Jar == nil || (reflect.ValueOf(req.Client.Jar).Kind() == reflect.Pointer && reflect.ValueOf(req.Client.Jar).IsNil()) {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	// The native HTTP cookie-label profile narrows the root key constructor's
	// 1..256-byte shape to 16..128 bytes (http/session/cookie_label_update.go).
	if len(req.RequestKey) < 16 || len(req.RequestKey) > 128 {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	body, err := sessionCookieLabelBody(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	response, err := sendSessionCookieLabel(owner, ctx, client, origin, req, body)
	if err != nil {
		cancel()
		return nil, err
	}
	return response, nil
}

func sessionCookieLabelBody(req SessionCookieLabelRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "session_cookie_label"}
	// These are the same bounded session/device shapes already consumed by
	// the public inventory helper and native cookie-label update decoder.
	if !validSessionDeviceID(req.SessionID) || req.ExpectedVersion == 0 || req.ExpectedVersion == ^uint64(0) || !validSessionDeviceLabel(req.DeviceLabel) {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		SessionID       string `json:"sessionID"`
		ExpectedVersion uint64 `json:"expectedVersion"`
		DeviceLabel     string `json:"deviceLabel"`
	}{req.SessionID, req.ExpectedVersion, req.DeviceLabel})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	return body, nil
}

// Consumes the already verified, cloned and bounded client without exposing a
// second configurable transport or wire protocol on the public request.
func sendSessionCookieLabel(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, input SessionCookieLabelRequest, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/session/update", bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "session_cookie_label"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", input.CSRF)
	request.Header.Set("Idempotency-Key", input.RequestKey)
	// Keep native original-key coordination without permitting net/http to
	// replay a sent POST after uncertain IO. Only the caller chooses a retry.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
