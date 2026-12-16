package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OAuthClientSecretRotationRequest borrows an original ordinary browser and
// its stored CSRF synchronizer and original Idempotency-Key. Client and Origin
// use PasswordLoginRequest's verified loopback TLS and isolated *cookiejar.Jar
// profile, restricted to HTTP/1. ReferenceOrigin is the exact configured
// loopback HTTPS issuer; it changes Host and Origin, not TLS destination or
// physical browser-cookie custody. Inputs, client configuration and the jar
// must not be changed concurrently with this call or its response read.
//
// ClientID is the canonical managed client identity returned by registration.
// Version is the original positive version, below MaxUint64. The explicit
// OverlapMicroseconds preserves the native inclusive [0,24h] microsecond wire;
// zero deliberately selects no overlap. These are selection inputs, not fresh
// management authority. Native session, tenant and policy admission still apply.
type OAuthClientSecretRotationRequest struct {
	Client              *http.Client
	Origin              string
	ReferenceOrigin     string
	CSRF                string
	IdempotencyKey      string
	ClientID            string
	Version             uint64
	OverlapMicroseconds uint64
}

// Format withholds browser custody, original key and rotation selection.
func (OAuthClientSecretRotationRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OAuthClientSecretRotationRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (OAuthClientSecretRotationRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_client_secret_rotation_serialization"}
}

// MarshalText denies implicit textual export of borrowed custody.
func (OAuthClientSecretRotationRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_client_secret_rotation_serialization"}
}

// IdentitytestOAuthClientSecretRotation sends exactly one POST to
// /v1/oauth-server/client-rotate-secret with the exact clientID, version and
// overlapMicroseconds fields. It is unavailable outside tests. It uses only
// the original ordinary browser cookies, stored CSRF and original request key;
// it creates no credential, grants no authority, follows no redirect and never
// automatically retries or replays a body. Retain the original inputs after
// uncertainty; any same-input recovery is an explicit caller decision and
// remains subject to native no-repeat-disclosure admission.
//
// The original response is returned unread and untranslated, including denial,
// conflict, redirects and uncertain native outcomes. A fresh committed response
// may contain its only successor-secret reveal. Only the caller may deliberately
// read and adopt it. Nil error means HTTP completed, not rotation succeeded.
// Never log or serialize the response: its body and Request can retain secrets,
// cookies and intent. Promptly close its body. Only native response cookies are
// processed by the same borrowed physical jar; no replacement CSRF is adopted.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, cancels remaining
// IO and closes only cloned idle connections. It neither clears the caller's
// jar nor revokes native state. Errors omit transport details, URLs, credential
// material, client selection and response bodies.
func IdentitytestOAuthClientSecretRotation(owner testing.TB, ctx context.Context, req OAuthClientSecretRotationRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "oauth_client_secret_rotation"}
	origin, transport, err := validateLoginClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	issuer, _, err := validateVerifiedLoopbackClient(req.Client, req.ReferenceOrigin)
	if err != nil {
		return nil, invalid
	}
	// Go 1.27 Transport.Clone may initialize opted-in HTTP/2 state on the
	// borrowed transport. Keep the existing browser mutation profile HTTP/1-only.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	if len(req.IdempotencyKey) == 0 || len(req.IdempotencyKey) > 256 {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.IdempotencyKey)); err != nil {
		return nil, invalid
	}
	body, err := oauthClientSecretRotationBody(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	// Like PasskeyLogin, explicitly retain the physical jar: Go 1.27 otherwise
	// keys Client.Jar on Request.Host, which here is the configured issuer.
	client.Jar = nil
	owned := client.Transport.(*http.Transport)
	owned.Protocols = new(http.Protocols)
	owned.Protocols.SetHTTP1(true)
	owned.ForceAttemptHTTP2 = false
	owned.TLSNextProto = nil
	owned.TLSClientConfig.NextProtos = []string{"http/1.1"}
	response, err := sendOAuthClientSecretRotation(owner, ctx, client, origin, issuer, req, body)
	if err != nil {
		cancel()
		owned.CloseIdleConnections()
		return nil, err
	}
	return response, nil
}

func oauthClientSecretRotationBody(req OAuthClientSecretRotationRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "oauth_client_secret_rotation"}
	// Match http/oauthserver/client_rotate_secret.go, not an alternate client
	// registry: managed prefix plus canonical subject, positive successor room,
	// and explicit inclusive [0,24h] overlap at native microsecond precision.
	const managedPrefix = "managed."
	if !strings.HasPrefix(req.ClientID, managedPrefix) {
		return nil, invalid
	}
	if _, err := identity.ParseSubjectID(strings.TrimPrefix(req.ClientID, managedPrefix)); err != nil {
		return nil, invalid
	}
	if req.Version == 0 || req.Version == math.MaxUint64 || req.OverlapMicroseconds > 86400000000 {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		ClientID            string `json:"clientID"`
		Version             uint64 `json:"version"`
		OverlapMicroseconds uint64 `json:"overlapMicroseconds"`
	}{req.ClientID, req.Version, req.OverlapMicroseconds})
	if err != nil {
		return nil, invalid
	}
	return body, nil
}

func sendOAuthClientSecretRotation(owner testing.TB, ctx context.Context, client *http.Client, origin, issuer *url.URL, input OAuthClientSecretRotationRequest, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/oauth-server/client-rotate-secret", bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "oauth_client_secret_rotation"}
	}
	request.Host = issuer.Host
	request.Header.Set("Origin", issuer.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", input.CSRF)
	request.Header.Set("Idempotency-Key", input.IdempotencyKey)
	for _, cookie := range input.Client.Jar.Cookies(request.URL) {
		request.AddCookie(cookie)
	}
	// A native idempotency key is not permission for automatic transport replay.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	if err := ctx.Err(); err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	input.Client.Jar.SetCookies(request.URL, response.Cookies())
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
