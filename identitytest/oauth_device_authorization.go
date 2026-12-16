package identitytest

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// OAuthDeviceAuthorizationRequest selects one configured public-none device
// client, never a confidential client or a human subject. Client and Origin use
// PasswordLoginRequest's verified loopback TLS profile, without requiring a
// cookie jar. ReferenceOrigin is the exact configured loopback HTTPS issuer;
// only Host and Origin change, never the physical TLS destination.
//
// ClientID is the exact registered 1..128-byte visible ASCII identity. Scope
// and Resource are the exact optional native selections, each at most 4096
// bytes; empty values are omitted so the server owns their defaults. The
// helper does not normalize or widen either value. Native Reference remains
// the authority for current client registration, permissions and selection.
// The transport must select HTTP/1 only without ForceAttemptHTTP2, and callers
// must not mutate borrowed client configuration concurrently with a call.
type OAuthDeviceAuthorizationRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	ClientID        string
	Scope           string
	Resource        string
}

// OAuthDevicePollRequest borrows the exact registered public-none ClientID and
// original canonical 43-character base64url DeviceCode returned by issuance.
// It shares OAuthDeviceAuthorizationRequest's verified loopback TLS and HTTP/1
// requirements. It supplies no scope/resource override, secret, browser
// authority, delay, retry policy or replacement code.
type OAuthDevicePollRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	ClientID        string
	DeviceCode      string
}

// Format withholds client custody and the selected authorization intent.
func (OAuthDeviceAuthorizationRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OAuthDeviceAuthorizationRequest([REDACTED])")
}

// MarshalJSON denies implicit export of authorization custody and intent.
func (OAuthDeviceAuthorizationRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_device_authorization_serialization"}
}

// MarshalText denies implicit textual export of authorization custody.
func (OAuthDeviceAuthorizationRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_device_authorization_serialization"}
}

// Format withholds the original bearer-equivalent device code.
func (OAuthDevicePollRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OAuthDevicePollRequest([REDACTED])")
}

// MarshalJSON denies implicit export of polling custody.
func (OAuthDevicePollRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_device_authorization_serialization"}
}

// MarshalText denies implicit textual export of polling custody.
func (OAuthDevicePollRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_device_authorization_serialization"}
}

// IdentitytestOAuthDeviceAuthorization sends exactly one native public-client
// POST /oauth2/device_authorization. It is unavailable outside tests. It never
// invents a client/secret, signs in, follows a verification URI or redirect,
// accesses a cookie jar, supplies an Idempotency-Key or automatically repeats
// an uncertain issuance. A caller-selected second issuance is a new operation.
//
// The native response is returned unread and untouched, including denials.
// Nil error means HTTP completed, not that issuance committed. Do not log or
// serialize the response: its body may contain the only original device code.
// The caller owns prompt body closure; cleanup closes it, cancels remaining IO
// and closes only cloned idle connections. Earlier context/client deadlines
// win over the eight-second bound, including response reads. Errors contain
// fixed text or the original context error, never transport diagnostics or
// response contents.
func IdentitytestOAuthDeviceAuthorization(owner testing.TB, ctx context.Context, req OAuthDeviceAuthorizationRequest) (*http.Response, error) {
	// These are native device/protocol.go's pre-encoding field bounds, not
	// registration, scope or resource authority. Native parsing and admission
	// still own protocol outcomes; submitted selections remain byte-exact.
	if len(req.Scope) > 4096 || len(req.Resource) > 4096 {
		return nil, identity.InvalidInputError{Field: "oauth_device_authorization"}
	}
	form := url.Values{"client_id": {req.ClientID}}
	if req.Scope != "" {
		form.Set("scope", req.Scope)
	}
	if req.Resource != "" {
		form.Set("resource", req.Resource)
	}
	return oauthDeviceAuthorizationPost(owner, ctx, req.Client, req.Origin, req.ReferenceOrigin, req.ClientID, "/oauth2/device_authorization", form)
}

// IdentitytestOAuthDevicePoll sends exactly one POST /oauth2/token with the
// RFC 8628 device grant and original code. It has the same response, deadline
// and cleanup ownership as IdentitytestOAuthDeviceAuthorization. Request may
// retain the code, and a successful response may disclose the only tokens;
// neither may be logged or serialized.
//
// The caller owns every attempt and its timing. The helper does not sleep,
// interpret authorization_pending/slow_down/denial/expiry as success, retry
// transport failures, or prevent an explicit caller repeat. Observe native
// outcomes and the advertised interval before choosing the next attempt; a
// transport result cannot establish whether a token was consumed.
func IdentitytestOAuthDevicePoll(owner testing.TB, ctx context.Context, req OAuthDevicePollRequest) (*http.Response, error) {
	if len(req.DeviceCode) != 43 {
		return nil, identity.InvalidInputError{Field: "oauth_device_authorization"}
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(req.DeviceCode)
	valid := err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == req.DeviceCode
	clear(decoded)
	if !valid {
		return nil, identity.InvalidInputError{Field: "oauth_device_authorization"}
	}
	form := url.Values{
		"client_id":   {req.ClientID},
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {req.DeviceCode},
	}
	return oauthDeviceAuthorizationPost(owner, ctx, req.Client, req.Origin, req.ReferenceOrigin, req.ClientID, "/oauth2/token", form)
}

func oauthDeviceAuthorizationPost(owner testing.TB, ctx context.Context, source *http.Client, originText, issuerText, clientID, path string, form url.Values) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "oauth_device_authorization"}
	if len(clientID) == 0 || len(clientID) > 128 {
		return nil, invalid
	}
	for i := range len(clientID) {
		if clientID[i] < 0x21 || clientID[i] > 0x7e {
			return nil, invalid
		}
	}
	origin, transport, err := validateVerifiedLoopbackClient(source, originText)
	if err != nil {
		return nil, invalid
	}
	issuer, _, err := validateVerifiedLoopbackClient(source, issuerText)
	if err != nil {
		return nil, invalid
	}
	// Go 1.27 Transport.Clone initializes an opted-in HTTP/2 source transport.
	// Reject before cloning to preserve the borrowed reusable configuration.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	body := form.Encode()
	// Native device/protocol.go and the HTTP decoder both bound encoded forms
	// at 16 KiB, independently of decoded-field limits.
	if len(body) > 16384 {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, source, transport)
	client.Jar = nil
	owned := client.Transport.(*http.Transport)
	owned.Protocols = new(http.Protocols)
	owned.Protocols.SetHTTP1(true)
	owned.ForceAttemptHTTP2 = false
	owned.TLSNextProto = nil
	owned.TLSClientConfig.NextProtos = []string{"http/1.1"}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+path, strings.NewReader(body))
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Host = issuer.Host
	request.Header.Set("Origin", issuerText)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		err = passwordLoginError(ctx)
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
