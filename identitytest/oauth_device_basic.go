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

// OAuthDeviceBasicAuthorizationRequest borrows an already registered disposable
// confidential client's exact ID and original secret; it does not register or
// invent credentials. ClientID is 1..128 visible ASCII bytes. ClientSecret is
// the native canonical 43-character base64url encoding of 32 bytes. Scope and
// Resource are exact optional selections, each at most 4096 bytes; empty values
// are omitted. Current registration, permission and selection remain native
// Reference authority, not assertions made by this helper.
//
// Client and Origin use OAuthDeviceAuthorizationRequest's verified loopback
// TLS, HTTP/1-only profile, with no cookie jar required. ReferenceOrigin is the
// configured loopback HTTPS issuer; it changes Host/Origin, never the physical
// TLS destination. Do not mutate borrowed client configuration during a call.
type OAuthDeviceBasicAuthorizationRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	ClientID        string
	ClientSecret    string
	Scope           string
	Resource        string
}

// OAuthDeviceBasicPollRequest borrows the same registered confidential client
// custody and original canonical 43-character DeviceCode returned by issuance.
// It shares OAuthDeviceBasicAuthorizationRequest's TLS and ownership contract.
// It cannot select another code, browser authority, scope or resource implicitly.
type OAuthDeviceBasicPollRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	ClientID        string
	ClientSecret    string
	DeviceCode      string
}

// Format withholds borrowed client custody and authorization intent.
func (OAuthDeviceBasicAuthorizationRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OAuthDeviceBasicAuthorizationRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed custody.
func (OAuthDeviceBasicAuthorizationRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_device_basic_serialization"}
}

// MarshalText denies implicit export of borrowed custody.
func (OAuthDeviceBasicAuthorizationRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_device_basic_serialization"}
}

// Format withholds the client secret and bearer-equivalent original code.
func (OAuthDeviceBasicPollRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OAuthDeviceBasicPollRequest([REDACTED])")
}

// MarshalJSON denies implicit export of polling custody.
func (OAuthDeviceBasicPollRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_device_basic_serialization"}
}

// MarshalText denies implicit export of polling custody.
func (OAuthDeviceBasicPollRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_device_basic_serialization"}
}

// IdentitytestOAuthDeviceBasicAuthorization sends one native confidential Basic
// POST /oauth2/device_authorization, only in tests. It uses RFC 6749 section
// 2.3.1 component form-encoding before Basic encoding and never adds client_id
// or client_secret to the form. It does not sign in, access a cookie jar, follow
// a redirect/verification URI, add idempotency authority or retry uncertainty.
//
// The native response is returned unread, including denials. Nil error means
// HTTP completed, not issuance committed. The caller owns prompt body closure;
// test cleanup also closes it, cancels remaining IO and closes only cloned idle
// connections. Earlier context/client deadlines win over the eight-second bound,
// including response reads. Diagnostics are fixed or original context errors.
// No helper state retains credentials. Request/response custody may contain
// original secrets, codes or tokens; the caller must never log or serialize it.
func IdentitytestOAuthDeviceBasicAuthorization(owner testing.TB, ctx context.Context, req OAuthDeviceBasicAuthorizationRequest) (*http.Response, error) {
	form := url.Values{}
	if req.Scope != "" {
		form.Set("scope", req.Scope)
	}
	if req.Resource != "" {
		form.Set("resource", req.Resource)
	}
	return oauthDeviceBasicPost(owner, ctx, req, "/oauth2/device_authorization", form)
}

// IdentitytestOAuthDeviceBasicPoll sends one native Basic POST /oauth2/token
// for the original device grant. It has the same response, deadline, diagnostic
// and cleanup ownership as IdentitytestOAuthDeviceBasicAuthorization. The caller
// owns every attempt and its timing; this helper does not sleep, interpret native
// pending/slow_down/denial/expiry as success, retry, or replace a consumed code.
func IdentitytestOAuthDeviceBasicPoll(owner testing.TB, ctx context.Context, req OAuthDeviceBasicPollRequest) (*http.Response, error) {
	form := url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {req.DeviceCode},
	}
	custody := OAuthDeviceBasicAuthorizationRequest{
		Client: req.Client, Origin: req.Origin, ReferenceOrigin: req.ReferenceOrigin,
		ClientID: req.ClientID, ClientSecret: req.ClientSecret,
	}
	return oauthDeviceBasicPost(owner, ctx, custody, "/oauth2/token", form)
}

func oauthDeviceBasicPost(owner testing.TB, ctx context.Context, req OAuthDeviceBasicAuthorizationRequest, path string, form url.Values) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "oauth_device_basic"}
	if len(req.ClientID) == 0 || len(req.ClientID) > 128 || len(req.Scope) > 4096 || len(req.Resource) > 4096 {
		return nil, invalid
	}
	for i := range len(req.ClientID) {
		if req.ClientID[i] < 0x21 || req.ClientID[i] > 0x7e {
			return nil, invalid
		}
	}
	// Native oauth-server/client_auth.go requires canonical32-byte secret
	// custody; device/protocol.go requires the same shape for original codes.
	if !oauthDeviceBasicCanonicalCode(req.ClientSecret) || path == "/oauth2/token" && !oauthDeviceBasicCanonicalCode(form.Get("device_code")) {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	issuer, _, err := validateVerifiedLoopbackClient(req.Client, req.ReferenceOrigin)
	if err != nil {
		return nil, invalid
	}
	// Transport.Clone initializes an opted-in HTTP/2 source in Go 1.27;
	// reject before cloning so the borrowed configuration remains unchanged.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	body := form.Encode()
	// Native device/protocol.go bounds encoded forms at 16 KiB, separately
	// from decoded-field limits; escaping can expand valid field sizes.
	if len(body) > 16384 {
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
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+path, strings.NewReader(body))
	if err != nil {
		cancel()
		return nil, invalid
	}
	request.Host = issuer.Host
	request.Header.Set("Origin", req.ReferenceOrigin)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.SetBasicAuth(url.QueryEscape(req.ClientID), url.QueryEscape(req.ClientSecret))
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

func oauthDeviceBasicCanonicalCode(value string) bool {
	if len(value) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	valid := err == nil && len(decoded) == 32 && base64.RawURLEncoding.EncodeToString(decoded) == value
	clear(decoded)
	return valid
}
