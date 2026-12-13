package identitytest

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// Match http/passkey's native options/assertion and serialization envelopes.
const (
	maximumPasskeyLoginOptionsBytes = 262144
	maximumPasskeyLoginWireBytes    = 300000
)

// PasskeyLoginRequest selects only identified, single-factor native passkey
// signin. Client and Origin use PasswordLoginRequest's verified loopback TLS
// profile and original isolated *cookiejar.Jar. ReferenceOrigin is the exact
// configured HTTPS DNS RP origin, used only for HTTP Host and Origin; its
// hostname must equal the native options' rpId. TLS and cookie custody remain
// attached to the physical Origin. Identifier preserves the selected fixture's
// exact identifier (1..320 UTF-8 bytes, without whitespace or controls).
//
// OptionsKey is the caller's original native options key, and CommandID is its
// explicit canonical completion command. Neither is generated or replaced.
// Assert synchronously borrows the bounded original options and returns the
// caller-owned fixture's genuine assertion for that challenge/RP. It must honor
// its context and return; the helper cannot interrupt a callback that ignores
// cancellation. The returned assertion is borrowed, not cleared or retained in
// helper state. Do not mutate inputs, client configuration or the jar during
// this dialog or the final response read. No authenticator is implemented here.
type PasskeyLoginRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	Identifier      string
	OptionsKey      string
	CommandID       string
	Assert          func(context.Context, PasskeyLoginOptions) (json.RawMessage, error)
}

// Format withholds identifier, command, options key and browser custody.
func (PasskeyLoginRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PasskeyLoginRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed fixture and browser custody.
func (PasskeyLoginRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "passkey_login_serialization"}
}

// MarshalText denies implicit textual export of borrowed fixture custody.
func (PasskeyLoginRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "passkey_login_serialization"}
}

// PasskeyLoginOptions is borrowed only for the synchronous Assert callback.
// Options contains the exact original native publicKey options JSON, at most
// 262144 bytes. Challenge and RelyingPartyID are its unchanged selected fields;
// ReferenceOrigin is the original configured logical origin. These are inputs,
// not authentication authority. Do not log, serialize, mutate or retain them.
// Helper-owned option bytes are cleared when the callback returns.
type PasskeyLoginOptions struct {
	ReferenceOrigin string
	RelyingPartyID  string
	Challenge       string
	Options         json.RawMessage
}

// Format withholds the original ceremony inputs.
func (PasskeyLoginOptions) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PasskeyLoginOptions([REDACTED])")
}

// MarshalJSON denies implicit export of the original ceremony inputs.
func (PasskeyLoginOptions) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "passkey_login_serialization"}
}

// MarshalText denies implicit textual export of ceremony inputs.
func (PasskeyLoginOptions) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "passkey_login_serialization"}
}

type passkeyLoginBody struct {
	Mode       string          `json:"mode"`
	FlowID     string          `json:"flowID"`
	Identifier string          `json:"identifier"`
	CommandID  string          `json:"commandID,omitempty"`
	CeremonyID string          `json:"ceremonyID,omitempty"`
	Response   json.RawMessage `json:"response,omitempty"`
}

// IdentitytestPasskeyLogin performs one method=passkey/remember=false native
// preauth, one keyed identified signin-options request, one caller assertion
// callback and one signin-verify request. It is unavailable outside tests.
// Original flow, browser cookies, identifier, options ceremony and configured
// RP remain bound throughout. It never follows redirects, retries, creates
// credentials, chooses discovery, continues MFA or falls back to another method.
// The server alone owns authentication and consumption, including replay denial.
//
// Earlier refusal, malformed/oversized options, RP mismatch or callback failure
// stops before the next stage. The final original response is returned unread,
// including native denial, challenge, redirect and uncertain outcomes. Nil error
// means only HTTP completion, not authentication. Assert the native result
// before adopting its ordinary cookie with NewSessionFixture. Never log the
// response: its Request retains assertion and browser custody.
//
// The complete dialog and response reads share an eight-second maximum; earlier
// caller/client deadlines win. The caller must promptly close the body. Test
// cleanup closes it, clears helper-owned wire copies, cancels remaining IO and
// closes only cloned idle connections. It neither clears the caller's jar or
// assertion nor signs out. Errors contain fixed stage text or context errors,
// never callback/transport details, identifiers, assertions or response data.
func IdentitytestPasskeyLogin(owner testing.TB, ctx context.Context, req PasskeyLoginRequest) (*http.Response, error) {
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
	route, transport, err := validatePasskeyLogin(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	// Go 1.27 keys Client.Jar on Request.Host, which here is the logical RP.
	// Keep the same original jar explicitly on the physical TLS URL instead.
	client.Jar = nil
	flow, err := passkeyLoginPreauth(ctx, client, req.Client.Jar, route)
	if err != nil {
		cancel()
		return nil, err
	}
	ceremony, options, err := passkeyLoginAssertionOptions(ctx, client, route, req, flow)
	if err != nil {
		cancel()
		return nil, err
	}
	assertion, err := func() (json.RawMessage, error) {
		defer clear(options.Options)
		return req.Assert(ctx, options)
	}()
	if ctx.Err() != nil {
		cancel()
		return nil, ctx.Err()
	}
	if err != nil {
		cancel()
		return nil, errors.New("identitytest: passkey login assertion unavailable")
	}
	body, err := passkeyLoginCompletionBody(req, flow, ceremony, assertion)
	if err != nil {
		cancel()
		return nil, err
	}
	response, err := passkeyLoginPOST(ctx, client, req.Client.Jar, route, "/v1/passkey/signin-verify", body, "")
	if err != nil {
		clear(body)
		cancel()
		return nil, err
	}
	req.Client.Jar.SetCookies(&route.endpoint, response.Cookies())
	owner.Cleanup(func() {
		_ = response.Body.Close()
		clear(body)
	})
	return response, nil
}

func validatePasskeyLogin(req PasskeyLoginRequest) (passkeyReferenceRoute, *http.Transport, error) {
	invalid := identity.InvalidInputError{Field: "passkey_login"}
	if req.Assert == nil || len(req.Identifier) < 1 || len(req.Identifier) > 320 || !utf8.ValidString(req.Identifier) {
		return passkeyReferenceRoute{}, nil, invalid
	}
	// Match http/passkey.identifierText without normalizing the selected user.
	for _, r := range req.Identifier {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return passkeyReferenceRoute{}, nil, invalid
		}
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.OptionsKey)); err != nil {
		return passkeyReferenceRoute{}, nil, invalid
	}
	if _, err := identity.ParseCommandID(req.CommandID); err != nil {
		return passkeyReferenceRoute{}, nil, invalid
	}
	if _, _, err := validateLoginClient(req.Client, req.Origin); err != nil {
		return passkeyReferenceRoute{}, nil, invalid
	}
	return newPasskeyReferenceRoute(req.Client, req.Origin, req.ReferenceOrigin)
}

func passkeyLoginPreauth(ctx context.Context, client *http.Client, jar http.CookieJar, route passkeyReferenceRoute) (string, error) {
	response, err := passkeyLoginPOST(ctx, client, jar, route, "/v1/session/preauth-issue", []byte(`{"method":"passkey","remember":false}`), "")
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", errors.New("identitytest: passkey login preauth denied")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maximumPasswordLoginBytes+1))
	defer clear(body)
	if err != nil {
		return "", passwordLoginError(ctx)
	}
	var result struct {
		Issued        bool   `json:"issued"`
		FlowID        string `json:"flowID"`
		CommitOutcome string `json:"commitOutcome"`
		Error         string `json:"error"`
	}
	invalid := errors.New("identitytest: passkey login preauth invalid")
	if len(body) > maximumPasswordLoginBytes || !utf8.Valid(body) || json.Unmarshal(body, &result) != nil || !result.Issued || result.CommitOutcome != "committed" || result.Error != "" {
		return "", invalid
	}
	if _, err := identity.ParsePreAuthTransactionID(result.FlowID); err != nil {
		return "", invalid
	}
	jar.SetCookies(&route.endpoint, response.Cookies())
	return result.FlowID, nil
}

func passkeyLoginAssertionOptions(ctx context.Context, client *http.Client, route passkeyReferenceRoute, req PasskeyLoginRequest, flow string) (string, PasskeyLoginOptions, error) {
	body, err := json.Marshal(passkeyLoginBody{Mode: "identified", FlowID: flow, Identifier: req.Identifier})
	if err != nil {
		return "", PasskeyLoginOptions{}, identity.InvalidInputError{Field: "passkey_login"}
	}
	defer clear(body)
	response, err := passkeyLoginPOST(ctx, client, req.Client.Jar, route, "/v1/passkey/signin-options", body, req.OptionsKey)
	if err != nil {
		return "", PasskeyLoginOptions{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", PasskeyLoginOptions{}, errors.New("identitytest: passkey login options denied")
	}
	wire, err := io.ReadAll(io.LimitReader(response.Body, maximumPasskeyLoginWireBytes+1))
	defer clear(wire)
	if err != nil {
		return "", PasskeyLoginOptions{}, passwordLoginError(ctx)
	}
	var result struct {
		CommandID     string          `json:"commandID"`
		CommitOutcome string          `json:"commitOutcome"`
		Replayed      *bool           `json:"replayed"`
		Options       json.RawMessage `json:"options"`
		Error         string          `json:"error"`
	}
	invalid := errors.New("identitytest: passkey login options invalid")
	if len(wire) > maximumPasskeyLoginWireBytes || !utf8.Valid(wire) || json.Unmarshal(wire, &result) != nil || result.CommitOutcome != "committed" || result.Replayed == nil || *result.Replayed || result.Error != "" || len(response.Header.Values("Set-Cookie")) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		clear(result.Options)
		return "", PasskeyLoginOptions{}, invalid
	}
	if _, err := identity.ParseCommandID(result.CommandID); err != nil {
		clear(result.Options)
		return "", PasskeyLoginOptions{}, invalid
	}
	var options struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			RPID      string `json:"rpId"`
		} `json:"publicKey"`
	}
	// The admitted logical authority is an exact DNS hostname with optional port.
	expectedRPID, _, _ := strings.Cut(route.authority, ":")
	if len(result.Options) > maximumPasskeyLoginOptionsBytes || json.Unmarshal(result.Options, &options) != nil || options.PublicKey.Challenge == "" || options.PublicKey.RPID != expectedRPID {
		clear(result.Options)
		return "", PasskeyLoginOptions{}, invalid
	}
	challenge, err := base64.RawURLEncoding.Strict().DecodeString(options.PublicKey.Challenge)
	canonicalChallenge := err == nil && len(challenge) > 0 && base64.RawURLEncoding.EncodeToString(challenge) == options.PublicKey.Challenge
	clear(challenge)
	if !canonicalChallenge {
		clear(result.Options)
		return "", PasskeyLoginOptions{}, invalid
	}
	return result.CommandID, PasskeyLoginOptions{ReferenceOrigin: route.origin, RelyingPartyID: options.PublicKey.RPID, Challenge: options.PublicKey.Challenge, Options: result.Options}, nil
}

func passkeyLoginCompletionBody(req PasskeyLoginRequest, flow, ceremony string, assertion json.RawMessage) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "passkey_login_assertion"}
	trimmed := bytes.TrimSpace(assertion)
	if len(assertion) > maximumPasskeyLoginOptionsBytes || len(trimmed) < 2 || trimmed[0] != '{' || !utf8.Valid(trimmed) || !json.Valid(trimmed) {
		return nil, invalid
	}
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	err := encoder.Encode(passkeyLoginBody{Mode: "identified", FlowID: flow, Identifier: req.Identifier, CommandID: req.CommandID, CeremonyID: ceremony, Response: assertion})
	wire := bytes.TrimSuffix(body.Bytes(), []byte{'\n'})
	if err != nil || len(wire) > maximumPasskeyLoginWireBytes {
		clear(wire)
		return nil, invalid
	}
	return wire, nil
}

func passkeyLoginPOST(ctx context.Context, client *http.Client, jar http.CookieJar, route passkeyReferenceRoute, path string, body []byte, key string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, route.endpoint.String()+path, bytes.NewReader(body))
	if err != nil || route.apply(request) != nil {
		return nil, identity.InvalidInputError{Field: "passkey_login"}
	}
	request.Header.Set("Content-Type", "application/json")
	if key != "" {
		request.Header.Set("Idempotency-Key", key)
	}
	for _, cookie := range jar.Cookies(request.URL) {
		request.AddCookie(cookie)
	}
	// Native command identity does not authorize net/http to replay a sent body.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	return response, nil
}
