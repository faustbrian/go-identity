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
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// PasskeyDiscoverableLoginRequest selects only native usernameless passkey
// signin. It has no identifier or user selector: the native owner resolves the
// authentic assertion's credential and user handle together. Client, Origin and
// ReferenceOrigin follow PasskeyLoginRequest's verified loopback TLS and original
// isolated browser-jar contract. TLS and cookies remain on the physical Origin;
// only HTTP Host and Origin select the configured DNS RP.
//
// OptionsKey and CommandID are the caller's original native options key and
// canonical completion command, never generated or replaced by this helper.
// Assert borrows PasskeyLoginOptions synchronously and returns a caller-owned
// genuine assertion for the original challenge/RP. It must honor cancellation;
// the helper cannot interrupt it. Do not mutate inputs, client configuration or
// the jar during the dialog or final response read. No authenticator is owned
// here, and caller assertion bytes are neither retained nor cleared.
type PasskeyDiscoverableLoginRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	OptionsKey      string
	CommandID       string
	Assert          func(context.Context, PasskeyLoginOptions) (json.RawMessage, error)
}

// Format withholds command, options key and browser custody.
func (PasskeyDiscoverableLoginRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PasskeyDiscoverableLoginRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed fixture and browser custody.
func (PasskeyDiscoverableLoginRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "passkey_discoverable_login_serialization"}
}

// MarshalText denies implicit textual export of borrowed fixture custody.
func (PasskeyDiscoverableLoginRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "passkey_discoverable_login_serialization"}
}

type passkeyDiscoverableLoginBody struct {
	Mode       string          `json:"mode"`
	FlowID     string          `json:"flowID"`
	CommandID  string          `json:"commandID,omitempty"`
	CeremonyID string          `json:"ceremonyID,omitempty"`
	Response   json.RawMessage `json:"response,omitempty"`
}

// IdentitytestPasskeyDiscoverableLogin performs one method=passkey/remember=false
// native preauth, one keyed mode=discoverable signin-options request, one caller
// assertion callback and one mode=discoverable signin-verify. No identifier is
// sent at either signin stage. It is unavailable outside tests. It never follows
// redirects, retries, creates credentials, continues MFA or falls back to
// identified signin. The server alone owns authentication, discovery and replay
// denial; conditional UI is neither requested nor implemented by this helper.
//
// Earlier refusal, invalid/oversized options, RP mismatch or callback failure
// stops before the next stage with a fixed redacted error. The final original
// response is returned unread, including native denial, challenge, redirect and
// uncertain outcomes. Nil error means HTTP completion, not authentication.
// Assert the native result before adopting its ordinary cookie using
// NewSessionFixture. Never log the response; its Request retains assertion and
// browser custody.
//
// Dialog and response reads share an eight-second maximum; earlier caller or
// client deadlines win. Close the body promptly. Test cleanup closes it, clears
// helper-owned wire copies, cancels remaining IO and closes only cloned idle
// connections. It neither clears the caller's jar/assertion nor signs out.
// Errors contain fixed stage text or context errors, never callback/transport
// details, assertions, browser credentials or response data.
func IdentitytestPasskeyDiscoverableLogin(owner testing.TB, ctx context.Context, req PasskeyDiscoverableLoginRequest) (*http.Response, error) {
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
	route, transport, err := validatePasskeyDiscoverableLogin(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	// Go 1.27 keys Client.Jar on Request.Host, which here is the logical RP.
	// The native preauth/POST helpers preserve the original physical jar instead.
	client.Jar = nil
	flow, err := passkeyLoginPreauth(ctx, client, req.Client.Jar, route)
	if err != nil {
		cancel()
		return nil, err
	}
	ceremony, options, err := passkeyDiscoverableLoginOptions(ctx, client, route, req, flow)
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
		return nil, errors.New("identitytest: discoverable passkey login assertion unavailable")
	}
	body, err := passkeyDiscoverableLoginCompletionBody(req, flow, ceremony, assertion)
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

func validatePasskeyDiscoverableLogin(req PasskeyDiscoverableLoginRequest) (passkeyReferenceRoute, *http.Transport, error) {
	invalid := identity.InvalidInputError{Field: "passkey_discoverable_login"}
	if req.Assert == nil {
		return passkeyReferenceRoute{}, nil, invalid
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

func passkeyDiscoverableLoginOptions(ctx context.Context, client *http.Client, route passkeyReferenceRoute, req PasskeyDiscoverableLoginRequest, flow string) (string, PasskeyLoginOptions, error) {
	body, err := json.Marshal(passkeyDiscoverableLoginBody{Mode: "discoverable", FlowID: flow})
	if err != nil {
		return "", PasskeyLoginOptions{}, identity.InvalidInputError{Field: "passkey_discoverable_login"}
	}
	defer clear(body)
	response, err := passkeyLoginPOST(ctx, client, req.Client.Jar, route, "/v1/passkey/signin-options", body, req.OptionsKey)
	if err != nil {
		return "", PasskeyLoginOptions{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", PasskeyLoginOptions{}, errors.New("identitytest: discoverable passkey login options denied")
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
	invalid := errors.New("identitytest: discoverable passkey login options invalid")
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

func passkeyDiscoverableLoginCompletionBody(req PasskeyDiscoverableLoginRequest, flow, ceremony string, assertion json.RawMessage) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "passkey_discoverable_login_assertion"}
	trimmed := bytes.TrimSpace(assertion)
	if len(assertion) > maximumPasskeyLoginOptionsBytes || len(trimmed) < 2 || trimmed[0] != '{' || !utf8.Valid(trimmed) || !json.Valid(trimmed) {
		return nil, invalid
	}
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	err := encoder.Encode(passkeyDiscoverableLoginBody{Mode: "discoverable", FlowID: flow, CommandID: req.CommandID, CeremonyID: ceremony, Response: assertion})
	wire := bytes.TrimSuffix(body.Bytes(), []byte{'\n'})
	if err != nil || len(wire) > maximumPasskeyLoginWireBytes {
		clear(wire)
		return nil, invalid
	}
	return wire, nil
}
