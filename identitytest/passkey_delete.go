package identitytest

import (
	"bytes"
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
)

// PasskeyDeleteRequest retains the exact original removal intent and current
// native cookie/CSRF custody. Client and Origin use PasswordLoginRequest's
// physical verified loopback TLS profile. ReferenceOrigin is the fixture's
// exact configured HTTPS DNS relying-party origin, used for HTTP Host and
// Origin only. Session must be an adopted original ordinary cookie for the
// physical origin; Client.Jar is never consulted or updated. ReferenceID
// is the native inventory reference, not an RP credential ID. ExpectedVersion
// is its exact positive, incrementable metadata version, never a newer read.
// CSRF is the session's genuine synchronizer. RequestKey is an explicit native
// 1..256-byte HTTP token key. Keep the options and completion keys distinct,
// preserving each original intent/key after uncertain IO. The server owns
// authentication, UV, last-key policy, atomic removal and session invalidation.
// Do not mutate inputs or client configuration while they are in use.
type PasskeyDeleteRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	Session         SessionFixture
	CSRF            string
	RequestKey      string
	ReferenceID     string
	ExpectedVersion uint64
}

// Format withholds session custody, key and target intent.
func (PasskeyDeleteRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PasskeyDeleteRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (PasskeyDeleteRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "passkey_delete_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (PasskeyDeleteRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "passkey_delete_serialization"}
}

// PasskeyDeleteOptionsRequest selects native current-session UV removal options.
type PasskeyDeleteOptionsRequest struct{ PasskeyDeleteRequest }

// PasskeyDeleteCompleteRequest repeats the options' exact reference/version
// with its original returned commandID as CeremonyID and caller-supplied genuine
// assertion Response. Response must be a UTF-8 JSON object of at most 262144
// bytes. Shape validation grants no assertion authority. The helper neither
// generates credentials nor executes a ceremony or interprets the assertion.
type PasskeyDeleteCompleteRequest struct {
	PasskeyDeleteRequest
	CeremonyID string
	Response   json.RawMessage
}

// PasskeyDeleteRecoverRequest selects metadata-only recovery of the original
// completion CommandID and exact reference/version. After removal invalidates
// the source session, supply a genuine new surviving-key Session and its CSRF.
// The required RequestKey is for native rate admission, not a new command.
// Recovery never repeats removal, returns options or creates authentication.
type PasskeyDeleteRecoverRequest struct {
	PasskeyDeleteRequest
	CommandID string
}

// IdentitytestPasskeyDeleteOptions sends one POST /v1/passkey/delete with native
// phase=options and only the exact reference/version. It is unavailable outside
// tests. No password proof, device cookie, bearer, alternate route, redirect or
// automatic retry is selected. Response cookies are observable, never adopted.
//
// All deletion calls return the original response unread, including denials,
// redirects and uncertain outcomes. Nil error means HTTP completed, not that
// options were issued or removal committed. The caller must interpret native
// results, retain uncertainty and promptly close the body. Never log or serialize
// the response: its Request retains cookie, CSRF, key and assertion custody.
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes bodies, cancels remaining IO
// and closes only cloned idle connections, not the original client or session.
// Errors disclose fixed text or original context errors, not private inputs,
// response data, URLs or transport details. Sent bodies cannot be auto-replayed.
func IdentitytestPasskeyDeleteOptions(owner testing.TB, ctx context.Context, req PasskeyDeleteOptionsRequest) (*http.Response, error) {
	return identitytestPasskeyDelete(owner, ctx, req.PasskeyDeleteRequest, "options", "", nil, "")
}

// IdentitytestPasskeyDeleteComplete sends one native phase=complete request
// using the supplied original ceremony and assertion, under its distinct
// completion key. It shares IdentitytestPasskeyDeleteOptions' response, lifetime
// and error contract. It does not execute WebAuthn or retry uncertain removal.
func IdentitytestPasskeyDeleteComplete(owner testing.TB, ctx context.Context, req PasskeyDeleteCompleteRequest) (*http.Response, error) {
	return identitytestPasskeyDelete(owner, ctx, req.PasskeyDeleteRequest, "complete", req.CeremonyID, req.Response, "")
}

// IdentitytestPasskeyDeleteRecover sends one native phase=recover request with
// the original completion command and current genuine session authority. It
// shares IdentitytestPasskeyDeleteOptions' response, lifetime and error contract.
// The response is historical metadata, not renewed authentication or a retry.
func IdentitytestPasskeyDeleteRecover(owner testing.TB, ctx context.Context, req PasskeyDeleteRecoverRequest) (*http.Response, error) {
	return identitytestPasskeyDelete(owner, ctx, req.PasskeyDeleteRequest, "recover", "", nil, req.CommandID)
}

func identitytestPasskeyDelete(owner testing.TB, ctx context.Context, req PasskeyDeleteRequest, phase, ceremonyID string, assertion json.RawMessage, commandID string) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "passkey_delete"}
	body, err := passkeyDeleteBody(req, phase, ceremonyID, assertion, commandID)
	if err != nil {
		return nil, err
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	route, transport, err := newPasskeyReferenceRoute(req.Client, req.Origin, req.ReferenceOrigin)
	if err != nil {
		return nil, invalid
	}
	cookie, err := originalRefreshCookie(req.Session, &route.endpoint)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	response, err := sendPasskeyDelete(owner, ctx, client, route, req, cookie, body)
	if err != nil {
		cancel()
		return nil, err
	}
	return response, nil
}

func passkeyDeleteBody(req PasskeyDeleteRequest, phase, ceremonyID string, assertion json.RawMessage, commandID string) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "passkey_delete"}
	if _, err := identity.ParseIdentifierID(req.ReferenceID); err != nil {
		return nil, invalid
	}
	if req.ExpectedVersion == 0 || req.ExpectedVersion == ^uint64(0) {
		return nil, invalid
	}
	switch phase {
	case "options":
		if ceremonyID != "" || len(assertion) != 0 || commandID != "" {
			return nil, invalid
		}
	case "complete":
		if _, err := identity.ParseCommandID(ceremonyID); err != nil {
			return nil, invalid
		}
		// Match http/passkey.decodeBody's session-delete assertion envelope.
		// The native owner alone verifies the WebAuthn contents and authority.
		if len(assertion) > 262144 || commandID != "" {
			return nil, invalid
		}
		trimmed := bytes.TrimSpace(assertion)
		if len(trimmed) < 2 || trimmed[0] != '{' || !utf8.Valid(trimmed) || !json.Valid(trimmed) {
			return nil, invalid
		}
	case "recover":
		if _, err := identity.ParseCommandID(commandID); err != nil {
			return nil, invalid
		}
		if ceremonyID != "" || len(assertion) != 0 {
			return nil, invalid
		}
	default:
		return nil, invalid
	}
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	// Do not expand a native-sized raw assertion through HTML escaping.
	encoder.SetEscapeHTML(false)
	err := encoder.Encode(struct {
		Phase           string          `json:"phase"`
		ReferenceID     string          `json:"referenceID"`
		ExpectedVersion uint64          `json:"expectedVersion"`
		CeremonyID      string          `json:"ceremonyID,omitempty"`
		Response        json.RawMessage `json:"response,omitempty"`
		CommandID       string          `json:"commandID,omitempty"`
	}{phase, req.ReferenceID, req.ExpectedVersion, ceremonyID, assertion, commandID})
	wire := bytes.TrimSuffix(body.Bytes(), []byte{'\n'})
	// The native passkey operation owns a 300000-byte serialization envelope.
	if err != nil || len(wire) > 300000 {
		clear(wire)
		return nil, invalid
	}
	return wire, nil
}

func sendPasskeyDelete(owner testing.TB, ctx context.Context, client *http.Client, route passkeyReferenceRoute, input PasskeyDeleteRequest, cookie http.Cookie, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, route.endpoint.String()+"/v1/passkey/delete", bytes.NewReader(body))
	if err != nil || route.apply(request) != nil {
		return nil, identity.InvalidInputError{Field: "passkey_delete"}
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", input.CSRF)
	request.Header.Set("Idempotency-Key", input.RequestKey)
	request.AddCookie(&cookie)
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
