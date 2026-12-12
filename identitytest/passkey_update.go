package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// Match http/passkey's native session-update assertion-object bound.
const maximumPasskeyUpdateAssertionBytes = 262144

// PasskeyUpdateOptionsRequest selects native current-session rename options.
// Client and Origin use the physical, verified loopback TLS profile in
// PasswordLoginRequest. ReferenceOrigin is the exact configured HTTPS DNS
// relying-party origin for that fixture, used only for HTTP Host and Origin.
// The original adopted Session must match the physical Origin.
// Client.Jar is neither consulted nor updated. CSRF is the fixture's
// native synchronizer; RequestKey is the caller's original 1..256-byte HTTP
// token key, never generated here.
// ReferenceID is the original safe credential reference, not an RP credential
// ID; ExpectedVersion is positive and incrementable. Name preserves exact
// UTF-8 bytes: 1..128 bytes, no controls, and at least one non-whitespace rune.
// Server authentication, action binding and current authorization remain native
// decisions. Do not mutate inputs or client configuration during the call.
type PasskeyUpdateOptionsRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	Session         SessionFixture
	CSRF            string
	RequestKey      string
	ReferenceID     string
	ExpectedVersion uint64
	Name            string
}

// Format withholds session custody, synchronizer, key and original intent.
func (PasskeyUpdateOptionsRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PasskeyUpdateOptionsRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (PasskeyUpdateOptionsRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "passkey_update_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (PasskeyUpdateOptionsRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "passkey_update_serialization"}
}

// PasskeyUpdateCompleteRequest selects native current-session rename completion.
// Client, Origin, ReferenceOrigin, Session, CSRF, ReferenceID, ExpectedVersion and Name have the
// options request's semantics; preserve that original intent rather than
// rebuilding it from a newer read. RequestKey is the completion's distinct key.
// CeremonyID is the native options command ID. Response borrows caller-provided
// assertion JSON: a valid UTF-8 object of at most 262144 bytes, including any
// surrounding whitespace. The helper neither produces nor verifies an assertion
// or executes a ceremony. Shape validation grants no authority. Do not mutate
// the assertion, fixture or client during the call.
type PasskeyUpdateCompleteRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	Session         SessionFixture
	CSRF            string
	RequestKey      string
	ReferenceID     string
	ExpectedVersion uint64
	Name            string
	CeremonyID      string
	Response        json.RawMessage
}

// Format withholds assertion, session custody, synchronizer, key and intent.
func (PasskeyUpdateCompleteRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PasskeyUpdateCompleteRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed assertion and session custody.
func (PasskeyUpdateCompleteRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "passkey_update_serialization"}
}

// MarshalText denies implicit textual export of borrowed assertion and custody.
func (PasskeyUpdateCompleteRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "passkey_update_serialization"}
}

// IdentitytestPasskeyUpdateOptions sends one POST /v1/passkey/update with the
// fixed options phase, original reference/version/name, one original adopted
// cookie, exact Origin and caller-supplied CSRF/key headers. It is unavailable outside
// tests. It does not produce authority, execute a ceremony, issue credentials,
// follow redirects or automatically retry. The sent body is non-replayable.
//
// The original response is returned unread and untouched, including denials,
// redirects, uncertain outcomes and replay metadata. Nil error means HTTP
// completed, not that options were authorized or a rename committed. The caller
// must interpret native results and promptly close the body. Never log or
// serialize the response: its Request retains cookie, synchronizer and key.
// The request client has no jar: caller cookies are neither consulted nor
// updated, and response cookies and synchronizers are never adopted. Earlier
// context/client deadlines win over the eight-second bound, including reads.
// Test cleanup closes the body, cancels remaining IO and closes only cloned
// idle connections, not the original client/jar or server session. Errors omit
// credentials, URLs, transport details, assertions and response data.
func IdentitytestPasskeyUpdateOptions(owner testing.TB, ctx context.Context, req PasskeyUpdateOptionsRequest) (*http.Response, error) {
	return sendPasskeyUpdate(owner, ctx, req, func() ([]byte, error) {
		return passkeyUpdateOptionsBody(req)
	})
}

// IdentitytestPasskeyUpdateComplete sends one POST /v1/passkey/update with the
// fixed complete phase, original reference/version/name, native ceremony ID and
// caller-provided assertion object. Its test-only authority, unread response,
// cleanup, deadlines, redaction and no-redirect/no-retry contract are identical
// to IdentitytestPasskeyUpdateOptions. It never requests options or repairs,
// replaces, generates or verifies ceremony/assertion inputs. An intentional
// retry remains caller-owned and preserves the completion's original key and
// intent; an IO error does not establish rollback.
func IdentitytestPasskeyUpdateComplete(owner testing.TB, ctx context.Context, req PasskeyUpdateCompleteRequest) (*http.Response, error) {
	intent := PasskeyUpdateOptionsRequest{Client: req.Client, Origin: req.Origin, ReferenceOrigin: req.ReferenceOrigin, Session: req.Session,
		CSRF: req.CSRF, RequestKey: req.RequestKey, ReferenceID: req.ReferenceID, ExpectedVersion: req.ExpectedVersion, Name: req.Name}
	return sendPasskeyUpdate(owner, ctx, intent, func() ([]byte, error) {
		return passkeyUpdateCompleteBody(req)
	})
}

func sendPasskeyUpdate(owner testing.TB, ctx context.Context, req PasskeyUpdateOptionsRequest, body func() ([]byte, error)) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "passkey_update"}
	route, transport, err := newPasskeyReferenceRoute(req.Client, req.Origin, req.ReferenceOrigin)
	if err != nil {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	cookie, err := originalRefreshCookie(req.Session, &route.endpoint)
	if err != nil {
		return nil, err
	}
	wire, err := body()
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	response, err := sendPasskeyUpdatePOST(owner, ctx, client, route, req.CSRF, req.RequestKey, cookie, wire)
	if err != nil {
		cancel()
		return nil, err
	}
	return response, nil
}

func validPasskeyUpdateIntent(referenceID string, version uint64, name string) bool {
	if _, err := identity.ParseIdentifierID(referenceID); err != nil {
		return false
	}
	if version == 0 || version == ^uint64(0) {
		return false
	}
	// Match http/passkey.decodeBody and native passkey.NewDeviceLabel without
	// importing the production passkey service into the HTTP test client.
	if len(name) == 0 || len(name) > 128 || !utf8.ValidString(name) || strings.TrimSpace(name) == "" {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func passkeyUpdateOptionsBody(req PasskeyUpdateOptionsRequest) ([]byte, error) {
	if !validPasskeyUpdateIntent(req.ReferenceID, req.ExpectedVersion, req.Name) {
		return nil, identity.InvalidInputError{Field: "passkey_update"}
	}
	return json.Marshal(struct {
		Phase           string `json:"phase"`
		ReferenceID     string `json:"referenceID"`
		ExpectedVersion uint64 `json:"expectedVersion"`
		Name            string `json:"name"`
	}{"options", req.ReferenceID, req.ExpectedVersion, req.Name})
}

func passkeyUpdateCompleteBody(req PasskeyUpdateCompleteRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "passkey_update"}
	if !validPasskeyUpdateIntent(req.ReferenceID, req.ExpectedVersion, req.Name) {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(req.CeremonyID); err != nil {
		return nil, invalid
	}
	// The native session-update decoder accepts only bounded UTF-8 JSON objects,
	// not a string-encoded assertion or an automatically constructed response.
	if len(req.Response) > maximumPasskeyUpdateAssertionBytes || !utf8.Valid(req.Response) {
		return nil, invalid
	}
	raw := bytes.TrimSpace(req.Response)
	if len(raw) < 2 || raw[0] != '{' || !json.Valid(raw) {
		return nil, invalid
	}
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	// Raw assertion JSON must not expand beyond the native assertion-byte bound
	// merely because the default encoder HTML-escapes valid display text.
	encoder.SetEscapeHTML(false)
	err := encoder.Encode(struct {
		Phase           string          `json:"phase"`
		ReferenceID     string          `json:"referenceID"`
		ExpectedVersion uint64          `json:"expectedVersion"`
		Name            string          `json:"name"`
		CeremonyID      string          `json:"ceremonyID"`
		Response        json.RawMessage `json:"response"`
	}{"complete", req.ReferenceID, req.ExpectedVersion, req.Name, req.CeremonyID, req.Response})
	if err != nil {
		return nil, invalid
	}
	return body.Bytes(), nil
}

func sendPasskeyUpdatePOST(owner testing.TB, ctx context.Context, client *http.Client, route passkeyReferenceRoute, csrf, key string, cookie http.Cookie, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, route.endpoint.String()+"/v1/passkey/update", bytes.NewReader(body))
	if err != nil || route.apply(request) != nil {
		return nil, identity.InvalidInputError{Field: "passkey_update"}
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Idempotency-Key", key)
	request.AddCookie(&cookie)
	// Original-key coordination belongs to the native server, not net/http's
	// connection retry logic for a sent assertion-bearing POST.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
