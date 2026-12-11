package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// SessionDeviceInventoryRequest selects one public self-device page. Client and
// Origin use PasswordLoginRequest's verified, canonical loopback TLS profile.
// Session is an adopted ordinary browser session; nil explicitly selects an
// anonymous denial probe. The caller's Client.Jar is never used. A nonnil
// session must belong to this exact HTTPS origin and remain live during IO.
//
// Limit is 1..100 without a default. Cursor is the opaque native continuation,
// copied unchanged. IncludeInactive preserves omission, explicit false and
// explicit true; keep the same filter while paging. Inputs and client
// configuration must not be mutated concurrently with this call.
type SessionDeviceInventoryRequest struct {
	Client          *http.Client
	Origin          string
	Session         *SessionFixture
	Limit           uint16
	Cursor          string
	IncludeInactive *bool
}

// Format prevents diagnostics from traversing session or client custody.
func (SessionDeviceInventoryRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SessionDeviceInventoryRequest([REDACTED])")
}

// MarshalJSON rejects implicit export of the request's credential custody.
func (SessionDeviceInventoryRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: session device inventory serialization denied")
}

// MarshalText rejects implicit textual export of the request.
func (SessionDeviceInventoryRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: session device inventory serialization denied")
}

// SessionDevice preserves the self-list route's full authorized display record.
// Label is untrusted display text, not device trust. Current and Inactive are
// server-owned metadata, not client-selected authority or session credentials.
type SessionDevice struct {
	SessionID  string    `json:"sessionID"`
	Label      string    `json:"label"`
	LastSeenAt time.Time `json:"lastSeenAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	Current    bool      `json:"current"`
	Inactive   bool      `json:"inactive"`
}

// SessionDeviceInventoryPage is a caller-owned bounded display page. An empty
// Sessions slice can still have NextCursor when the server scanned only filtered
// records. The cursor is an opaque locator, not authorization or a snapshot.
type SessionDeviceInventoryPage struct {
	Sessions   []SessionDevice `json:"sessions"`
	NextCursor string          `json:"nextCursor,omitempty"`
}

// SessionDeviceInventoryHTTPError preserves a non-200 HTTP status without
// retaining the response, its body, URLs, redirects or credential-bearing data.
// In particular, 401 and 403 remain denials rather than empty successful pages.
type SessionDeviceInventoryHTTPError struct{ StatusCode int }

func (e SessionDeviceInventoryHTTPError) Error() string {
	return "identitytest: session device inventory HTTP status " + strconv.Itoa(e.StatusCode)
}

// IdentitytestSessionDeviceInventory reads GET /v1/session/list through the
// selected original browser cookie and normal server authorization. It creates
// no session, signs no credential, performs no direct store access and adds no
// user/tenant override or alternate authentication. It is unavailable outside
// tests. Nil error means a complete parsed 200 page, not elevated device trust.
//
// Earlier context/client deadlines win over the shared eight-second helper
// bound. The call owns and closes its response body and cloned transport's idle
// connections, never the caller's client or server session. It does not follow
// redirects or retry at the helper level. Response cookie writes are ignored,
// and a successful response carrying cookies or proof/authority headers fails
// closed. Errors never contain response bodies, cursors, cookies or URLs.
func IdentitytestSessionDeviceInventory(owner testing.TB, ctx context.Context, req SessionDeviceInventoryRequest) (SessionDeviceInventoryPage, error) {
	var empty SessionDeviceInventoryPage
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return empty, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return empty, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	invalid := identity.InvalidInputError{Field: "session_device_inventory"}
	if req.Limit < 1 || req.Limit > 100 || !validSessionDeviceCursor(req.Cursor) {
		return empty, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return empty, invalid
	}
	var jar http.CookieJar
	if req.Session != nil {
		cookies, err := IdentitytestCookies(ctx, IdentitytestCookiesRequest{Session: *req.Session})
		if err != nil {
			return empty, err
		}
		defer cookies.Jar.state.close()
		if !sameCookieOrigin(origin, cookies.Jar.state.origin) {
			return empty, invalid
		}
		jar = passwordVerificationJar{original: cookies.Jar}
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	defer cancel()
	defer client.Transport.(*http.Transport).CloseIdleConnections()
	client.Jar = jar
	query := origin.Query()
	query.Set("limit", strconv.Itoa(int(req.Limit)))
	if req.Cursor != "" {
		query.Set("cursor", req.Cursor)
	}
	if req.IncludeInactive != nil {
		query.Set("includeInactive", strconv.FormatBool(*req.IncludeInactive))
	}
	origin.Path = "/v1/session/list"
	origin.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin.String(), nil)
	if err != nil {
		return empty, invalid
	}
	request.Header.Set("Origin", req.Origin)
	response, err := client.Do(request)
	if err != nil {
		return empty, passwordLoginError(ctx)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return empty, SessionDeviceInventoryHTTPError{StatusCode: response.StatusCode}
	}
	for _, header := range []string{"Set-Cookie", "X-CSRF-Token", "Authorization"} {
		if len(response.Header.Values(header)) != 0 {
			return empty, invalidSessionDevicePage()
		}
	}
	// NewSelfSessionListOperation's public response envelope is 256 KiB,
	// including JSON escaping for all 100 display records (http/session).
	body, err := io.ReadAll(io.LimitReader(response.Body, (256<<10)+1))
	if err != nil {
		return empty, passwordLoginError(ctx)
	}
	if len(body) > 256<<10 {
		return empty, invalidSessionDevicePage()
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	return decodeSessionDevicePage(body, req.Limit)
}

// The wire schema bounds a native opaque cursor to 46..215 URL-safe bytes.
// Do not decode its private version/scope/keyset structure in the consumer.
func validSessionDeviceCursor(cursor string) bool {
	if cursor == "" {
		return true
	}
	if len(cursor) < 46 || len(cursor) > 215 {
		return false
	}
	for _, c := range []byte(cursor) {
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func decodeSessionDevicePage(body []byte, limit uint16) (SessionDeviceInventoryPage, error) {
	var wire struct {
		Sessions []struct {
			SessionID  *string    `json:"sessionID"`
			Label      *string    `json:"label"`
			LastSeenAt *time.Time `json:"lastSeenAt"`
			ExpiresAt  *time.Time `json:"expiresAt"`
			Current    *bool      `json:"current"`
			Inactive   *bool      `json:"inactive"`
		} `json:"sessions"`
		NextCursor string `json:"nextCursor,omitempty"`
	}
	invalid := invalidSessionDevicePage()
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&wire) != nil || decoder.Decode(new(any)) != io.EOF || wire.Sessions == nil || len(wire.Sessions) > int(limit) || !validSessionDeviceCursor(wire.NextCursor) {
		return SessionDeviceInventoryPage{}, invalid
	}
	page := SessionDeviceInventoryPage{Sessions: make([]SessionDevice, len(wire.Sessions)), NextCursor: wire.NextCursor}
	for index, device := range wire.Sessions {
		if device.SessionID == nil || device.Label == nil || device.LastSeenAt == nil || device.ExpiresAt == nil || device.Current == nil || device.Inactive == nil {
			return SessionDeviceInventoryPage{}, invalid
		}
		if !validSessionDeviceID(*device.SessionID) || !validSessionDeviceLabel(*device.Label) || device.LastSeenAt.IsZero() || !device.ExpiresAt.After(*device.LastSeenAt) || *device.Current && *device.Inactive {
			return SessionDeviceInventoryPage{}, invalid
		}
		page.Sessions[index] = SessionDevice{SessionID: *device.SessionID, Label: *device.Label, LastSeenAt: *device.LastSeenAt, ExpiresAt: *device.ExpiresAt, Current: *device.Current, Inactive: *device.Inactive}
	}
	return page, nil
}

func validSessionDeviceID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for _, c := range []byte(id) {
		if c < '!' || c > '~' {
			return false
		}
	}
	return true
}

func validSessionDeviceLabel(label string) bool {
	if len(label) > 128 || !utf8.ValidString(label) {
		return false
	}
	for _, c := range label {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}

func invalidSessionDevicePage() error {
	return errors.New("identitytest: invalid session device inventory page")
}
