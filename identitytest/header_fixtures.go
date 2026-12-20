package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// AuthFixtureKind selects an already-issued native credential representation.
// Zero and unlisted values are invalid; this selection grants no authority.
type AuthFixtureKind uint8

const (
	// AuthFixtureSession selects the native canonical opaque session token.
	AuthFixtureSession AuthFixtureKind = iota + 1
	// AuthFixtureAPIKey selects the modern native idk_ API-key representation.
	AuthFixtureAPIKey
)

// AuthFixture borrows one original disposable credential. Kind and Credential
// must remain unchanged while a helper reads them. It owns no signer, issuer or
// verification bypass; the native endpoint alone determines current validity.
type AuthFixture struct {
	Kind       AuthFixtureKind
	Credential string
}

// Format withholds the borrowed credential.
func (AuthFixture) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.AuthFixture([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials.
func (AuthFixture) MarshalJSON() ([]byte, error) { return nil, headerFixtureSerializationError() }

// MarshalText denies implicit text and map-key credential export.
func (AuthFixture) MarshalText() ([]byte, error) { return nil, headerFixtureSerializationError() }

// CookieProfile selects a closed native host-only browser-cookie profile.
// Neither profile selects persistent expiry, a parent domain or companion cookies.
type CookieProfile uint8

const (
	// CookieProfileReferenceDefault uses the reference configuration catalog's
	// __Host-identity_session, Secure, HttpOnly, SameSite=Lax root-path cookie.
	CookieProfileReferenceDefault CookieProfile = iota + 1
	// CookieProfileBrowserSession uses the runnable identity-baseline graph's
	// __Host-session, Secure, HttpOnly, SameSite=Strict root-path cookie.
	CookieProfileBrowserSession
)

// IdentitytestAuthHeadersRequest borrows an original already-issued fixture.
type IdentitytestAuthHeadersRequest struct{ Fixture AuthFixture }

// Format withholds the borrowed credential.
func (IdentitytestAuthHeadersRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.IdentitytestAuthHeadersRequest([REDACTED])")
}

// MarshalJSON denies implicit credential export.
func (IdentitytestAuthHeadersRequest) MarshalJSON() ([]byte, error) {
	return nil, headerFixtureSerializationError()
}

// MarshalText denies implicit text and map-key credential export.
func (IdentitytestAuthHeadersRequest) MarshalText() ([]byte, error) {
	return nil, headerFixtureSerializationError()
}

// IdentitytestAuthHeadersResult owns one independent Authorization header map.
// Values are credentials: never log, format or serialize Headers separately.
// Cleanup clears this map, not caller-made copies or native authority. Do not
// mutate or access the map concurrently, including during test cleanup.
type IdentitytestAuthHeadersResult struct{ Headers http.Header }

// Format withholds credential-bearing headers.
func (IdentitytestAuthHeadersResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.IdentitytestAuthHeadersResult([REDACTED])")
}

// MarshalJSON denies implicit credential export.
func (IdentitytestAuthHeadersResult) MarshalJSON() ([]byte, error) {
	return nil, headerFixtureSerializationError()
}

// MarshalText denies implicit text and map-key credential export.
func (IdentitytestAuthHeadersResult) MarshalText() ([]byte, error) {
	return nil, headerFixtureSerializationError()
}

// IdentitytestCookieCreateRequest borrows an original issued SessionToken.
// Domain must be empty: the native selected __Host- profiles forbid widening
// cookie scope. Parsing the token's shape neither signs nor authenticates it.
type IdentitytestCookieCreateRequest struct {
	SessionToken  string
	CookieProfile CookieProfile
	Domain        string
}

// Format withholds borrowed session custody.
func (IdentitytestCookieCreateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.IdentitytestCookieCreateRequest([REDACTED])")
}

// MarshalJSON denies implicit credential export.
func (IdentitytestCookieCreateRequest) MarshalJSON() ([]byte, error) {
	return nil, headerFixtureSerializationError()
}

// MarshalText denies implicit text and map-key credential export.
func (IdentitytestCookieCreateRequest) MarshalText() ([]byte, error) {
	return nil, headerFixtureSerializationError()
}

// IdentitytestCookieCreateResult owns one independent production-attribute
// browser cookie. Its value is the original token, never a new signed token.
// Cleanup clears this slice, not caller-made copies, HTTP requests or native
// authority. Do not access or mutate it concurrently with cleanup.
type IdentitytestCookieCreateResult struct{ Cookies []http.Cookie }

// Format withholds credential-bearing cookies.
func (IdentitytestCookieCreateResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.IdentitytestCookieCreateResult([REDACTED])")
}

// MarshalJSON denies implicit credential export.
func (IdentitytestCookieCreateResult) MarshalJSON() ([]byte, error) {
	return nil, headerFixtureSerializationError()
}

// MarshalText denies implicit text and map-key credential export.
func (IdentitytestCookieCreateResult) MarshalText() ([]byte, error) {
	return nil, headerFixtureSerializationError()
}

// IdentitytestCookieHeadersRequest selects the original issued session token
// and one closed native browser-cookie profile, without ambient cookie state.
type IdentitytestCookieHeadersRequest struct {
	SessionToken  string
	CookieProfile CookieProfile
}

// Format withholds borrowed session custody.
func (IdentitytestCookieHeadersRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.IdentitytestCookieHeadersRequest([REDACTED])")
}

// MarshalJSON denies implicit credential export.
func (IdentitytestCookieHeadersRequest) MarshalJSON() ([]byte, error) {
	return nil, headerFixtureSerializationError()
}

// MarshalText denies implicit text and map-key credential export.
func (IdentitytestCookieHeadersRequest) MarshalText() ([]byte, error) {
	return nil, headerFixtureSerializationError()
}

// IdentitytestCookieHeadersResult owns one independent request Cookie header.
// It contains no Set-Cookie attributes, alternate authority or ambient cookies.
// Its custody and cleanup contract matches IdentitytestAuthHeadersResult.
type IdentitytestCookieHeadersResult struct{ Headers http.Header }

// Format withholds credential-bearing headers.
func (IdentitytestCookieHeadersResult) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.IdentitytestCookieHeadersResult([REDACTED])")
}

// MarshalJSON denies implicit credential export.
func (IdentitytestCookieHeadersResult) MarshalJSON() ([]byte, error) {
	return nil, headerFixtureSerializationError()
}

// MarshalText denies implicit text and map-key credential export.
func (IdentitytestCookieHeadersResult) MarshalText() ([]byte, error) {
	return nil, headerFixtureSerializationError()
}

// IdentitytestAuthHeaders returns exactly one Authorization: Bearer header for
// the original session or modern API key. It is unavailable outside tests,
// performs no IO, signs nothing and does not establish authentication. The
// caller selects the endpoint, exact trusted origin and supported credential
// kind and must not send this credential to another origin. Each call owns an
// independent result map and registers cleanup before returning it.
func IdentitytestAuthHeaders(owner testing.TB, ctx context.Context, req IdentitytestAuthHeadersRequest) (IdentitytestAuthHeadersResult, error) {
	if err := validateHeaderFixtureCall(owner, ctx); err != nil {
		return IdentitytestAuthHeadersResult{}, err
	}
	credential := req.Fixture.Credential
	switch req.Fixture.Kind {
	case AuthFixtureSession:
	case AuthFixtureAPIKey:
		// apikey.ParseSecret owns the fixed 32-byte/47-character modern profile.
		if len(credential) != 47 || !strings.HasPrefix(credential, "idk_") {
			return IdentitytestAuthHeadersResult{}, identity.InvalidInputError{Field: "auth_fixture"}
		}
		credential = strings.TrimPrefix(credential, "idk_")
	default:
		return IdentitytestAuthHeadersResult{}, identity.InvalidInputError{Field: "auth_fixture"}
	}
	if _, err := session.ParseToken(credential); err != nil {
		return IdentitytestAuthHeadersResult{}, identity.InvalidInputError{Field: "auth_fixture"}
	}
	headers := http.Header{"Authorization": {"Bearer " + req.Fixture.Credential}}
	owner.Cleanup(func() { clear(headers) })
	return IdentitytestAuthHeadersResult{Headers: headers}, nil
}

// IdentitytestCookieCreate returns one browser cookie with the native selected
// attributes and unchanged original token. It is test-only and performs no IO,
// issuance, signing, expiry renewal or authentication. Native session validity
// remains server-owned. Persistent and domain-widened profiles are not selected.
func IdentitytestCookieCreate(owner testing.TB, ctx context.Context, req IdentitytestCookieCreateRequest) (IdentitytestCookieCreateResult, error) {
	if err := validateHeaderFixtureCall(owner, ctx); err != nil {
		return IdentitytestCookieCreateResult{}, err
	}
	if req.Domain != "" {
		return IdentitytestCookieCreateResult{}, identity.InvalidInputError{Field: "cookie_fixture"}
	}
	cookie, err := selectedFixtureCookie(req.SessionToken, req.CookieProfile)
	if err != nil {
		return IdentitytestCookieCreateResult{}, err
	}
	cookies := []http.Cookie{cookie}
	owner.Cleanup(func() { clear(cookies) })
	return IdentitytestCookieCreateResult{Cookies: cookies}, nil
}

// IdentitytestCookieHeaders returns exactly one Cookie request header for the
// unchanged original token. It shares IdentitytestCookieCreate's selected
// profile and no-authority contract. The caller owns endpoint/origin selection
// and must never attach this raw header to a different origin or a redirect.
func IdentitytestCookieHeaders(owner testing.TB, ctx context.Context, req IdentitytestCookieHeadersRequest) (IdentitytestCookieHeadersResult, error) {
	if err := validateHeaderFixtureCall(owner, ctx); err != nil {
		return IdentitytestCookieHeadersResult{}, err
	}
	cookie, err := selectedFixtureCookie(req.SessionToken, req.CookieProfile)
	if err != nil {
		return IdentitytestCookieHeadersResult{}, err
	}
	request := &http.Request{Header: make(http.Header)}
	request.AddCookie(&cookie)
	headers := request.Header
	owner.Cleanup(func() { clear(headers) })
	return IdentitytestCookieHeadersResult{Headers: headers}, nil
}

func selectedFixtureCookie(token string, profile CookieProfile) (http.Cookie, error) {
	invalid := identity.InvalidInputError{Field: "cookie_fixture"}
	if _, err := session.ParseToken(token); err != nil {
		return http.Cookie{}, invalid
	}
	config := session.CookieConfig{}
	switch profile {
	case CookieProfileReferenceDefault:
		config.Name, config.SameSite = "__Host-identity_session", http.SameSiteLaxMode
	case CookieProfileBrowserSession:
		config.Name, config.SameSite = "__Host-session", http.SameSiteStrictMode
	default:
		return http.Cookie{}, invalid
	}
	policy, err := session.NewCookiePolicy(config)
	if err != nil {
		return http.Cookie{}, invalid
	}
	cookie, err := policy.DeletionAttributes()
	if err != nil {
		return http.Cookie{}, invalid
	}
	// CookiePolicy owns the fixed security attributes. Omitting its deletion
	// expiry selects a browser cookie, not an invented persistent session TTL.
	cookie.Value, cookie.MaxAge, cookie.Expires = token, 0, time.Time{}
	return cookie, nil
}

func validateHeaderFixtureCall(owner testing.TB, ctx context.Context) error {
	if !testing.Testing() || owner == nil || reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil() {
		return identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return identity.InvalidInputError{Field: "context"}
	}
	return ctx.Err()
}

func headerFixtureSerializationError() error {
	return identity.InvalidInputError{Field: "header_fixture_serialization"}
}
