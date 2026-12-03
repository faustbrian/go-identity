// Package identitytest provides test-only consumers of public identity APIs.
package identitytest

import (
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// The catalog permits at most 16 cookies and values up to 8192 bytes. This
// selected profile carries exactly one original ordinary session cookie.
const maximumSessionCookieValueBytes = 8192

// SessionFixture owns a copied original session response for one test lifetime.
// Its zero value is invalid. Copies share cleanup, not independent credentials.
// It contains no signer, password, login driver or server authentication bypass.
type SessionFixture struct{ state *sessionFixtureState }

type sessionFixtureState struct {
	mu     sync.Mutex
	owner  testing.TB
	origin url.URL
	policy http.Cookie
	cookie http.Cookie
	closed bool
}

// NewSessionFixture adopts the original successful HTTPS response from a real
// selected reference journey. The caller must already have established that
// the response represents committed signin; response shape is not proof of
// authentication. This function never performs or simulates authentication.
//
// This finite profile accepts only one ordinary session Set-Cookie matching
// policy. Account sets, companion/cache/device/last-login cookies and other
// profiles are not selected. The native policy, not this helper, owns cookie
// attributes. Body and response transport remain owned by the caller.
//
// The fixture is unavailable outside a test binary. Cleanup is registered
// before response validation and invalidates the fixture and all derived jars.
// The response must not be mutated concurrently while being adopted.
//
// Schema decision: the operation catalog names SessionFixture/CookieJar but
// does not define their fields or original-response adoption. This constructor
// is the proposed explicit test-lifecycle seam, not a catalog-qualified claim.
func NewSessionFixture(owner testing.TB, response *http.Response, policy session.CookiePolicy) (SessionFixture, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return SessionFixture{}, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	state := &sessionFixtureState{owner: owner}
	owner.Cleanup(state.close)

	attributes, err := policy.DeletionAttributes()
	if err != nil || response == nil || response.StatusCode != http.StatusOK || response.Request == nil || response.TLS == nil || !response.TLS.HandshakeComplete {
		state.close()
		return SessionFixture{}, identity.InvalidInputError{Field: "session"}
	}
	u := response.Request.URL
	if u == nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		state.close()
		return SessionFixture{}, identity.InvalidInputError{Field: "session"}
	}
	headers := response.Header.Values("Set-Cookie")
	// The native profile has a <=128-byte name, an <=8192-byte value and fixed
	// attributes (session/cookie.go). This envelope bounds parsing before it
	// allocates while leaving room for every native attribute representation.
	if len(headers) != 1 || len(headers[0]) > maximumSessionCookieValueBytes+1024 {
		state.close()
		return SessionFixture{}, identity.InvalidInputError{Field: "session"}
	}
	cookie, err := http.ParseSetCookie(headers[0])
	if err != nil || !ordinarySessionCookie(cookie, attributes, false) {
		state.close()
		return SessionFixture{}, identity.InvalidInputError{Field: "session"}
	}
	state.origin = url.URL{Scheme: "https", Host: strings.ToLower(u.Host), Path: "/"}
	state.policy = attributes
	state.cookie = *cookie
	return SessionFixture{state: state}, nil
}

func (s *sessionFixtureState) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.owner = nil
	s.cookie = http.Cookie{}
}

// String and GoString redact credentials in ordinary and detailed formatting.
func (SessionFixture) String() string   { return "identitytest.SessionFixture([REDACTED])" }
func (SessionFixture) GoString() string { return "identitytest.SessionFixture([REDACTED])" }

// IdentitytestCookiesRequest selects an already established isolated fixture.
type IdentitytestCookiesRequest struct{ Session SessionFixture }

// IdentitytestCookiesResult returns a fresh isolated jar, never a shared default.
type IdentitytestCookiesResult struct{ Jar CookieJar }

// IdentitytestCookies copies an original ordinary HTTPS session into a separate
// standard-library-backed jar. It performs no I/O, retries or authentication.
// Cancellation/deadline errors return a zero result; they do not revoke the
// upstream session. Test cleanup purges all helper-owned copies, not the server
// session or caller-owned response. The caller owns logout of real sessions.
func IdentitytestCookies(ctx context.Context, req IdentitytestCookiesRequest) (IdentitytestCookiesResult, error) {
	if !testing.Testing() || ctx == nil || req.Session.state == nil {
		return IdentitytestCookiesResult{}, identity.InvalidInputError{Field: "session"}
	}
	if err := cookieContextError(ctx); err != nil {
		return IdentitytestCookiesResult{}, err
	}
	fixture := req.Session.state
	fixture.mu.Lock()
	if fixture.closed {
		fixture.mu.Unlock()
		return IdentitytestCookiesResult{}, identity.ConflictError{}
	}
	owner, origin, policy, original := fixture.owner, fixture.origin, fixture.policy, fixture.cookie
	fixture.mu.Unlock()

	standard, err := cookiejar.New(nil)
	if err != nil {
		return IdentitytestCookiesResult{}, identity.UnavailableError{}
	}
	state := &cookieJarState{fixture: fixture, jar: standard, origin: origin, policy: policy, original: original}
	owner.Cleanup(state.close)
	seed := original
	// Replaying Max-Age starts a fresh TTL in net/http/cookiejar. The native
	// persistent profile already supplies the authoritative absolute Expires;
	// use that expiry without extending it, retaining the original attributes.
	if seed.MaxAge > 0 {
		seed.MaxAge = 0
	}
	standard.SetCookies(&state.origin, []*http.Cookie{&seed})
	if len(standard.Cookies(&state.origin)) != 1 {
		state.close()
		return IdentitytestCookiesResult{}, identity.ConflictError{}
	}
	if err := cookieContextError(ctx); err != nil {
		state.close()
		return IdentitytestCookiesResult{}, err
	}
	fixture.mu.Lock()
	state.mu.Lock()
	closed := fixture.closed || state.closed
	state.mu.Unlock()
	fixture.mu.Unlock()
	if closed {
		state.close()
		return IdentitytestCookiesResult{}, identity.ConflictError{}
	}
	return IdentitytestCookiesResult{Jar: CookieJar{state: state}}, nil
}

// CookieJar is a test-lifetime, exact-origin cookie jar for the selected single
// original-session profile. Its zero value is inert. It implements
// http.CookieJar, supports concurrent access, and is suitable for the Jar field
// of a caller-owned http.Client. A different scheme, host, port or subdomain
// never receives credentials. SameSite browser navigation is not simulated;
// the original SameSite/HttpOnly attributes remain available for assertions.
//
// SetCookies accepts only native-profile updates/deletion for the selected
// cookie. Invalid same-origin updates clear credentials and make the jar inert;
// foreign-origin updates are ignored. It cannot grow beyond one cookie.
type CookieJar struct{ state *cookieJarState }

type cookieJarState struct {
	mu       sync.Mutex
	fixture  *sessionFixtureState
	jar      *cookiejar.Jar
	origin   url.URL
	policy   http.Cookie
	original http.Cookie
	closed   bool
}

var _ http.CookieJar = CookieJar{}

// Cookies returns fresh request cookies only for the selected HTTPS origin.
// Cookie values are credentials: do not log the returned slice or request.
func (j CookieJar) Cookies(u *url.URL) []*http.Cookie {
	if j.state == nil {
		return nil
	}
	s := j.state
	s.fixture.mu.Lock()
	defer s.fixture.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fixture.closed || s.closed || !sameCookieOrigin(u, s.origin) {
		return nil
	}
	return s.jar.Cookies(u)
}

// SetCookies applies only bounded, valid selected-profile updates. It does not
// authenticate their values. As with http.CookieJar, invalid cookies have no
// error return; invalid same-origin input instead makes this jar fail closed.
func (j CookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	if j.state == nil {
		return
	}
	s := j.state
	s.fixture.mu.Lock()
	defer s.fixture.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fixture.closed || s.closed || !sameCookieOrigin(u, s.origin) || len(cookies) == 0 {
		return
	}
	if len(cookies) != 1 || !ordinarySessionCookie(cookies[0], s.policy, true) {
		s.purgeLocked()
		return
	}
	copy := *cookies[0]
	if copy.MaxAge > 0 {
		copy.MaxAge = 0
	}
	s.jar.SetCookies(u, []*http.Cookie{&copy})
}

// OriginalCookies returns a fresh copy of the exact parsed original Set-Cookie,
// including Raw, expiry and security attributes. It does not report subsequent
// jar updates. This explicit credential-custody accessor is for assertions only;
// never log its result. It returns nothing after test cleanup.
func (j CookieJar) OriginalCookies() []*http.Cookie {
	if j.state == nil {
		return nil
	}
	s := j.state
	s.fixture.mu.Lock()
	defer s.fixture.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fixture.closed || s.closed {
		return nil
	}
	copy := s.original
	copy.Unparsed = append([]string(nil), copy.Unparsed...)
	return []*http.Cookie{&copy}
}

func (s *cookieJarState) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked()
}

func (s *cookieJarState) purgeLocked() {
	s.closed = true
	s.jar = nil
	s.original = http.Cookie{}
}

// String and GoString never disclose the origin, raw header or token.
func (CookieJar) String() string   { return "identitytest.CookieJar([REDACTED])" }
func (CookieJar) GoString() string { return "identitytest.CookieJar([REDACTED])" }

func sameCookieOrigin(u *url.URL, origin url.URL) bool {
	return u != nil && u.User == nil && u.Scheme == "https" && strings.EqualFold(u.Host, origin.Host)
}

func ordinarySessionCookie(c *http.Cookie, policy http.Cookie, allowDeletion bool) bool {
	if c == nil || c.Valid() != nil || c.Name != policy.Name || c.Domain != "" || c.Path != policy.Path || !c.Secure || !c.HttpOnly || c.SameSite != policy.SameSite || c.Partitioned || len(c.Unparsed) != 0 {
		return false
	}
	if c.MaxAge < 0 {
		return allowDeletion && c.Value == "" && !c.Expires.IsZero()
	}
	if c.Value == "" || len(c.Value) > maximumSessionCookieValueBytes {
		return false
	}
	// session.CookiePolicy owns browser (neither) and persistent (both)
	// expiry attributes. Do not silently adopt a different HTTP profile.
	return (c.MaxAge == 0 && c.Expires.IsZero()) || (c.MaxAge > 0 && !c.Expires.IsZero())
}

func cookieContextError(ctx context.Context) error {
	err := ctx.Err()
	if errors.Is(err, context.DeadlineExceeded) {
		return identity.DeadlineExceededError{}
	}
	if err != nil {
		return identity.CancelledError{}
	}
	return nil
}
