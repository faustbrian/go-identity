package sessionhttp

import (
	"crypto/hmac"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const (
	accountSetBrowserCookieName = "__Host-identity-account-set"
	// The native locator is a canonical 128-bit SubjectID; the container
	// credential and bootstrap MAC are each exactly 32 bytes. Scope is bound
	// by the MAC, never selected by browser-carried fields.
	accountSetBrowserCookieBytes = 22 + 1 + 43 + 1 + 43
)

// AccountSetBrowserCookieCodec owns one dedicated bootstrap MAC key. It proves
// only that this deployment issued pending browser custody for the exact
// server-selected tenant, origin and audience; it never authenticates a user or
// grants membership. Keep this key's material and version stable while existing
// candidate cookies must remain usable. Changing either denies those cookies;
// this codec deliberately does not rotate, refresh or reissue parsed custody.
// Never share this key with native account-set lookup, session lookup or CSRF.
// Nil and zero are invalid. Configured codecs are immutable and concurrent-safe.
type AccountSetBrowserCookieCodec struct {
	key     session.DigestKey
	decoder *identityhttp.RequestDecoder
}

// NewAccountSetBrowserCookieCodec validates an opaque dedicated key without IO
// or minting browser custody. It retains immutable copied key custody and the
// shared strict HTTP parser; the caller owns deployment key persistence.
func NewAccountSetBrowserCookieCodec(key session.DigestKey) (*AccountSetBrowserCookieCodec, error) {
	decoder, err := identityhttp.NewRequestDecoder(identityhttp.Limits{
		MaximumHeaderBytes:  65536,
		MaximumURLBytes:     8192,
		MaximumBodyBytes:    1024,
		MaximumDecodedBytes: 8192,
		MaximumFields:       1000,
		MaximumDepth:        1,
	})
	if err != nil {
		return nil, err
	}
	codec := &AccountSetBrowserCookieCodec{key: key, decoder: decoder}
	if err := codec.validateScope(session.SessionSetScope{TenantID: "configuration", Origin: "https://configuration.invalid", Audience: "configuration"}); err != nil {
		return nil, err
	}
	return codec, nil
}

// AccountSetBrowserCookie holds a browser container locator and opaque custody,
// not authentication or membership. Zero is invalid. New allocations may be
// delivered once before first enrollment so a lost Enroll acknowledgement can
// be recovered with the original cookie. Parsed holders cannot emit cookies.
// Copies share one delivery permission; independent reads and Cookie calls are
// safe concurrently provided callers do not mutate the exported fields.
// Tenant, exact origin and audience must be independently server-resolved; the
// native database and original sessions remain authoritative on every use.
type AccountSetBrowserCookie struct {
	ContainerID string
	Credential  session.SessionSetCredential
	original    *accountSetBrowserCookieAllocation
}

// Keep delivery bound to the constructor's allocation even if a caller changes
// the exported custody fields. A parsed or literal holder has no allocation.
type accountSetBrowserCookieAllocation struct {
	containerID string
	credential  session.SessionSetCredential
	tag         string
}

// New allocates a fresh locator and 32-byte secret with a scope-bound MAC. It
// creates no native row, session, enrollment or account authority. The caller
// must deliver Cookie before attempting first native enrollment and retain the
// same browser custody for retries, never mint a replacement for an unknown
// outcome. Native absolute/inactivity limits are not extended by this cookie.
// Scope must contain independently selected tenant, exact HTTPS origin and
// service audience, with ContainerID empty: this method alone allocates it.
func (c *AccountSetBrowserCookieCodec) New(scope session.SessionSetScope) (AccountSetBrowserCookie, error) {
	if err := c.validateScope(scope); err != nil {
		return AccountSetBrowserCookie{}, err
	}
	containerID, err := identity.NewSubjectID()
	if err != nil {
		return AccountSetBrowserCookie{}, err
	}
	credential, err := session.NewSessionSetCredential()
	if err != nil {
		return AccountSetBrowserCookie{}, err
	}
	scope.ContainerID = string(containerID)
	digest, err := credential.Digest(c.key, scope)
	if err != nil {
		return AccountSetBrowserCookie{}, err
	}
	original := &accountSetBrowserCookieAllocation{
		containerID: string(containerID), credential: credential,
		tag: base64.RawURLEncoding.EncodeToString(digest.Sum[:]),
	}
	return AccountSetBrowserCookie{ContainerID: original.containerID, Credential: credential, original: original}, nil
}

// Cookie explicitly discloses only this holder's original newly allocated
// secret once across copies. Parsed, forged, zero or modified holders return
// session.ErrInvalidInput; another delivery returns ErrTokenAlreadyRevealed.
// Every error returns a zero cookie. The transient cookie always has the fixed
// __Host- name, Secure, HttpOnly, Path=/, no Domain and SameSite=Strict. It is not
// a session cookie credential and must never be accepted as user authentication.
func (c AccountSetBrowserCookie) Cookie() (http.Cookie, error) {
	if c.original == nil || c.ContainerID != c.original.containerID || c.Credential != c.original.credential {
		return http.Cookie{}, session.ErrInvalidInput
	}
	secret, err := c.original.credential.Reveal()
	if err != nil {
		return http.Cookie{}, err
	}
	return http.Cookie{
		Name:     accountSetBrowserCookieName,
		Value:    c.original.containerID + "." + secret + "." + c.original.tag,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	}, nil
}

// Read verifies original server-issued bootstrap custody in the supplied scope.
// It never creates a replacement, emits a cookie, authenticates or reads native
// authority. Genuine absence is zero, false, nil; every error is zero, false,
// error. Scope requires independently selected tenant, exact HTTPS origin and
// audience with ContainerID empty; the parsed locator is bound into verification,
// never trusted as an account. Selected values must be exactly 110 bytes before
// parsing: canonical SubjectID, '.', canonical 43-byte SessionSetCredential,
// '.', canonical 43-byte MAC. Constant-time MAC comparison precedes custody
// return. Nothing is trimmed, decoded or normalized first. Even a verified
// bootstrap cookie requires native database and original-session admission.
//
// CookieBearer's shared rules reject malformed siblings, duplicate selected
// cookies across all case-insensitive Cookie headers, quoted/empty values,
// Authorization, Proxy-Authorization and selected-name query alternatives.
// Its aggregate 16KiB/32-part cookie bounds apply, with at most 64KiB parsed
// headers and an 8KiB URL. It never reads or closes the borrowed body. Callers
// retain server raw-header/read deadlines and origin/CSRF policy ownership.
func (c *AccountSetBrowserCookieCodec) Read(r *http.Request, scope session.SessionSetScope) (AccountSetBrowserCookie, bool, error) {
	if err := c.validateScope(scope); err != nil {
		return AccountSetBrowserCookie{}, false, err
	}
	// net/http's permissive parser may silently discard malformed credentials.
	value, found, err := c.decoder.CookieBearer(r, accountSetBrowserCookieName, identityhttp.HeaderOptional)
	if err != nil || !found {
		return AccountSetBrowserCookie{}, false, err
	}
	wire := value.Token()
	if len(wire) != accountSetBrowserCookieBytes || wire[22] != '.' || wire[66] != '.' {
		return AccountSetBrowserCookie{}, false, identityhttp.DecodeError{}
	}
	containerID, err := identity.ParseSubjectID(wire[:22])
	if err != nil {
		return AccountSetBrowserCookie{}, false, identityhttp.DecodeError{}
	}
	credential, err := session.ParseSessionSetCredential(wire[23:66])
	if err != nil {
		return AccountSetBrowserCookie{}, false, identityhttp.DecodeError{}
	}
	var tag [32]byte
	n, err := base64.RawURLEncoding.Strict().Decode(tag[:], []byte(wire[67:]))
	if err != nil || n != len(tag) || base64.RawURLEncoding.EncodeToString(tag[:]) != wire[67:] {
		return AccountSetBrowserCookie{}, false, identityhttp.DecodeError{}
	}
	scope.ContainerID = string(containerID)
	expected, err := credential.Digest(c.key, scope)
	if err != nil || !hmac.Equal(tag[:], expected.Sum[:]) {
		return AccountSetBrowserCookie{}, false, identityhttp.DecodeError{}
	}
	return AccountSetBrowserCookie{ContainerID: string(containerID), Credential: credential}, true, nil
}

func (c *AccountSetBrowserCookieCodec) validateScope(scope session.SessionSetScope) error {
	if c == nil || c.decoder == nil || scope.ContainerID != "" {
		return session.ErrInvalidInput
	}
	// DigestKey and session scope validation are intentionally opaque. Use the
	// existing public Digest contract with fixed nonsecret probe values, never
	// introspection or a second implementation of native scope validation.
	probe, err := session.ParseSessionSetCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if err != nil {
		return err
	}
	scope.ContainerID = "AQEBAQEBAQEBAQEBAQEBAQ"
	_, err = probe.Digest(c.key, scope)
	return err
}

// Format withholds key custody and parser configuration.
func (*AccountSetBrowserCookieCodec) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "sessionhttp.AccountSetBrowserCookieCodec(redacted)")
}

// MarshalJSON denies automatic deployment-key export.
func (*AccountSetBrowserCookieCodec) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies automatic text export of deployment-key custody.
func (*AccountSetBrowserCookieCodec) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// Format withholds both browser custody and the correlatable locator.
func (AccountSetBrowserCookie) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "sessionhttp.AccountSetBrowserCookie(redacted)")
}

// MarshalJSON denies automatic browser-custody disclosure.
func (AccountSetBrowserCookie) MarshalJSON() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}

// MarshalText denies automatic text disclosure of browser custody.
func (AccountSetBrowserCookie) MarshalText() ([]byte, error) {
	return nil, session.ErrSecretSerialization
}
