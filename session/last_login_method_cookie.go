package session

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
)

const (
	lastLoginMethodCookieName = "__Host-identity_last_method"
	lastLoginMethodMaxBytes   = 64
	lastLoginMethodHeaderSize = 1 + 4 + 8 + 8
	lastLoginMethodDay        = 24 * time.Hour
)

// ErrLastLoginMethodUnavailable does not distinguish absent, invalid, expired
// or no-longer-selected hints. The caller must not turn it into an auth signal.
var ErrLastLoginMethodUnavailable = errors.New("session: last login method unavailable")

// LoginMethodID names a configured, non-authoritative display hint. The cookie
// codec accepts lowercase ASCII identifiers of at most 64 bytes, starting with
// a letter or digit and with '.', '_', ':' or '-' allowed after the first byte.
type LoginMethodID string

// LastLoginMethodKey is dedicated MAC material. Never share bytes with
// authentication, session lookup or CSRF keys. Zero is invalid; copies share
// immutable key custody, and ordinary formatting redacts it.
type LastLoginMethodKey struct{ key DigestKey }

// NewLastLoginMethodKey copies 32..64 non-all-zero bytes at a positive version.
// Deploy independent CSPRNG material and never reuse a version for new bytes.
func NewLastLoginMethodKey(version uint32, material []byte) (LastLoginMethodKey, error) {
	key, err := NewDigestKey(version, material)
	if err != nil {
		return LastLoginMethodKey{}, ErrInvalidPolicy
	}
	var nonzero byte
	for _, b := range material {
		nonzero |= b
	}
	if nonzero == 0 {
		return LastLoginMethodKey{}, ErrInvalidPolicy
	}
	return LastLoginMethodKey{key: key}, nil
}

// Format redacts key material.
func (LastLoginMethodKey) Format(s fmt.State, _ rune) { io.WriteString(s, "[REDACTED]") }

// LogValue redacts key material.
func (LastLoginMethodKey) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

// LastLoginMethodCookieConfig selects only the host-local notice profile.
// Namespace distinguishes deployments. NoticeVersion identifies the exact
// notice selected before collecting the hint (both 1..128 visible ASCII
// bytes); a caller cannot substitute it on the wire. Retention defaults to 90
// days; explicit retention is 1..365 days in whole seconds. Select 1..64 unique
// methods and 1..16 distinct key versions; ActiveVersion must be the greatest.
// Cookie must be the secure __Host-identity_last_method Lax/Strict profile.
type LastLoginMethodCookieConfig struct {
	Namespace, NoticeVersion string
	Keys                     []LastLoginMethodKey
	ActiveVersion            uint32
	Methods                  []LoginMethodID
	Retention                time.Duration
	Cookie                   CookiePolicy
}

// LastLoginMethodCookieCodec signs a display hint for one HTTPS tenant/origin.
// It retains no browser, session or user identifier and establishes neither
// authentication nor consent. This is not a database or cross-domain profile.
// Nil disables selection; configured codecs are immutable and concurrent-safe.
type LastLoginMethodCookieCodec struct {
	namespace, notice string
	keys              map[uint32]LastLoginMethodKey
	active            uint32
	methods           map[LoginMethodID]struct{}
	retention         time.Duration
	cookie            CookiePolicy
}

// NewLastLoginMethodCookieCodec freezes explicit policy. It performs no IO, does
// not present a notice, and does not issue cookies. Composition must select and
// provide the named notice before enabling this profile on the login journey.
func NewLastLoginMethodCookieCodec(c LastLoginMethodCookieConfig) (*LastLoginMethodCookieCodec, error) {
	retention := c.Retention
	if retention == 0 {
		retention = 90 * lastLoginMethodDay
	}
	if !authorityKey(c.Namespace, 128) || !authorityKey(c.NoticeVersion, 128) ||
		retention < lastLoginMethodDay || retention > 365*lastLoginMethodDay || retention%time.Second != 0 ||
		c.Cookie.name != lastLoginMethodCookieName || len(c.Keys) < 1 || len(c.Keys) > 16 || len(c.Methods) < 1 || len(c.Methods) > 64 {
		return nil, ErrInvalidPolicy
	}
	keys := make(map[uint32]LastLoginMethodKey, len(c.Keys))
	var maximum uint32
	for _, key := range c.Keys {
		if key.key.state == nil || keys[key.key.state.version].key.state != nil {
			return nil, ErrInvalidPolicy
		}
		keys[key.key.state.version] = key
		maximum = max(maximum, key.key.state.version)
	}
	if c.ActiveVersion == 0 || c.ActiveVersion != maximum {
		return nil, ErrInvalidPolicy
	}
	methods := make(map[LoginMethodID]struct{}, len(c.Methods))
	for _, method := range c.Methods {
		if _, present := methods[method]; !validLoginMethod(method) || present {
			return nil, ErrInvalidPolicy
		}
		methods[method] = struct{}{}
	}
	return &LastLoginMethodCookieCodec{namespace: c.Namespace, notice: c.NoticeVersion, keys: keys, active: c.ActiveVersion, methods: methods, retention: retention, cookie: c.Cookie}, nil
}

// Allows reports immutable method selection, not whether a signin succeeded.
func (c *LastLoginMethodCookieCodec) Allows(method LoginMethodID) bool {
	if c == nil || c.active == 0 || len(method) > lastLoginMethodMaxBytes {
		return false
	}
	_, present := c.methods[method]
	return present
}

// Issue encodes the hint for a committed successful signin. Call it only at
// the signin owner's terminal delivery boundary, never on refresh, denial,
// partial authentication or replay. Use the admitted tenant, configured
// effective origin and trusted time, not request-body values. The content is
// signed (not confidential) and must not be logged. The caller owns delivery.
func (c *LastLoginMethodCookieCodec) Issue(ctx context.Context, now time.Time, tenant identity.TenantID, origin string, method LoginMethodID) (http.Cookie, error) {
	if !c.admit(ctx, now, tenant, origin) || !c.Allows(method) {
		return http.Cookie{}, ErrLastLoginMethodUnavailable
	}
	issued := now.UTC().Truncate(time.Second)
	expires := issued.Add(c.retention)
	if !validTime(expires) {
		return http.Cookie{}, ErrLastLoginMethodUnavailable
	}
	var payload [lastLoginMethodHeaderSize + lastLoginMethodMaxBytes + sha256.Size]byte
	payload[0] = 1
	binary.BigEndian.PutUint32(payload[1:5], c.active)
	binary.BigEndian.PutUint64(payload[5:13], uint64(issued.Unix()))
	binary.BigEndian.PutUint64(payload[13:21], uint64(expires.Unix()))
	end := lastLoginMethodHeaderSize + copy(payload[lastLoginMethodHeaderSize:], method)
	mac := c.mac(c.keys[c.active], tenant, origin, payload[:end])
	copy(payload[end:], mac[:])
	if ctx.Err() != nil {
		return http.Cookie{}, ErrLastLoginMethodUnavailable
	}
	cookie := c.cookie.base()
	cookie.Value = base64.RawURLEncoding.EncodeToString(payload[:end+sha256.Size])
	cookie.Expires, cookie.MaxAge = expires, int(expires.Sub(now)/time.Second)
	return cookie, nil
}

// Read validates the original exclusive retention period and the selected
// deployment, notice, tenant and origin. It does not update a signin record,
// refresh retention, or authenticate the browser. The transport must reject
// duplicate/ambiguous input cookies before passing the value here.
func (c *LastLoginMethodCookieCodec) Read(ctx context.Context, now time.Time, tenant identity.TenantID, origin, wire string) (LoginMethodID, error) {
	if !c.admit(ctx, now, tenant, origin) ||
		len(wire) < base64.RawURLEncoding.EncodedLen(lastLoginMethodHeaderSize+1+sha256.Size) ||
		len(wire) > base64.RawURLEncoding.EncodedLen(lastLoginMethodHeaderSize+lastLoginMethodMaxBytes+sha256.Size) || strings.ContainsAny(wire, "\r\n") {
		return "", ErrLastLoginMethodUnavailable
	}
	var payload [lastLoginMethodHeaderSize + lastLoginMethodMaxBytes + sha256.Size]byte
	n, err := base64.RawURLEncoding.Strict().Decode(payload[:], []byte(wire))
	if err != nil || n <= lastLoginMethodHeaderSize+sha256.Size || payload[0] != 1 {
		return "", ErrLastLoginMethodUnavailable
	}
	key := c.keys[binary.BigEndian.Uint32(payload[1:5])]
	if key.key.state == nil {
		return "", ErrLastLoginMethodUnavailable
	}
	end := n - sha256.Size
	mac := c.mac(key, tenant, origin, payload[:end])
	if !hmac.Equal(mac[:], payload[end:n]) {
		return "", ErrLastLoginMethodUnavailable
	}
	i, e := binary.BigEndian.Uint64(payload[5:13]), binary.BigEndian.Uint64(payload[13:21])
	if i == 0 || e > 253402300799 || e <= i || e-i > uint64(c.retention/time.Second) ||
		now.Before(time.Unix(int64(i), 0)) || !now.Before(time.Unix(int64(e), 0)) {
		return "", ErrLastLoginMethodUnavailable
	}
	method := LoginMethodID(payload[lastLoginMethodHeaderSize:end])
	if !c.Allows(method) || ctx.Err() != nil {
		return "", ErrLastLoginMethodUnavailable
	}
	return method, nil
}

// ClearAttributes supplies deletion of the exact host cookie. This profile
// retains no server-side hint to delete or copied-cookie revocation to perform.
// Clear does not log the user out or affect either session or credential state.
func (c *LastLoginMethodCookieCodec) ClearAttributes() (http.Cookie, error) {
	if c == nil || c.active == 0 {
		return http.Cookie{}, ErrInvalidPolicy
	}
	return c.cookie.DeletionAttributes()
}

func (c *LastLoginMethodCookieCodec) admit(ctx context.Context, now time.Time, tenant identity.TenantID, origin string) bool {
	return c != nil && c.active != 0 && ctx != nil && ctx.Err() == nil && validTime(now.UTC()) && now.Unix() > 0 &&
		authorityKey(string(tenant), 128) && strings.HasPrefix(origin, "https://") && preAuthURL(origin, true)
}

func (c *LastLoginMethodCookieCodec) mac(key LastLoginMethodKey, tenant identity.TenantID, origin string, payload []byte) (sum [sha256.Size]byte) {
	material := key.key.state
	h := hmac.New(sha256.New, material.material[:material.size])
	h.Write([]byte("golib.last-login-method-cookie.v1\x00"))
	for _, v := range []string{c.namespace, c.notice, c.cookie.name, string(tenant), origin} {
		var size [2]byte
		binary.BigEndian.PutUint16(size[:], uint16(len(v)))
		h.Write(size[:])
		h.Write([]byte(v))
	}
	h.Write(payload)
	h.Sum(sum[:0])
	return sum
}

func validLoginMethod(method LoginMethodID) bool {
	if len(method) < 1 || len(method) > lastLoginMethodMaxBytes {
		return false
	}
	for i := 0; i < len(method); i++ {
		b := method[i]
		if b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || i > 0 && (b == '.' || b == '_' || b == ':' || b == '-') {
			continue
		}
		return false
	}
	return true
}
